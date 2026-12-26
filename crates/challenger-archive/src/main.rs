//! Challenger Archive — Immutable R2 Lakehouse + Tiny Tip XRPL full-history archiver.
//!
//! Backfills closed XRPL ledgers in parallel, verifies parent_hash chains, packs 1,000-ledger
//! zstd-compressed `CHALPACK` files + account index shards, and uploads them to Cloudflare R2
//! (or a local staging directory) for stateless byte-range reads by Cloudflare Workers & relays.

// Tuple-heavy rayon/spawn_blocking pipelines; aliases would not make them clearer.
#![allow(clippy::type_complexity)]
mod checkpoints;
mod tx_global;
mod xrpla;

use challenger_archive::binary::{
    decode_binary_ledger, encode_binary_ledger, encode_roaring_account_index,
    encode_roaring_nft_index, BinaryLedger,
};
use challenger_archive::nft_idx::{
    collect_tx_affected_nfts, DEFAULT_NFT_BACKFILL_START, XLS20_ACTIVATION_LEDGER,
};
use challenger_archive::{blooms, export, nft_idx, pack, r2};
use pack::{encode_pack_with_codec, read_ledger_from_pack_with_dict, PackCodec, PackEntry};
use r2::{ObjectStore, R2Client};
use roaring::RoaringBitmap;
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tracing::{info, warn};
use xrpl_codec::{deserialize as decode_stobject, STObject, STValue};

const DEFAULT_RPCS: &[&str] = &["https://s2.ripple.com:51234", "https://xrplcluster.com"];

#[derive(Debug, Clone)]
struct Config {
    from_seq: u32,
    to_seq: u32,
    pack_size: u32,
    workers: usize,
    zstd_level: i32,
    rpcs: Vec<String>,
    local_dir: Option<PathBuf>,
    r2_endpoint: Option<String>,
    r2_bucket: Option<String>,
    r2_access_key: Option<String>,
    r2_secret_key: Option<String>,
    verify_read: Option<u32>,
    progress_file: Option<PathBuf>,
    overwrite: bool,
    binary_mode: bool,
    from_xrpla: bool,
    xrpla_mirror: String,
    use_gzip: bool,
    dict_path: Option<PathBuf>,
    train_dict: Option<PathBuf>,
    tail: bool,
    state_dir: Option<PathBuf>,
    build_checkpoints: bool,
    build_blooms: bool,
    repair_dir_indexes: bool,
    build_tx_global: bool,
    backfill_nft_idx: bool,
    with_nft_blooms: bool,
    export_jsonl: bool,
    export_verify: bool,
    out_path: Option<PathBuf>,
    checkpoint_interval: u32,
    archive_url: String,
}

fn parse_args() -> Result<Config, String> {
    let mut from_seq: Option<u32> = None;
    let mut to_seq: Option<u32> = None;
    let mut pack_size: u32 = 1000;
    let mut workers: usize = 16;
    let mut zstd_level: i32 = 3;
    let mut rpcs: Vec<String> = Vec::new();
    let mut local_dir: Option<PathBuf> = None;
    let mut r2_endpoint = std::env::var("R2_ENDPOINT").ok().filter(|s| !s.is_empty());
    let mut r2_bucket = std::env::var("R2_BUCKET").ok().filter(|s| !s.is_empty());
    let r2_access_key = std::env::var("R2_ACCESS_KEY_ID")
        .ok()
        .filter(|s| !s.is_empty());
    let r2_secret_key = std::env::var("R2_SECRET_ACCESS_KEY")
        .ok()
        .filter(|s| !s.is_empty());
    let mut verify_read: Option<u32> = None;
    let mut progress_file: Option<PathBuf> = None;
    let mut overwrite = false;
    let mut binary_mode = false;
    let mut from_xrpla = false;
    let mut xrpla_mirror = xrpla::DEFAULT_XRPLA_MIRROR.to_owned();
    let mut use_gzip = false;
    let mut dict_path: Option<PathBuf> = None;
    let mut train_dict: Option<PathBuf> = None;
    let mut tail = false;
    let mut state_dir: Option<PathBuf> = None;
    let mut build_checkpoints = false;
    let mut build_blooms = false;
    let mut repair_dir_indexes = false;
    let mut build_tx_global = false;
    let mut backfill_nft_idx = false;
    let mut with_nft_blooms = false;
    let mut export_jsonl = false;
    let mut export_verify = true;
    let mut out_path: Option<PathBuf> = None;
    let mut checkpoint_interval: u32 = 1_000_000;
    let mut archive_url = "https://archive.lukejudges.com".to_owned();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--from" | "--start" => {
                from_seq = Some(
                    args.next()
                        .ok_or("--from/--start requires ledger seq")?
                        .parse()
                        .map_err(|_| "invalid --from/--start")?,
                );
            }
            "--to" | "--end" => {
                to_seq = Some(
                    args.next()
                        .ok_or("--to/--end requires ledger seq")?
                        .parse()
                        .map_err(|_| "invalid --to/--end")?,
                );
            }
            "--pack-size" => {
                pack_size = args
                    .next()
                    .ok_or("--pack-size requires N")?
                    .parse()
                    .map_err(|_| "invalid --pack-size")?;
            }
            "--workers" | "--concurrency" => {
                workers = args
                    .next()
                    .ok_or("--workers/--concurrency requires N")?
                    .parse()
                    .map_err(|_| "invalid --workers/--concurrency")?;
            }
            "--zstd-level" => {
                zstd_level = args
                    .next()
                    .ok_or("--zstd-level requires 1..19")?
                    .parse()
                    .map_err(|_| "invalid --zstd-level")?;
            }
            "--rpc" => {
                rpcs.push(args.next().ok_or("--rpc requires URL")?);
            }
            "--local-dir" => {
                local_dir = Some(PathBuf::from(
                    args.next().ok_or("--local-dir requires path")?,
                ));
            }
            "--r2-endpoint" => r2_endpoint = Some(args.next().ok_or("--r2-endpoint requires URL")?),
            "--r2-bucket" => r2_bucket = Some(args.next().ok_or("--r2-bucket requires name")?),
            "--verify-read" => {
                verify_read = Some(
                    args.next()
                        .ok_or("--verify-read requires ledger seq")?
                        .parse()
                        .map_err(|_| "invalid --verify-read")?,
                );
            }
            "--progress-file" => {
                progress_file = Some(PathBuf::from(
                    args.next().ok_or("--progress-file requires path")?,
                ));
            }
            "--overwrite" => {
                overwrite = true;
            }
            "--binary" => {
                binary_mode = true;
            }
            "--from-xrpla" => {
                from_xrpla = true;
                binary_mode = true;
            }
            "--xrpla-mirror" => {
                xrpla_mirror = args.next().ok_or("--xrpla-mirror requires URL")?;
            }
            "--codec" => {
                let c = args.next().ok_or("--codec requires gzip|zstd")?;
                use_gzip = match c.as_str() {
                    "gzip" => true,
                    "zstd" => false,
                    _ => return Err(format!("unknown --codec {c} (use gzip or zstd)")),
                };
            }
            "--dict" => {
                dict_path = Some(PathBuf::from(args.next().ok_or("--dict requires path")?));
            }
            "--train-dict" => {
                train_dict = Some(PathBuf::from(
                    args.next().ok_or("--train-dict requires path")?,
                ));
            }
            "--tail" => {
                tail = true;
                binary_mode = true;
            }
            "--state-dir" => {
                state_dir = Some(PathBuf::from(
                    args.next().ok_or("--state-dir requires path")?,
                ));
            }
            "--build-checkpoints" => {
                build_checkpoints = true;
                binary_mode = true;
            }
            "--build-blooms" => {
                build_blooms = true;
                binary_mode = true;
            }
            "--repair-dir-indexes" => {
                repair_dir_indexes = true;
                binary_mode = true;
            }
            "--build-tx-global" => {
                build_tx_global = true;
                binary_mode = true;
            }
            "backfill-nft-idx" | "--backfill-nft-idx" => {
                backfill_nft_idx = true;
                binary_mode = true;
            }
            "export-jsonl" | "--export-jsonl" | "export-table" | "--export-table" => {
                export_jsonl = true;
                binary_mode = true;
            }
            "--verify" => {
                export_verify = true;
            }
            "--no-verify" => {
                export_verify = false;
            }
            "--out" => {
                out_path = Some(PathBuf::from(args.next().ok_or("--out requires path")?));
            }
            "--with-blooms" | "--build-nft-blooms" => {
                with_nft_blooms = true;
            }
            "--checkpoint-interval" => {
                checkpoint_interval = args
                    .next()
                    .ok_or("--checkpoint-interval requires N")?
                    .parse()
                    .map_err(|_| "invalid --checkpoint-interval")?;
            }
            "--from-archive" => {
                archive_url = args.next().ok_or("--from-archive requires URL")?;
            }
            "-h" | "--help" => {
                println!(
                    "challenger-archive — Immutable R2 Lakehouse XRPL archiver\n\
                     \nUSAGE:\n  challenger-archive --from <SEQ> --to <SEQ> [OPTIONS]\n\
                     \nOPTIONS:\n  --pack-size <N>        Ledgers per CHALPACK (default 1000)\n  --workers <N>          Parallel RPC fetchers (default 16)\n  --zstd-level <1..19>   Zstd compression level (default 3)\n  --rpc <URL>            Full-history JSON-RPC endpoint (repeatable)\n  --local-dir <DIR>      Write packs locally instead of R2\n  --r2-endpoint <URL>    Cloudflare R2 S3 endpoint (or R2_ENDPOINT env)\n  --r2-bucket <NAME>     Cloudflare R2 bucket name (or R2_BUCKET env)\n  --verify-read <SEQ>    Read back a ledger from the store and print summary\n  export-jsonl           Stream verified flat transaction rows as NDJSON/JSONL (--start, --end, --verify, --out)"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown arg: {other}")),
        }
    }

    if rpcs.is_empty() {
        rpcs = DEFAULT_RPCS.iter().map(|s| (*s).to_owned()).collect();
    }

    Ok(Config {
        from_seq: from_seq.unwrap_or(0),
        to_seq: to_seq.unwrap_or(0),
        pack_size: pack_size.max(1),
        workers: workers.clamp(1, 64),
        zstd_level: zstd_level.clamp(1, 19),
        rpcs,
        local_dir,
        r2_endpoint,
        r2_bucket,
        r2_access_key,
        r2_secret_key,
        verify_read,
        progress_file,
        overwrite,
        binary_mode,
        from_xrpla,
        xrpla_mirror,
        use_gzip,
        dict_path,
        train_dict,
        tail,
        state_dir,
        build_checkpoints,
        build_blooms,
        repair_dir_indexes,
        build_tx_global,
        backfill_nft_idx,
        with_nft_blooms,
        export_jsonl,
        export_verify,
        out_path,
        checkpoint_interval: checkpoint_interval.max(1000),
        archive_url,
    })
}

fn build_store(cfg: &Config) -> Result<ObjectStore, String> {
    if let Some(dir) = &cfg.local_dir {
        return Ok(ObjectStore::Local(dir.clone()));
    }
    let endpoint = cfg
        .r2_endpoint
        .clone()
        .ok_or("missing R2_ENDPOINT (or pass --local-dir for local staging)")?;
    let bucket = cfg.r2_bucket.clone().ok_or("missing R2_BUCKET")?;
    let ak = cfg
        .r2_access_key
        .clone()
        .ok_or("missing R2_ACCESS_KEY_ID")?;
    let sk = cfg
        .r2_secret_key
        .clone()
        .ok_or("missing R2_SECRET_ACCESS_KEY")?;
    Ok(ObjectStore::R2(R2Client::new(endpoint, bucket, ak, sk)?))
}

async fn fetch_ledger_rpc(
    http: &reqwest::Client,
    rpcs: &[String],
    seq: u32,
    binary: bool,
) -> Result<Value, String> {
    let body = json!({
        "method": "ledger",
        "params": [{
            "ledger_index": seq,
            "transactions": true,
            "expand": true,
            "binary": binary
        }]
    });
    let mut last_err = String::new();
    for attempt in 0..12usize {
        let url = &rpcs[attempt % rpcs.len()];
        match http.post(url).json(&body).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(v) = resp.json::<Value>().await {
                    if v.pointer("/result/validated").and_then(|b| b.as_bool()) == Some(true) {
                        if let Some(ledger) = v.pointer("/result/ledger") {
                            return Ok(ledger.clone());
                        }
                    }
                    last_err = format!("unvalidated or missing ledger {seq} from {url}");
                }
            }
            Ok(resp) => last_err = format!("HTTP {} from {url}", resp.status()),
            Err(e) => last_err = format!("{url}: {e}"),
        }
        let backoff_ms = (250u64 * (attempt as u64 + 1)).min(5000);
        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
    }
    Err(format!("failed to fetch ledger {seq}: {last_err}"))
}

fn sha512_half_prefixed(prefix: &[u8; 4], body: &[u8]) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(prefix);
    h.update(body);
    let full = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

/// Verifies cryptographic `parent_hash` continuity and transaction-tree SHAMap root
/// (`MIN\0` / `SND\0` / `TXN\0`) across sequential binary ledgers using
/// `challenger_archive::export::verify_binary_ledger`.
fn verify_binary_header_chain(ledgers: &[BinaryLedger]) -> Result<(), String> {
    let mut prev: Option<(u32, [u8; 32])> = None;
    for bl in ledgers {
        let hdr = challenger_archive::export::verify_binary_ledger(bl, bl.seq, prev)?;
        prev = Some((hdr.seq, hdr.ledger_hash));
    }
    Ok(())
}

/// Matches rippled `TxMeta::getAffectedAccounts` (`TxMeta.cpp:89-147`) — collects
/// accounts from `AffectedNodes` (`NewFields` / `FinalFields`), including issuers in
/// `LowLimit`, `HighLimit`, `TakerPays`, `TakerGets`, and `MPTokenIssuanceID`, while
/// excluding `PreviousFields` and untouched `tx.Destination` fields from failed txs.
fn collect_affected_accounts_from_meta(meta: &STObject, out: &mut BTreeSet<[u8; 20]>) {
    use xrpl_codec::{sf, STAmount};
    let Some(nodes) = meta.get_array(&sf::AFFECTED_NODES) else {
        return;
    };
    for (kind, node) in nodes.iter() {
        let field = if *kind == sf::CREATED_NODE {
            sf::NEW_FIELDS
        } else {
            sf::FINAL_FIELDS
        };
        let Some(fields) = node.get_object(&field) else {
            continue;
        };
        for (f, val) in fields.iter() {
            match val {
                STValue::Account(Some(id)) => {
                    out.insert(*id.as_bytes());
                }
                STValue::Amount(amount)
                    if [
                        sf::LOW_LIMIT,
                        sf::HIGH_LIMIT,
                        sf::TAKER_PAYS,
                        sf::TAKER_GETS,
                    ]
                    .contains(f) =>
                {
                    match amount {
                        STAmount::Iou { issuer, .. } => {
                            if !issuer.is_zero() {
                                out.insert(*issuer.as_bytes());
                            }
                        }
                        STAmount::Mpt { mpt_id, .. } => {
                            let mut raw = [0u8; 20];
                            raw.copy_from_slice(&mpt_id[4..]);
                            if raw != [0u8; 20] {
                                out.insert(raw);
                            }
                        }
                        STAmount::Xrp { .. } => {}
                    }
                }
                STValue::Hash192(id) if *f == sf::MPTOKEN_ISSUANCE_ID => {
                    let mut raw = [0u8; 20];
                    raw.copy_from_slice(&id.as_bytes()[4..]);
                    if raw != [0u8; 20] {
                        out.insert(raw);
                    }
                }
                _ => {}
            }
        }
    }
}

/// Collects accounts affected by a transaction: `tx.Account` plus
/// `TxMeta::getAffectedAccounts` (`AffectedNodes` `NewFields`/`FinalFields`).
/// Fails closed if either transaction or metadata bytes cannot be decoded.
fn collect_tx_affected_accounts(
    tx_bytes: &[u8],
    meta_bytes: &[u8],
    out: &mut BTreeSet<[u8; 20]>,
) -> Result<(), String> {
    let tx_obj =
        decode_stobject(tx_bytes).map_err(|e| format!("failed to decode tx STObject: {e}"))?;
    if let Some(acct) = tx_obj.get_account(&xrpl_codec::sf::ACCOUNT) {
        out.insert(*acct.as_bytes());
    }
    let meta_obj =
        decode_stobject(meta_bytes).map_err(|e| format!("failed to decode meta STObject: {e}"))?;
    collect_affected_accounts_from_meta(&meta_obj, out);
    Ok(())
}

#[cfg(test)]
fn ledger_json_to_binary(
    val: &Value,
    seq: u32,
    roar_idx: &mut BTreeMap<[u8; 20], RoaringBitmap>,
) -> Result<Vec<u8>, String> {
    let bl = ledger_json_to_struct(val, seq)?;
    let mut seen: BTreeSet<[u8; 20]> = BTreeSet::new();
    for (tx_idx, (tx_bytes, meta_bytes)) in bl.txs.iter().enumerate() {
        collect_tx_affected_accounts(tx_bytes, meta_bytes, &mut seen)
            .map_err(|e| format!("ledger {seq} tx[{tx_idx}]: {e}"))?;
    }
    for acct in seen {
        roar_idx.entry(acct).or_default().insert(seq);
    }
    Ok(encode_binary_ledger(&bl))
}

fn parse_mpt_issuer_b58(hex_id: &str) -> Option<String> {
    if hex_id.len() != 48 {
        return None;
    }
    let bytes = hex::decode(hex_id).ok()?;
    let mut raw = [0u8; 20];
    raw.copy_from_slice(&bytes[4..24]);
    let acct = xrpl_crypto::AccountId(raw);
    (!acct.is_zero()).then(|| acct.to_base58())
}

fn extract_accounts_from_ledger(
    ledger: &Value,
    seq: u32,
    acct_idx: &mut BTreeMap<String, Vec<u32>>,
) {
    let Some(txs) = ledger.get("transactions").and_then(|t| t.as_array()) else {
        return;
    };
    let mut seen_in_ledger: BTreeSet<String> = BTreeSet::new();
    let is_valid_account = |s: &str| {
        s.starts_with('r')
            && s.len() >= 25
            && s.len() <= 35
            && xrpl_crypto::AccountId::from_base58(s).is_ok()
    };
    for tx in txs {
        if let Some(a) = tx.get("Account").and_then(|v| v.as_str()) {
            if is_valid_account(a) {
                seen_in_ledger.insert(a.to_owned());
            }
        }
        let nodes = tx
            .pointer("/metaData/AffectedNodes")
            .or_else(|| tx.pointer("/meta/AffectedNodes"))
            .and_then(|n| n.as_array());
        if let Some(nodes) = nodes {
            for node in nodes {
                let fields = node
                    .get("CreatedNode")
                    .and_then(|o| o.get("NewFields"))
                    .or_else(|| {
                        node.get("ModifiedNode")
                            .or_else(|| node.get("DeletedNode"))
                            .and_then(|o| o.get("FinalFields"))
                    })
                    .and_then(|f| f.as_object());
                let Some(fields) = fields else {
                    continue;
                };
                for (k, v) in fields {
                    match k.as_str() {
                        "LowLimit" | "HighLimit" | "TakerPays" | "TakerGets" => {
                            if let Some(obj) = v.as_object() {
                                if let Some(issuer) = obj.get("issuer").and_then(|s| s.as_str()) {
                                    if let Ok(acct) = xrpl_crypto::AccountId::from_base58(issuer) {
                                        if !acct.is_zero() {
                                            seen_in_ledger.insert(issuer.to_owned());
                                        }
                                    }
                                } else if let Some(mpt_id) =
                                    obj.get("mpt_issuance_id").and_then(|s| s.as_str())
                                {
                                    if let Some(issuer_b58) = parse_mpt_issuer_b58(mpt_id) {
                                        seen_in_ledger.insert(issuer_b58);
                                    }
                                }
                            }
                        }
                        "MPTokenIssuanceID" => {
                            if let Some(mpt_id) = v.as_str() {
                                if let Some(issuer_b58) = parse_mpt_issuer_b58(mpt_id) {
                                    seen_in_ledger.insert(issuer_b58);
                                }
                            }
                        }
                        _ => {
                            if let Some(s) = v.as_str() {
                                if is_valid_account(s) {
                                    seen_in_ledger.insert(s.to_owned());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    for acct in seen_in_ledger {
        acct_idx.entry(acct).or_default().push(seq);
    }
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let cfg = parse_args()?;
    let env_filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into());
    if cfg.export_jsonl {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(env_filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(env_filter).init();
    }

    let store = build_store(&cfg)?;

    if let Some(train_out) = &cfg.train_dict {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| e.to_string())?;
        let catalog = xrpla::fetch_catalog(&http, &cfg.xrpla_mirror).await?;
        let sample_range = catalog.ranges.last().ok_or("empty xrpla catalog")?;
        let dir = xrpla::fetch_xrpp_directory(&http, &cfg.xrpla_mirror, sample_range).await?;
        let seg = dir.segments.last().ok_or("empty xrpp directory")?;
        info!(
            seq = seg.first,
            count = seg.count,
            "fetching live mainnet segment to train 112KB zstd dict"
        );
        let seg_bytes =
            xrpla::fetch_xrpp_segment(&http, &cfg.xrpla_mirror, sample_range, seg).await?;
        let seg_digest = seg.digest;
        let dict = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
            let ledgers = xrpla::decode_xrph_segment(&seg_bytes, &seg_digest)?;
            verify_binary_header_chain(&ledgers)?;
            let samples: Vec<Vec<u8>> =
                ledgers.iter().take(400).map(encode_binary_ledger).collect();
            zstd::dict::from_samples(&samples, 112 * 1024).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())??;
        if let Some(p) = train_out.parent() {
            tokio::fs::create_dir_all(p)
                .await
                .map_err(|e| e.to_string())?;
        }
        tokio::fs::write(train_out, &dict)
            .await
            .map_err(|e| e.to_string())?;
        store
            .put(
                "dicts/xrpl-v1.zdict",
                dict.clone(),
                "application/octet-stream",
            )
            .await?;
        info!(bytes = dict.len(), path = %train_out.display(), "trained & uploaded dicts/xrpl-v1.zdict to R2");
        return Ok(());
    }

    let dict_bytes: Option<Vec<u8>> = match &cfg.dict_path {
        Some(p) => Some(
            tokio::fs::read(p)
                .await
                .map_err(|e| format!("read --dict {}: {e}", p.display()))?,
        ),
        None => None,
    };

    if let Some(seq) = cfg.verify_read {
        let base = (seq / cfg.pack_size) * cfg.pack_size;
        let key = if dict_bytes.is_some() {
            format!("ledgers_v3/{base:09}.cpack")
        } else if cfg.binary_mode {
            format!("ledgers_v2/{base:09}.cpack")
        } else {
            format!("ledgers/{base:09}.pack")
        };
        let pack_bytes = store
            .get(&key)
            .await?
            .ok_or_else(|| format!("pack {key} not found"))?;
        let raw = read_ledger_from_pack_with_dict(&pack_bytes, seq, dict_bytes.as_deref())?
            .ok_or_else(|| format!("ledger {seq} missing in {key}"))?;
        if cfg.binary_mode {
            let bl = decode_binary_ledger(&raw)?;
            println!(
                "VERIFIED BINARY READ seq={} header_bytes={} txs={} raw_binary_bytes={}",
                bl.seq,
                bl.header.len(),
                bl.txs.len(),
                raw.len()
            );
        } else {
            let v: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            let tx_count = v
                .get("transactions")
                .and_then(|t| t.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            println!(
                "VERIFIED READ seq={} hash={} parent={} txs={} raw_bytes={}",
                seq,
                v.get("ledger_hash").and_then(|s| s.as_str()).unwrap_or("?"),
                v.get("parent_hash").and_then(|s| s.as_str()).unwrap_or("?"),
                tx_count,
                raw.len()
            );
        }
        return Ok(());
    }

    if cfg.build_blooms {
        let from = if cfg.from_seq == 0 { 0 } else { cfg.from_seq };
        let to = if cfg.to_seq == 0 {
            108_000_000
        } else {
            cfg.to_seq
        };
        return blooms::run_build_blooms(
            Arc::new(store),
            from,
            to,
            cfg.checkpoint_interval,
            cfg.zstd_level,
            cfg.overwrite,
        )
        .await;
    }

    if cfg.repair_dir_indexes {
        let from = if cfg.from_seq == 0 {
            32_570
        } else {
            cfg.from_seq
        };
        let to = if cfg.to_seq == 0 {
            108_000_000
        } else {
            cfg.to_seq
        };
        return checkpoints::run_repair_dir_indexes(Arc::new(store), from, to, cfg.zstd_level)
            .await;
    }

    if cfg.build_tx_global {
        let from = if cfg.from_seq == 0 {
            32_000
        } else {
            cfg.from_seq
        };
        let to = if cfg.to_seq == 0 {
            108_820_000
        } else {
            cfg.to_seq
        };
        let work_dir = match cfg.state_dir.clone() {
            Some(dir) => dir,
            None => tx_global::create_private_work_dir()?,
        };
        return tx_global::run_build_tx_global(Arc::new(store), from, to, work_dir, cfg.overwrite)
            .await;
    }

    if cfg.export_jsonl {
        export::run_export_jsonl(
            Arc::new(store),
            dict_bytes,
            cfg.from_seq,
            cfg.to_seq,
            cfg.pack_size,
            cfg.export_verify,
            cfg.out_path,
        )
        .await?;
        return Ok(());
    }

    if cfg.backfill_nft_idx {
        let start = if cfg.from_seq == 0 {
            DEFAULT_NFT_BACKFILL_START
        } else {
            cfg.from_seq
        };
        if cfg.to_seq == 0 {
            return Err("backfill-nft-idx requires --end <SEQ> (or --to <SEQ>)".into());
        }
        return nft_idx::run_backfill_nft_idx(
            Arc::new(store),
            dict_bytes,
            start,
            cfg.to_seq,
            cfg.pack_size,
            cfg.workers,
            cfg.zstd_level,
            cfg.overwrite,
            cfg.with_nft_blooms,
            cfg.checkpoint_interval,
        )
        .await;
    }

    if cfg.build_checkpoints {
        let dict =
            dict_bytes.ok_or("--build-checkpoints requires --dict <path to xrpl-v1.zdict>")?;
        let from = if cfg.from_seq == 0 {
            32_570
        } else {
            cfg.from_seq
        };
        let to = if cfg.to_seq == 0 {
            108_000_000
        } else {
            cfg.to_seq
        };
        let genesis_rpc = cfg
            .rpcs
            .first()
            .cloned()
            .unwrap_or_else(|| "https://s2.ripple.com:51234".to_owned());
        return checkpoints::run_build_checkpoints(
            Arc::new(store),
            cfg.archive_url,
            dict,
            from,
            to,
            cfg.checkpoint_interval,
            cfg.zstd_level,
            genesis_rpc,
            cfg.overwrite,
        )
        .await;
    }

    if !cfg.tail && (cfg.from_seq == 0 || cfg.to_seq < cfg.from_seq) {
        return Err("provide --from <SEQ> --to <SEQ> (with from <= to)".into());
    }

    let http = Arc::new(
        reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .pool_max_idle_per_host(cfg.workers)
            .build()
            .map_err(|e| e.to_string())?,
    );

    let codec = if let Some(d) = dict_bytes {
        PackCodec::ZstdDict(cfg.zstd_level, d)
    } else if cfg.use_gzip {
        PackCodec::Gzip
    } else {
        PackCodec::Zstd(cfg.zstd_level)
    };

    if cfg.tail {
        return run_live_tail(&cfg, &store, &http, codec).await;
    }

    if cfg.from_xrpla {
        return run_xrpla_bootstrap(&cfg, &store, &http, Arc::new(codec)).await;
    }

    let first_base = (cfg.from_seq / cfg.pack_size) * cfg.pack_size;
    let last_base = (cfg.to_seq / cfg.pack_size) * cfg.pack_size;
    let mut bases: Vec<u32> = Vec::new();
    let mut b = first_base;
    while b <= last_base {
        bases.push(b);
        b = b.saturating_add(cfg.pack_size);
    }
    // Backfill newest-first so recent history becomes queryable immediately!
    bases.reverse();

    let total_packs = bases.len();
    let packs_done = AtomicU64::new(0);
    let total_raw_bytes = AtomicU64::new(0);
    let total_comp_bytes = AtomicU64::new(0);
    let t_start = Instant::now();

    info!(
        from = cfg.from_seq,
        to = cfg.to_seq,
        pack_size = cfg.pack_size,
        packs = total_packs,
        workers = cfg.workers,
        "starting Challenger R2 Lakehouse backfill (newest-first)"
    );

    for base in bases {
        let pack_key = if cfg.dict_path.is_some() {
            format!("ledgers_v3/{base:09}.cpack")
        } else if cfg.binary_mode {
            format!("ledgers_v2/{base:09}.cpack")
        } else {
            format!("ledgers/{base:09}.pack")
        };
        if !cfg.overwrite && store.exists(&pack_key).await? {
            packs_done.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        let seq_start = base.max(cfg.from_seq);
        let seq_end = (base + cfg.pack_size - 1).min(cfg.to_seq);
        let sem = Arc::new(Semaphore::new(cfg.workers));
        let mut handles = Vec::with_capacity((seq_end - seq_start + 1) as usize);

        for seq in seq_start..=seq_end {
            let permit = sem
                .clone()
                .acquire_owned()
                .await
                .map_err(|e| format!("worker semaphore closed: {e}"))?;
            let h = Arc::clone(&http);
            let rpcs = cfg.rpcs.clone();
            let bin = cfg.binary_mode;
            handles.push(tokio::spawn(async move {
                let _p = permit;
                let res = fetch_ledger_rpc(&h, &rpcs, seq, bin).await;
                (seq, res)
            }));
        }

        let mut ledgers: BTreeMap<u32, Value> = BTreeMap::new();
        for h in handles {
            let (seq, res) = h.await.map_err(|e| e.to_string())?;
            ledgers.insert(seq, res?);
        }

        // Verify cryptographic parent_hash chain across all sequential ledgers in the pack!
        let mut prev_hash: Option<String> = None;
        let mut prev_seq: Option<u32> = None;
        let mut entries: Vec<PackEntry> = Vec::with_capacity(ledgers.len());
        let mut acct_idx: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        let mut roar_idx: BTreeMap<[u8; 20], RoaringBitmap> = BTreeMap::new();
        let mut raw_sum: u64 = 0;
        let mut prev_verified: Option<(u32, [u8; 32])> = None;

        for (seq, val) in &ledgers {
            let lhash = val
                .get("ledger_hash")
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_owned();
            let phash = val
                .get("parent_hash")
                .and_then(|s| s.as_str())
                .unwrap_or("");
            if let (Some(ps), Some(ph)) = (prev_seq, &prev_hash) {
                if *seq == ps + 1 && !ph.is_empty() && !phash.is_empty() && ph != phash {
                    warn!(seq, expected = %ph, got = %phash, "parent_hash chain mismatch!");
                    return Err(format!("parent_hash chain broken at ledger {seq}"));
                }
            }
            prev_seq = Some(*seq);
            prev_hash = Some(lhash);

            let blob = if cfg.binary_mode {
                let bl = ledger_json_to_struct(val, *seq)?;
                let hdr =
                    challenger_archive::export::verify_binary_ledger(&bl, *seq, prev_verified)?;
                prev_verified = Some((hdr.seq, hdr.ledger_hash));
                let mut seen: BTreeSet<[u8; 20]> = BTreeSet::new();
                for (tx_idx, (tx_bytes, meta_bytes)) in bl.txs.iter().enumerate() {
                    collect_tx_affected_accounts(tx_bytes, meta_bytes, &mut seen)
                        .map_err(|e| format!("ledger {seq} tx[{tx_idx}]: {e}"))?;
                }
                for acct in seen {
                    roar_idx.entry(acct).or_default().insert(*seq);
                }
                encode_binary_ledger(&bl)
            } else {
                extract_accounts_from_ledger(val, *seq, &mut acct_idx);
                serde_json::to_vec(val).map_err(|e| e.to_string())?
            };
            raw_sum += blob.len() as u64;
            entries.push(PackEntry {
                seq: *seq,
                json_bytes: blob,
            });
        }

        let pack_blob = encode_pack_with_codec(base, cfg.pack_size, &entries, &codec)?;
        let comp_len = pack_blob.len() as u64;
        store
            .put(&pack_key, pack_blob, "application/octet-stream")
            .await?;

        let accounts_count = if cfg.binary_mode {
            let roar_raw = encode_roaring_account_index(&roar_idx)?;
            let roar_zst =
                zstd::encode_all(roar_raw.as_slice(), cfg.zstd_level).map_err(|e| e.to_string())?;
            let idx_key = if cfg.dict_path.is_some() {
                format!("acct_idx_v3/{base:09}.roar.zst")
            } else {
                format!("acct_idx_v2/{base:09}.roar.zst")
            };
            store.put(&idx_key, roar_zst, "application/zstd").await?;
            roar_idx.len()
        } else {
            let idx_json = serde_json::to_vec(&acct_idx).map_err(|e| e.to_string())?;
            let idx_zst =
                zstd::encode_all(idx_json.as_slice(), cfg.zstd_level).map_err(|e| e.to_string())?;
            let idx_key = format!("acct_idx/{base:09}.json.zst");
            store.put(&idx_key, idx_zst, "application/zstd").await?;
            acct_idx.len()
        };

        let done = packs_done.fetch_add(1, Ordering::Relaxed) + 1;
        let r_tot = total_raw_bytes.fetch_add(raw_sum, Ordering::Relaxed) + raw_sum;
        let c_tot = total_comp_bytes.fetch_add(comp_len, Ordering::Relaxed) + comp_len;
        let ratio = if c_tot > 0 {
            r_tot as f64 / c_tot as f64
        } else {
            1.0
        };
        let elapsed = t_start.elapsed().as_secs_f64().max(0.001);
        let lps = (done * cfg.pack_size as u64) as f64 / elapsed;
        let rem_ledgers = (total_packs as u64).saturating_sub(done) * cfg.pack_size as u64;
        let eta_hours = if lps > 0.0 {
            (rem_ledgers as f64 / lps) / 3600.0
        } else {
            0.0
        };

        info!(
            pack = %pack_key,
            ledgers = entries.len(),
            accounts = accounts_count,
            raw_kb = raw_sum / 1024,
            comp_kb = comp_len / 1024,
            ratio = format!("{ratio:.2}x"),
            lps = format!("{lps:.1}"),
            eta_h = format!("{eta_hours:.1}"),
            progress = format!("{done}/{total_packs}"),
            "archived & verified pack"
        );

        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let prog_json = serde_json::to_vec_pretty(&json!({
            "schema": "challenger-archive-v1",
            "pack_size": cfg.pack_size,
            "from_seq": cfg.from_seq,
            "to_seq": cfg.to_seq,
            "current_pack_seq": base,
            "packs_done": done,
            "total_packs": total_packs,
            "raw_bytes": r_tot,
            "compressed_bytes": c_tot,
            "compression_ratio": (ratio * 100.0).round() / 100.0,
            "ledgers_per_sec": (lps * 10.0).round() / 10.0,
            "eta_hours": (eta_hours * 10.0).round() / 10.0,
            "updated_at": now_s,
        }))
        .map_err(|e| e.to_string())?;

        if let Some(pf) = &cfg.progress_file {
            if let Some(p) = pf.parent() {
                let _ = tokio::fs::create_dir_all(p).await;
            }
            let tmp = pf.with_extension("tmp");
            if tokio::fs::write(&tmp, &prog_json).await.is_ok() {
                let _ = tokio::fs::rename(&tmp, pf).await;
            }
        }
        if done.is_multiple_of(10) || done == 1 {
            let _ = store
                .put("manifest.json", prog_json, "application/json")
                .await;
        }
    }

    let manifest = serde_json::to_vec_pretty(&json!({
        "schema": "challenger-archive-v1",
        "pack_size": cfg.pack_size,
        "from_seq": cfg.from_seq,
        "to_seq": cfg.to_seq,
        "packs_written": packs_done.load(Ordering::Relaxed),
        "raw_bytes": total_raw_bytes.load(Ordering::Relaxed),
        "compressed_bytes": total_comp_bytes.load(Ordering::Relaxed),
        "updated_at": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
    }))
    .map_err(|e| e.to_string())?;
    store
        .put("manifest.json", manifest, "application/json")
        .await?;

    info!("backfill complete!");
    Ok(())
}

#[derive(Default)]
struct XrplaPendingState {
    pending: BTreeMap<u32, BTreeMap<u32, BinaryLedger>>,
    completed_pack_bases: HashSet<u32>,
}

async fn xrpla_pack_exists_complete<S: TailPackStore>(
    store: &S,
    pack_prefix: &str,
    acct_prefix: &str,
    tx_prefix: &str,
    base: u32,
) -> Result<bool, String> {
    let pack_key = format!("{pack_prefix}/{base:09}.cpack");
    let idx_key = format!("{acct_prefix}/{base:09}.roar.zst");
    let tx_key = format!("{tx_prefix}/{base:09}.txfp.zst");
    Ok(store.exists(&pack_key).await?
        && store.exists(&idx_key).await?
        && store.exists(&tx_key).await?)
}

fn collect_ready_xrpla_buckets(
    pending: &mut BTreeMap<u32, BTreeMap<u32, BinaryLedger>>,
    completed_pack_bases: &mut HashSet<u32>,
    ledgers: Vec<BinaryLedger>,
    min_target: u32,
    max_target: u32,
    pack_size: u32,
) -> Vec<(u32, Vec<BinaryLedger>)> {
    for bl in ledgers {
        if bl.seq < min_target || bl.seq > max_target {
            continue;
        }
        let base = (bl.seq / pack_size) * pack_size;
        if completed_pack_bases.contains(&base) {
            continue;
        }
        pending.entry(base).or_default().insert(bl.seq, bl);
    }
    let ready_bases: Vec<u32> = pending
        .iter()
        .filter(|(&base, m)| {
            let expected_start = base.max(min_target);
            let expected_end = base.saturating_add(pack_size - 1).min(max_target);
            let expected_len = (expected_end.saturating_sub(expected_start) + 1) as usize;
            m.len() == expected_len
        })
        .map(|(&b, _)| b)
        .collect();
    ready_bases
        .into_iter()
        .filter_map(|b| {
            completed_pack_bases.insert(b);
            pending.remove(&b).map(|m| (b, m.into_values().collect()))
        })
        .collect()
}

async fn finish_xrpla_bootstrap(
    handles: Vec<tokio::task::JoinHandle<Result<(), String>>>,
    pending_shared: &tokio::sync::Mutex<XrplaPendingState>,
) -> Result<(), String> {
    let mut first_err: Option<String> = None;
    for h in handles {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                warn!(err = %e, "xrpla bootstrap worker failed");
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(e) => {
                warn!(err = %e, "xrpla bootstrap worker join error");
                if first_err.is_none() {
                    first_err = Some(format!("xrpla worker join error: {e}"));
                }
            }
        }
    }
    if let Some(e) = first_err {
        return Err(e);
    }
    let state = pending_shared.lock().await;
    if !state.pending.is_empty() {
        let summary: Vec<String> = state
            .pending
            .iter()
            .map(|(base, m)| format!("base={base} ({} ledgers)", m.len()))
            .collect();
        return Err(format!(
            "xrpla bootstrap finished with {} incomplete pack bucket(s): {}",
            state.pending.len(),
            summary.join(", ")
        ));
    }
    Ok(())
}

async fn run_xrpla_bootstrap(
    cfg: &Config,
    store: &ObjectStore,
    http: &reqwest::Client,
    codec: Arc<PackCodec>,
) -> Result<(), String> {
    let is_v3 = matches!(*codec, PackCodec::ZstdDict(_, _));
    let pack_prefix = if is_v3 { "ledgers_v3" } else { "ledgers_v2" };
    let acct_prefix = if is_v3 { "acct_idx_v3" } else { "acct_idx_v2" };
    let tx_prefix = if is_v3 { "tx_idx_v3" } else { "tx_idx_v2" };
    let catalog = xrpla::fetch_catalog(http, &cfg.xrpla_mirror).await?;
    let mut ranges = catalog.ranges;
    // Newest-first so recent history becomes live on R2 immediately!
    ranges.reverse();

    let min_target = if cfg.from_seq > 0 {
        cfg.from_seq
    } else {
        catalog.first
    };
    let max_target = if cfg.to_seq > 0 {
        cfg.to_seq
    } else {
        ranges.first().map(|r| r.last).unwrap_or(0)
    };

    info!(
        generation = catalog.generation,
        ranges = ranges.len(),
        from = min_target,
        to = max_target,
        pack_size = cfg.pack_size,
        gzip = cfg.use_gzip,
        "starting zero-trust xrpla -> Challenger R2 Lakehouse v2 bootstrap"
    );

    let t_start = Instant::now();
    let packs_done = Arc::new(AtomicU64::new(0));
    let ledgers_done = Arc::new(AtomicU64::new(0));
    let total_raw = Arc::new(AtomicU64::new(0));
    let total_comp = Arc::new(AtomicU64::new(0));

    let concurrency = cfg.workers.clamp(1, 16);
    let sem = Arc::new(Semaphore::new(concurrency));
    let pending_shared: Arc<tokio::sync::Mutex<XrplaPendingState>> =
        Arc::new(tokio::sync::Mutex::new(XrplaPendingState::default()));
    let mut handles = Vec::new();

    for range in ranges {
        if range.last < min_target || range.first > max_target {
            continue;
        }
        let permit = sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| format!("worker semaphore closed: {e}"))?;
        let cfg_c = cfg.clone();
        let store_c = store.clone();
        let http_c = http.clone();
        let packs_done_c = Arc::clone(&packs_done);
        let ledgers_done_c = Arc::clone(&ledgers_done);
        let total_raw_c = Arc::clone(&total_raw);
        let total_comp_c = Arc::clone(&total_comp);
        let codec_c = Arc::clone(&codec);
        let pending_c = Arc::clone(&pending_shared);

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let dir = xrpla::fetch_xrpp_directory(&http_c, &cfg_c.xrpla_mirror, &range)
                .await
                .map_err(|e| format!("xrpp directory fetch failed for {}: {e}", range.object))?;
            let mut segs = dir.segments;
            segs.reverse();

            for seg in &segs {
                let seg_last = seg.first + seg.count - 1;
                if seg_last < min_target || seg.first > max_target {
                    continue;
                }
                if !cfg_c.overwrite {
                    let b0 = (seg.first.max(min_target) / cfg_c.pack_size) * cfg_c.pack_size;
                    let b1 = (seg_last.min(max_target) / cfg_c.pack_size) * cfg_c.pack_size;
                    let mut all_exist = true;
                    let mut existing_bases = Vec::new();
                    let mut b = b0;
                    while b <= b1 {
                        if xrpla_pack_exists_complete(
                            &store_c,
                            pack_prefix,
                            acct_prefix,
                            tx_prefix,
                            b,
                        )
                        .await
                        .unwrap_or(false)
                        {
                            existing_bases.push(b);
                        } else {
                            all_exist = false;
                        }
                        b += cfg_c.pack_size;
                    }
                    if !existing_bases.is_empty() {
                        let mut pguard = pending_c.lock().await;
                        for eb in existing_bases {
                            pguard.completed_pack_bases.insert(eb);
                            pguard.pending.remove(&eb);
                        }
                    }
                    if all_exist {
                        continue;
                    }
                }

                let seg_bytes = xrpla::fetch_xrpp_segment(&http_c, &cfg_c.xrpla_mirror, &range, seg).await?;
                let seg_digest = seg.digest;
                let ledgers = tokio::task::spawn_blocking(move || {
                    xrpla::decode_xrph_segment(&seg_bytes, &seg_digest)
                })
                .await
                .map_err(|e| e.to_string())??;

                let ready_buckets = {
                    let mut pguard = pending_c.lock().await;
                    let XrplaPendingState {
                        pending,
                        completed_pack_bases,
                    } = &mut *pguard;
                    collect_ready_xrpla_buckets(
                        pending,
                        completed_pack_bases,
                        ledgers,
                        min_target,
                        max_target,
                        cfg_c.pack_size,
                    )
                };

                for (base, bucket) in ready_buckets {
                    {
                        let pack_key = format!("{pack_prefix}/{base:09}.cpack");
                        if !cfg_c.overwrite
                            && xrpla_pack_exists_complete(
                                &store_c,
                                pack_prefix,
                                acct_prefix,
                                tx_prefix,
                                base,
                            )
                            .await?
                        {
                            let mut pguard = pending_c.lock().await;
                            pguard.completed_pack_bases.insert(base);
                            pguard.pending.remove(&base);
                            continue;
                        }
                        let pack_size = cfg_c.pack_size;
                        let zstd_level = cfg_c.zstd_level;
                        let codec_inner = Arc::clone(&codec_c);
                        let (pack_blob, roar_zst, txfp_zst, accounts_cnt, raw_sum, n_ledgers) =
                            tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, usize, u64, usize), String> {
                                use rayon::prelude::*;
                                verify_binary_header_chain(&bucket)?;
                                let per_ledger: Vec<(PackEntry, u64, BTreeSet<[u8; 20]>, Vec<([u8; 8], u32)>, u32)> = bucket
                                    .par_iter()
                                    .map(|bl| -> Result<_, String> {
                                        let mut seen: BTreeSet<[u8; 20]> = BTreeSet::new();
                                        let mut fps: Vec<([u8; 8], u32)> = Vec::with_capacity(bl.txs.len());
                                        for (tx_idx, (tx_b, meta_b)) in bl.txs.iter().enumerate() {
                                            let txh = sha512_half_prefixed(b"TXN\0", tx_b);
                                            let mut p8 = [0u8; 8];
                                            p8.copy_from_slice(&txh[..8]);
                                            fps.push((p8, bl.seq));
                                            collect_tx_affected_accounts(tx_b, meta_b, &mut seen)
                                                .map_err(|e| format!("ledger {} tx[{tx_idx}]: {e}", bl.seq))?;
                                        }
                                        let encoded = encode_binary_ledger(bl);
                                        let len = encoded.len() as u64;
                                        Ok((PackEntry { seq: bl.seq, json_bytes: encoded }, len, seen, fps, bl.seq))
                                    })
                                    .collect::<Result<Vec<_>, String>>()?;
                                let mut entries = Vec::with_capacity(per_ledger.len());
                                let mut roar_idx: BTreeMap<[u8; 20], RoaringBitmap> = BTreeMap::new();
                                let mut all_fps: Vec<([u8; 8], u32)> = Vec::new();
                                let mut raw_sum = 0u64;
                                for (entry, len, seen, mut fps, seq) in per_ledger {
                                    raw_sum += len;
                                    for acct in seen {
                                        roar_idx.entry(acct).or_default().insert(seq);
                                    }
                                    all_fps.append(&mut fps);
                                    entries.push(entry);
                                }
                                all_fps.sort_unstable_by_key(|(p8, _)| *p8);
                                let mut txfp_raw = Vec::with_capacity(12 + all_fps.len() * 12);
                                txfp_raw.extend_from_slice(b"CHALTXFP");
                                txfp_raw.extend_from_slice(&(all_fps.len() as u32).to_le_bytes());
                                for (p8, seq) in &all_fps {
                                    txfp_raw.extend_from_slice(p8);
                                    txfp_raw.extend_from_slice(&seq.to_le_bytes());
                                }
                                let n = entries.len();
                                let pack_blob = encode_pack_with_codec(base, pack_size, &entries, &codec_inner)?;
                                let roar_raw = encode_roaring_account_index(&roar_idx)?;
                                let roar_zst = zstd::encode_all(roar_raw.as_slice(), zstd_level).map_err(|e| e.to_string())?;
                                let txfp_zst = zstd::encode_all(txfp_raw.as_slice(), zstd_level).map_err(|e| e.to_string())?;
                                Ok((pack_blob, roar_zst, txfp_zst, roar_idx.len(), raw_sum, n))
                            })
                            .await
                            .map_err(|e| e.to_string())??;

                        let comp_len = pack_blob.len() as u64;
                        let idx_key = format!("{acct_prefix}/{base:09}.roar.zst");
                        let tx_key = format!("{tx_prefix}/{base:09}.txfp.zst");
                        let (r1, r2, r3) = tokio::join!(
                            store_c.put(&pack_key, pack_blob, "application/octet-stream"),
                            store_c.put(&idx_key, roar_zst, "application/zstd"),
                            store_c.put(&tx_key, txfp_zst, "application/zstd")
                        );
                        r1?;
                        r2?;
                        r3?;

                        let pd = packs_done_c.fetch_add(1, Ordering::Relaxed) + 1;
                        let ld = ledgers_done_c.fetch_add(n_ledgers as u64, Ordering::Relaxed) + n_ledgers as u64;
                        let r_tot = total_raw_c.fetch_add(raw_sum, Ordering::Relaxed) + raw_sum;
                        let c_tot = total_comp_c.fetch_add(comp_len, Ordering::Relaxed) + comp_len;
                        let elapsed = t_start.elapsed().as_secs_f64().max(0.001);
                        let lps = ld as f64 / elapsed;
                        let ratio = if c_tot > 0 { r_tot as f64 / c_tot as f64 } else { 1.0 };

                        info!(
                            pack = %pack_key,
                            ledgers = n_ledgers,
                            accounts = accounts_cnt,
                            comp_kb = comp_len / 1024,
                            ratio = format!("{ratio:.2}x"),
                            lps = format!("{lps:.1}"),
                            packs_done = pd,
                            "repacked verified xrpla -> R2 CHALPACK v2"
                        );

                        if pd.is_multiple_of(5) || pd == 1 {
                            let now_s = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                            let prog_json = serde_json::to_vec_pretty(&json!({
                                "schema": if is_v3 { "challenger-archive-v3" } else { "challenger-archive-v2" },
                                "codec": if is_v3 { "zstd-dict" } else if cfg_c.use_gzip { "gzip" } else { "zstd" },
                                "dict": if is_v3 { Some("dicts/xrpl-v1.zdict") } else { None },
                                "pack_size": cfg_c.pack_size,
                                "from_seq": min_target,
                                "to_seq": max_target,
                                "current_pack_seq": base,
                                "packs_done": pd,
                                "ledgers_done": ld,
                                "raw_bytes": r_tot,
                                "compressed_bytes": c_tot,
                                "compression_ratio": (ratio * 100.0).round() / 100.0,
                                "ledgers_per_sec": (lps * 10.0).round() / 10.0,
                                "updated_at": now_s,
                            }))
                            .unwrap_or_default();
                            if let Some(pf) = &cfg_c.progress_file {
                                let tmp = pf.with_extension("tmp");
                                if tokio::fs::write(&tmp, &prog_json).await.is_ok() {
                                    let _ = tokio::fs::rename(&tmp, pf).await;
                                }
                            }
                            if pd.is_multiple_of(20) || pd == 1 {
                                let _ = store_c.put("manifest.json", prog_json, "application/json").await;
                            }
                        }
                    }
                }
            }
            Ok(())
        }));
    }

    finish_xrpla_bootstrap(handles, &pending_shared).await?;

    info!(
        packs_done = packs_done.load(Ordering::Relaxed),
        ledgers_done = ledgers_done.load(Ordering::Relaxed),
        "xrpla bootstrap complete!"
    );
    Ok(())
}

async fn fetch_ledger_closed_seq(http: &reqwest::Client, rpcs: &[String]) -> Option<u32> {
    let body = json!({ "method": "ledger_closed", "params": [{}] });
    for url in rpcs {
        if let Ok(resp) = http.post(url).json(&body).send().await {
            if resp.status().is_success() {
                if let Ok(v) = resp.json::<Value>().await {
                    if let Some(seq) = v.pointer("/result/ledger_index").and_then(|n| n.as_u64()) {
                        return Some(seq as u32);
                    }
                }
            }
        }
    }
    None
}

fn ledger_json_to_struct(val: &Value, seq: u32) -> Result<BinaryLedger, String> {
    let parse_h32 = |k: &str| -> Result<[u8; 32], String> {
        let s = val
            .get(k)
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("ledger {seq} missing {k}"))?;
        let b = hex::decode(s).map_err(|e| format!("ledger {seq} bad {k}: {e}"))?;
        b.try_into()
            .map_err(|_| format!("ledger {seq} {k} len != 32"))
    };

    let header_hex = val
        .get("ledger_data")
        .and_then(|s| s.as_str())
        .unwrap_or("");
    let header = if !header_hex.is_empty() {
        let h =
            hex::decode(header_hex).map_err(|e| format!("bad ledger_data hex at {seq}: {e}"))?;
        if h.len() != 118 {
            return Err(format!("ledger {seq} header len {} != 118", h.len()));
        }
        if val.get("ledger_hash").is_some() {
            let expected = parse_h32("ledger_hash")?;
            let got = sha512_half_prefixed(b"LWR\0", &h);
            if got != expected {
                return Err(format!(
                    "ledger {seq} ledger_data hash mismatch: got {} expected {}",
                    hex::encode_upper(got),
                    hex::encode_upper(expected)
                ));
            }
        }
        h
    } else {
        // Native Challenger / Bonneville hub returns canonical header fields alongside binary `tx_blob`/`meta`.
        // Reconstruct the exact 118-byte XRPL binary header and verify SHA512Half("LWR\0" || hdr) == ledger_hash.
        let parse_u64 = |k: &str| -> Result<u64, String> {
            val.get(k)
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                })
                .ok_or_else(|| format!("ledger {seq} missing {k}"))
        };
        let coins = parse_u64("total_coins")?;
        let parent_hash = parse_h32("parent_hash")?;
        let tx_hash = parse_h32("transaction_hash")?;
        let account_hash = parse_h32("account_hash")?;
        let parent_close_time = u32::try_from(parse_u64("parent_close_time")?)
            .map_err(|_| format!("ledger {seq} parent_close_time overflow"))?;
        let close_time = u32::try_from(parse_u64("close_time")?)
            .map_err(|_| format!("ledger {seq} close_time overflow"))?;
        let close_time_res = u8::try_from(parse_u64("close_time_resolution")?)
            .map_err(|_| format!("ledger {seq} close_time_resolution overflow"))?;
        let close_flags = u8::try_from(parse_u64("close_flags")?)
            .map_err(|_| format!("ledger {seq} close_flags overflow"))?;

        let mut h = Vec::with_capacity(118);
        h.extend_from_slice(&seq.to_be_bytes());
        h.extend_from_slice(&coins.to_be_bytes());
        h.extend_from_slice(&parent_hash);
        h.extend_from_slice(&tx_hash);
        h.extend_from_slice(&account_hash);
        h.extend_from_slice(&parent_close_time.to_be_bytes());
        h.extend_from_slice(&close_time.to_be_bytes());
        h.push(close_time_res);
        h.push(close_flags);

        if val.get("ledger_hash").is_some() {
            let expected = parse_h32("ledger_hash")?;
            let got = sha512_half_prefixed(b"LWR\0", &h);
            if got != expected {
                return Err(format!(
                    "ledger {seq} reconstructed header hash mismatch: got {} expected {}",
                    hex::encode_upper(got),
                    hex::encode_upper(expected)
                ));
            }
        }
        h
    };
    let mut txs = Vec::new();
    if let Some(arr) = val.get("transactions").and_then(|t| t.as_array()) {
        for (idx, tx) in arr.iter().enumerate() {
            let tx_hex = tx
                .get("tx_blob")
                .and_then(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("ledger {seq} tx[{idx}] missing or empty tx_blob"))?;
            let meta_hex = tx
                .get("meta")
                .or_else(|| tx.get("metaData"))
                .and_then(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("ledger {seq} tx[{idx}] missing or empty meta/metaData"))?;
            let tx_bytes = hex::decode(tx_hex)
                .map_err(|e| format!("ledger {seq} tx[{idx}] invalid tx_blob hex: {e}"))?;
            let meta_bytes = hex::decode(meta_hex)
                .map_err(|e| format!("ledger {seq} tx[{idx}] invalid meta hex: {e}"))?;
            txs.push((tx_bytes, meta_bytes));
        }
    }
    let bl = BinaryLedger { seq, header, txs };
    challenger_archive::export::verify_binary_ledger(&bl, seq, None)?;
    Ok(bl)
}

/// Storage abstraction for `run_live_tail` pack flushes so unit tests can inject
/// targeted PUT/GET/EXISTS failures without real R2 network calls.
trait TailPackStore {
    fn get(
        &self,
        key: &str,
    ) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, String>> + Send;
    fn exists(&self, key: &str) -> impl std::future::Future<Output = Result<bool, String>> + Send;
    fn put(
        &self,
        key: &str,
        body: Vec<u8>,
        content_type: &str,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send;
}

impl TailPackStore for ObjectStore {
    fn get(
        &self,
        key: &str,
    ) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, String>> + Send {
        ObjectStore::get(self, key)
    }

    fn exists(&self, key: &str) -> impl std::future::Future<Output = Result<bool, String>> + Send {
        ObjectStore::exists(self, key)
    }

    fn put(
        &self,
        key: &str,
        body: Vec<u8>,
        content_type: &str,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        ObjectStore::put(self, key, body, content_type)
    }
}

async fn persist_cursor_atomic(cursor_path: &std::path::Path, next_seq: u32) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;

    let tmp_path = cursor_path.with_extension(format!("txt.tmp.{}", std::process::id()));
    let write_res: Result<(), String> = async {
        let mut f = tokio::fs::File::create(&tmp_path)
            .await
            .map_err(|e| format!("create temp cursor {}: {e}", tmp_path.display()))?;
        f.write_all(format!("{next_seq}\n").as_bytes())
            .await
            .map_err(|e| format!("write temp cursor {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .await
            .map_err(|e| format!("sync temp cursor {}: {e}", tmp_path.display()))?;
        Ok(())
    }
    .await;
    if let Err(e) = write_res {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(e);
    }
    if let Err(e) = tokio::fs::rename(&tmp_path, cursor_path).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(format!("rename cursor {}: {e}", cursor_path.display()));
    }
    let parent = cursor_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let dir = tokio::fs::File::open(parent)
        .await
        .map_err(|e| format!("open cursor dir {}: {e}", parent.display()))?;
    dir.sync_all()
        .await
        .map_err(|e| format!("sync cursor dir {}: {e}", parent.display()))?;
    Ok(())
}

/// Loads the live-tail cursor sequence from `cursor_path`.
///
/// Only `ErrorKind::NotFound` is treated as a first run (`Ok(None)`). Any other I/O error
/// or empty/non-numeric/zero content returns an error so the tailer never silently skips
/// history by restarting at the tip.
async fn load_live_tail_cursor(cursor_path: &std::path::Path) -> Result<Option<u32>, String> {
    match tokio::fs::read_to_string(cursor_path).await {
        Ok(txt) => {
            let trimmed = txt.trim();
            if trimmed.is_empty() {
                return Err(format!(
                    "corrupt live-tail cursor {}: file is empty",
                    cursor_path.display()
                ));
            }
            let seq = trimmed.parse::<u32>().map_err(|e| {
                format!(
                    "corrupt live-tail cursor {} ({trimmed:?}): {e}",
                    cursor_path.display()
                )
            })?;
            if seq == 0 {
                return Err(format!(
                    "corrupt live-tail cursor {}: sequence must be > 0",
                    cursor_path.display()
                ));
            }
            Ok(Some(seq))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!(
            "failed to read live-tail cursor {}: {e}",
            cursor_path.display()
        )),
    }
}

/// Checks whether a pack and ALL of its companion index shards already exist in the store
/// (for active-active idempotency). Fails closed on store errors or any missing shard.
async fn pack_already_complete_in_store<S: TailPackStore>(
    store: &S,
    pack_key: &str,
    idx_key: &str,
    tx_key: &str,
    nft_key: Option<&str>,
) -> Result<bool, String> {
    let pack_ok = store
        .get(pack_key)
        .await?
        .is_some_and(|b| b.len() > 100_000);
    if !pack_ok {
        return Ok(false);
    }
    if !store.exists(idx_key).await? {
        return Ok(false);
    }
    if !store.exists(tx_key).await? {
        return Ok(false);
    }
    if let Some(nk) = nft_key {
        if !store.exists(nk).await? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Verifies staged pack completeness, flushes `cpack` + `acct_idx` + `tx_idx` (+ post-XLS-20
/// `nft_idx`) to the store at pack boundaries, and ONLY advances `cursor.txt` atomically
/// (and cleans staged `.bin` files) AFTER every required upload succeeds.
#[allow(clippy::too_many_arguments)]
async fn complete_live_tail_ledger<S: TailPackStore>(
    store: &S,
    staging_dir: &std::path::Path,
    cursor_path: &std::path::Path,
    progress_file: Option<&std::path::Path>,
    codec: &Arc<PackCodec>,
    pack_size: u32,
    zstd_level: i32,
    overwrite: bool,
    cur_seq: u32,
) -> Result<(), String> {
    let next_seq = cur_seq
        .checked_add(1)
        .ok_or_else(|| format!("ledger sequence overflow at {cur_seq}"))?;

    if !next_seq.is_multiple_of(pack_size) {
        persist_cursor_atomic(cursor_path, next_seq).await?;
        return Ok(());
    }

    let (pack_prefix, acct_prefix, tx_prefix) = match codec.as_ref() {
        PackCodec::ZstdDict(_, _) => ("ledgers_v3", "acct_idx_v3", "tx_idx_v3"),
        _ => ("ledgers_v2", "acct_idx_v2", "tx_idx_v2"),
    };

    let base = (cur_seq / pack_size) * pack_size;
    let end_seq = base
        .checked_add(pack_size - 1)
        .ok_or_else(|| format!("pack end overflow for base {base}"))?;
    let mut bucket = Vec::with_capacity(pack_size as usize);
    for s in base..=end_seq {
        let p = staging_dir.join(format!("{s:09}.bin"));
        let raw = tokio::fs::read(&p)
            .await
            .map_err(|e| format!("missing staged ledger {s} ({}): {e}", p.display()))?;
        let bl = match decode_binary_ledger(&raw) {
            Ok(bl) => bl,
            Err(e) => {
                let _ = tokio::fs::remove_file(&p).await;
                return Err(format!("corrupt staged ledger {s}: {e}"));
            }
        };
        if let Err(e) = challenger_archive::export::verify_binary_ledger(&bl, s, None) {
            let _ = tokio::fs::remove_file(&p).await;
            return Err(format!(
                "staged ledger {s} failed cryptographic verification: {e}"
            ));
        }
        bucket.push(bl);
    }

    let pack_key = format!("{pack_prefix}/{base:09}.cpack");
    let idx_key = format!("{acct_prefix}/{base:09}.roar.zst");
    let tx_key = format!("{tx_prefix}/{base:09}.txfp.zst");
    let emit_nft = base.saturating_add(pack_size) > XLS20_ACTIVATION_LEDGER;
    let nft_key = format!("nft_idx_v1/{base:09}.roar.zst");

    // Active-active idempotency: only skip upload if the full pack AND all companion
    // index shards already exist in the store.
    let already_full = !overwrite
        && pack_already_complete_in_store(
            store,
            &pack_key,
            &idx_key,
            &tx_key,
            emit_nft.then_some(nft_key.as_str()),
        )
        .await?;
    if already_full {
        persist_cursor_atomic(cursor_path, next_seq).await?;
        for s in base..=end_seq {
            let _ = tokio::fs::remove_file(staging_dir.join(format!("{s:09}.bin"))).await;
        }
        info!(pack = %pack_key, "pack and all companion shards already uploaded by peer tailer; cleaned staging");
        return Ok(());
    }

    let codec_c = Arc::clone(codec);
    let build_res = tokio::task::spawn_blocking(
        move || -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Option<Vec<u8>>, usize, usize, u64), String> {
            verify_binary_header_chain(&bucket)?;
            let mut entries = Vec::with_capacity(bucket.len());
            let mut roar_idx: BTreeMap<[u8; 20], RoaringBitmap> = BTreeMap::new();
            let mut nft_map: BTreeMap<[u8; 32], RoaringBitmap> = BTreeMap::new();
            let mut all_fps: Vec<([u8; 8], u32)> = Vec::new();
            let mut raw_sum = 0u64;
            for bl in &bucket {
                let mut seen: BTreeSet<[u8; 20]> = BTreeSet::new();
                let mut seen_nfts: BTreeSet<[u8; 32]> = BTreeSet::new();
                let scan_nfts = emit_nft && bl.seq >= XLS20_ACTIVATION_LEDGER;
                for (tx_idx, (tx_b, meta_b)) in bl.txs.iter().enumerate() {
                    let txh = sha512_half_prefixed(b"TXN\0", tx_b);
                    let mut p8 = [0u8; 8];
                    p8.copy_from_slice(&txh[..8]);
                    all_fps.push((p8, bl.seq));
                    collect_tx_affected_accounts(tx_b, meta_b, &mut seen)
                        .map_err(|e| format!("ledger {} tx[{tx_idx}]: {e}", bl.seq))?;
                    if scan_nfts {
                        collect_tx_affected_nfts(tx_b, meta_b, &mut seen_nfts)
                            .map_err(|e| format!("ledger {} tx[{tx_idx}]: {e}", bl.seq))?;
                    }
                }
                for acct in seen {
                    roar_idx.entry(acct).or_default().insert(bl.seq);
                }
                for nft in seen_nfts {
                    nft_map.entry(nft).or_default().insert(bl.seq);
                }
                let encoded = encode_binary_ledger(bl);
                raw_sum += encoded.len() as u64;
                entries.push(PackEntry {
                    seq: bl.seq,
                    json_bytes: encoded,
                });
            }
            all_fps.sort_unstable_by_key(|(p8, _)| *p8);
            let mut txfp_raw = Vec::with_capacity(12 + all_fps.len() * 12);
            txfp_raw.extend_from_slice(b"CHALTXFP");
            txfp_raw.extend_from_slice(&(all_fps.len() as u32).to_le_bytes());
            for (p8, seq) in &all_fps {
                txfp_raw.extend_from_slice(p8);
                txfp_raw.extend_from_slice(&seq.to_le_bytes());
            }
            let pack_blob = encode_pack_with_codec(base, pack_size, &entries, &codec_c)?;
            let roar_raw = encode_roaring_account_index(&roar_idx)?;
            let roar_zst =
                zstd::encode_all(roar_raw.as_slice(), zstd_level).map_err(|e| e.to_string())?;
            let txfp_zst =
                zstd::encode_all(txfp_raw.as_slice(), zstd_level).map_err(|e| e.to_string())?;
            let nfts_cnt = nft_map.len();
            // Always emit a CHALNFT1 shard (even with count = 0) for post-XLS-20
            // packs so presence unambiguously proves "indexed & empty" vs 404.
            let nft_zst = if emit_nft {
                let nft_raw = encode_roaring_nft_index(&nft_map)?;
                Some(
                    zstd::encode_all(nft_raw.as_slice(), zstd_level)
                        .map_err(|e| e.to_string())?,
                )
            } else {
                None
            };
            Ok((
                pack_blob,
                roar_zst,
                txfp_zst,
                nft_zst,
                roar_idx.len(),
                nfts_cnt,
                raw_sum,
            ))
        },
    )
    .await
    .map_err(|e| e.to_string())?;

    let (pack_blob, roar_zst, txfp_zst, nft_zst, accounts_cnt, nfts_cnt, raw_sum) = match build_res
    {
        Ok(v) => v,
        Err(e) => {
            // Invalidate staged files in this pack on header-chain / verification failure so the
            // retry loop re-fetches a clean, consistent chain instead of stalling forever.
            for s in base..=end_seq {
                let _ = tokio::fs::remove_file(staging_dir.join(format!("{s:09}.bin"))).await;
            }
            return Err(e);
        }
    };

    let comp_kb = pack_blob.len() / 1024;
    let ratio = raw_sum as f64 / (pack_blob.len().max(1) as f64);
    let (r1, r2, r3, r4) = tokio::join!(
        store.put(&pack_key, pack_blob, "application/octet-stream"),
        store.put(&idx_key, roar_zst, "application/zstd"),
        store.put(&tx_key, txfp_zst, "application/zstd"),
        async {
            if let Some(blob) = nft_zst {
                store.put(&nft_key, blob, "application/zstd").await
            } else {
                Ok(())
            }
        }
    );
    r1?;
    r2?;
    r3?;
    r4?;

    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let manifest = serde_json::to_vec_pretty(&json!({
        "schema": "challenger-archive-v3",
        "codec": "zstd-dict",
        "dict": "dicts/xrpl-v1.zdict",
        "pack_size": pack_size,
        "latest_pack_seq": base,
        "latest_ledger_seq": cur_seq,
        "updated_at": now_ts,
    }))
    .unwrap_or_default();
    let _ = store
        .put("manifest_v3.json", manifest.clone(), "application/json")
        .await;
    if let Some(pf) = progress_file {
        let _ = tokio::fs::write(pf, &manifest).await;
    }

    // Persist cursor atomically ONLY after all pack & shard PUTs succeeded.
    persist_cursor_atomic(cursor_path, next_seq).await?;

    // Clean up staged .bin files now that R2 has the immutable pack and cursor has advanced.
    for s in base..=end_seq {
        let _ = tokio::fs::remove_file(staging_dir.join(format!("{s:09}.bin"))).await;
    }

    info!(
        pack = %pack_key,
        accounts = accounts_cnt,
        nfts = nfts_cnt,
        comp_kb,
        ratio = format!("{ratio:.2}x"),
        latest_seq = cur_seq,
        "flushed live pack to R2 Lakehouse v3"
    );
    Ok(())
}

/// Ensures a single ledger is durably staged on disk, fetching and verifying it via RPC if absent
/// or corrupt (including decodable-but-invalid `tx_root`/header corruption).
async fn ensure_staged_ledger(
    http: &reqwest::Client,
    rpcs: &[String],
    staging_dir: &std::path::Path,
    seq: u32,
) -> Result<(), String> {
    let bin_path = staging_dir.join(format!("{seq:09}.bin"));
    if let Ok(raw) = tokio::fs::read(&bin_path).await {
        match decode_binary_ledger(&raw)
            .and_then(|bl| challenger_archive::export::verify_binary_ledger(&bl, seq, None))
        {
            Ok(_) => return Ok(()),
            Err(e) => {
                warn!(seq, err = %e, "staged ledger file failed verification; removing and re-fetching from RPC");
                let _ = tokio::fs::remove_file(&bin_path).await;
            }
        }
    }
    let ledger_val = fetch_ledger_rpc(http, rpcs, seq, true).await?;
    let bl = ledger_json_to_struct(&ledger_val, seq)?;
    let encoded = encode_binary_ledger(&bl);
    let tmp = bin_path.with_extension("tmp");
    tokio::fs::write(&tmp, &encoded)
        .await
        .map_err(|e| format!("write staging {seq}: {e}"))?;
    tokio::fs::rename(&tmp, &bin_path)
        .await
        .map_err(|e| format!("rename staging {seq}: {e}"))?;
    Ok(())
}

/// Continuous live tip tailer: polls `--rpc` for newly closed ledgers, stages each
/// verified binary ledger durably on disk, and flushes complete 1,000-ledger `CHALPACK v3`
/// + `RoaringBitmap` + `txfp` shards to R2 as each 1,000-ledger boundary closes.
async fn run_live_tail(
    cfg: &Config,
    store: &ObjectStore,
    http: &reqwest::Client,
    codec: PackCodec,
) -> Result<(), String> {
    let state_dir = cfg
        .state_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("/home/luke/.local/state/challenger-archive/tail"));
    let staging_dir = state_dir.join("staging");
    tokio::fs::create_dir_all(&staging_dir)
        .await
        .map_err(|e| format!("create staging dir: {e}"))?;
    let cursor_path = state_dir.join("cursor.txt");

    let codec = Arc::new(codec);

    let mut next_seq: u32 = match load_live_tail_cursor(&cursor_path).await? {
        Some(seq) => seq,
        None => {
            if cfg.from_seq > 0 {
                cfg.from_seq
            } else {
                let tip = loop {
                    if let Some(s) = fetch_ledger_closed_seq(http, &cfg.rpcs).await {
                        break s;
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                };
                (tip / cfg.pack_size) * cfg.pack_size
            }
        }
    };

    info!(
        next_seq,
        pack_size = cfg.pack_size,
        rpcs = ?cfg.rpcs,
        state_dir = %state_dir.display(),
        "starting live tip tailer -> R2 Lakehouse v3"
    );

    loop {
        let Some(tip_seq) = fetch_ledger_closed_seq(http, &cfg.rpcs).await else {
            warn!("all RPCs unreachable for ledger_closed; retrying in 3s");
            tokio::time::sleep(Duration::from_secs(3)).await;
            continue;
        };

        if next_seq > tip_seq {
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }

        // Catch up closed ledgers one by one.
        while next_seq <= tip_seq {
            let cur_seq = next_seq;
            if let Err(e) = ensure_staged_ledger(http, &cfg.rpcs, &staging_dir, cur_seq).await {
                warn!(seq = cur_seq, err = %e, "failed to stage ledger from RPC; retrying in 3s");
                tokio::time::sleep(Duration::from_secs(3)).await;
                break;
            }

            // At a pack boundary, repair any missing/corrupt earlier staged files before flushing.
            if (cur_seq + 1).is_multiple_of(cfg.pack_size) {
                let base = (cur_seq / cfg.pack_size) * cfg.pack_size;
                let mut repair_failed = false;
                for s in base..cur_seq {
                    if let Err(e) = ensure_staged_ledger(http, &cfg.rpcs, &staging_dir, s).await {
                        warn!(seq = s, err = %e, "failed to repair missing/corrupt staged ledger; retrying in 3s");
                        repair_failed = true;
                        break;
                    }
                }
                if repair_failed {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    break;
                }
            }

            match complete_live_tail_ledger(
                store,
                &staging_dir,
                &cursor_path,
                cfg.progress_file.as_deref(),
                &codec,
                cfg.pack_size,
                cfg.zstd_level,
                cfg.overwrite,
                cur_seq,
            )
            .await
            {
                Ok(()) => {
                    next_seq = cur_seq + 1;
                }
                Err(e) => {
                    warn!(
                        seq = cur_seq,
                        err = %e,
                        "pack flush failed; cursor.txt and staged .bin files preserved for retry in 3s"
                    );
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::{serialize, sf, Currency, Hash192, IouValue, STAmount, STArray};
    use xrpl_crypto::AccountId;

    fn acct(tag: u8) -> AccountId {
        AccountId([tag; 20])
    }

    fn iou_amount(issuer: AccountId) -> STAmount {
        STAmount::Iou {
            value: IouValue {
                mantissa: 1_000_000_000_000_000,
                exponent: -10,
                negative: false,
            },
            currency: Currency::from_iso("USD").unwrap(),
            issuer,
        }
    }

    #[test]
    fn trustset_indexes_low_and_high_limit_issuers_not_previous_fields() {
        let holder = acct(0x11);
        let high_issuer = acct(0x22);
        let low_issuer = acct(0x33);
        let stale_prev = acct(0x44);

        let mut tx = STObject::new();
        tx.insert(sf::TRANSACTION_TYPE, STValue::UInt16(20))
            .unwrap(); // TrustSet
        tx.insert(sf::ACCOUNT, STValue::Account(Some(holder)))
            .unwrap();
        let tx_bytes = serialize(&tx).unwrap();

        let mut new_fields = STObject::new();
        new_fields
            .insert(sf::LOW_LIMIT, STValue::Amount(iou_amount(holder)))
            .unwrap();
        new_fields
            .insert(sf::HIGH_LIMIT, STValue::Amount(iou_amount(high_issuer)))
            .unwrap();

        let mut created_node = STObject::new();
        created_node
            .insert(sf::NEW_FIELDS, STValue::Object(new_fields))
            .unwrap();

        let mut final_fields = STObject::new();
        final_fields
            .insert(sf::LOW_LIMIT, STValue::Amount(iou_amount(low_issuer)))
            .unwrap();

        let mut prev_fields = STObject::new();
        prev_fields
            .insert(sf::ACCOUNT, STValue::Account(Some(stale_prev)))
            .unwrap();

        let mut modified_node = STObject::new();
        modified_node
            .insert(sf::FINAL_FIELDS, STValue::Object(final_fields))
            .unwrap();
        modified_node
            .insert(sf::PREVIOUS_FIELDS, STValue::Object(prev_fields))
            .unwrap();

        let mut nodes = STArray::new();
        nodes.push(sf::CREATED_NODE, created_node).unwrap();
        nodes.push(sf::MODIFIED_NODE, modified_node).unwrap();

        let mut meta = STObject::new();
        meta.insert(sf::AFFECTED_NODES, STValue::Array(nodes))
            .unwrap();
        let meta_bytes = serialize(&meta).unwrap();

        let mut seen = BTreeSet::new();
        collect_tx_affected_accounts(&tx_bytes, &meta_bytes, &mut seen).unwrap();

        assert!(seen.contains(holder.as_bytes()));
        assert!(
            seen.contains(high_issuer.as_bytes()),
            "HighLimit issuer in CreatedNode.NewFields must be indexed"
        );
        assert!(
            seen.contains(low_issuer.as_bytes()),
            "LowLimit issuer in ModifiedNode.FinalFields must be indexed"
        );
        assert!(
            !seen.contains(stale_prev.as_bytes()),
            "PreviousFields account must NOT be indexed"
        );

        // Verify JSON path matches the same semantics.
        let ledger_json = json!({
            "transactions": [{
                "TransactionType": "TrustSet",
                "Account": holder.to_base58(),
                "metaData": {
                    "AffectedNodes": [
                        {
                            "CreatedNode": {
                                "NewFields": {
                                    "LowLimit": { "currency": "USD", "issuer": holder.to_base58(), "value": "100" },
                                    "HighLimit": { "currency": "USD", "issuer": high_issuer.to_base58(), "value": "0" }
                                }
                            }
                        },
                        {
                            "ModifiedNode": {
                                "FinalFields": {
                                    "LowLimit": { "currency": "USD", "issuer": low_issuer.to_base58(), "value": "50" }
                                },
                                "PreviousFields": {
                                    "Account": stale_prev.to_base58()
                                }
                            }
                        }
                    ]
                }
            }]
        });
        let mut json_idx = BTreeMap::new();
        extract_accounts_from_ledger(&ledger_json, 100, &mut json_idx);
        assert!(json_idx.contains_key(&holder.to_base58()));
        assert!(json_idx.contains_key(&high_issuer.to_base58()));
        assert!(json_idx.contains_key(&low_issuer.to_base58()));
        assert!(!json_idx.contains_key(&stale_prev.to_base58()));
    }

    #[test]
    fn failed_tec_dst_tag_needed_does_not_index_untouched_destination() {
        let sender = acct(0x55);
        let dest = acct(0x66);

        let mut tx = STObject::new();
        tx.insert(sf::TRANSACTION_TYPE, STValue::UInt16(0)).unwrap(); // Payment
        tx.insert(sf::ACCOUNT, STValue::Account(Some(sender)))
            .unwrap();
        tx.insert(sf::DESTINATION, STValue::Account(Some(dest)))
            .unwrap();
        let tx_bytes = serialize(&tx).unwrap();

        // Only sender's AccountRoot is modified (for fee deduction); Destination is untouched.
        let mut final_fields = STObject::new();
        final_fields
            .insert(sf::ACCOUNT, STValue::Account(Some(sender)))
            .unwrap();

        let mut modified_node = STObject::new();
        modified_node
            .insert(sf::FINAL_FIELDS, STValue::Object(final_fields))
            .unwrap();

        let mut nodes = STArray::new();
        nodes.push(sf::MODIFIED_NODE, modified_node).unwrap();

        let mut meta = STObject::new();
        meta.insert(sf::TRANSACTION_RESULT, STValue::UInt8(143))
            .unwrap(); // tecDST_TAG_NEEDED
        meta.insert(sf::AFFECTED_NODES, STValue::Array(nodes))
            .unwrap();
        let meta_bytes = serialize(&meta).unwrap();

        let mut seen = BTreeSet::new();
        collect_tx_affected_accounts(&tx_bytes, &meta_bytes, &mut seen).unwrap();

        assert!(seen.contains(sender.as_bytes()));
        assert!(
            !seen.contains(dest.as_bytes()),
            "untouched tx.Destination in failed tecDST_TAG_NEEDED tx must NOT be indexed"
        );

        // Verify JSON path matches the same semantics.
        let ledger_json = json!({
            "transactions": [{
                "TransactionType": "Payment",
                "Account": sender.to_base58(),
                "Destination": dest.to_base58(),
                "metaData": {
                    "TransactionResult": "tecDST_TAG_NEEDED",
                    "AffectedNodes": [{
                        "ModifiedNode": {
                            "FinalFields": {
                                "Account": sender.to_base58()
                            }
                        }
                    }]
                }
            }]
        });
        let mut json_idx = BTreeMap::new();
        extract_accounts_from_ledger(&ledger_json, 200, &mut json_idx);
        assert!(json_idx.contains_key(&sender.to_base58()));
        assert!(!json_idx.contains_key(&dest.to_base58()));
    }

    #[test]
    fn affected_accounts_indexes_offer_and_mpt_issuers() {
        let taker_pays_issuer = acct(0x77);
        let taker_gets_mpt_issuer = acct(0x88);
        let mpt_issuance_issuer = acct(0x99);

        let mut mpt_gets_id = [0u8; 24];
        mpt_gets_id[4..24].copy_from_slice(taker_gets_mpt_issuer.as_bytes());
        let mut mpt_issuance_id = [0u8; 24];
        mpt_issuance_id[4..24].copy_from_slice(mpt_issuance_issuer.as_bytes());

        let mut new_fields = STObject::new();
        new_fields
            .insert(
                sf::TAKER_PAYS,
                STValue::Amount(iou_amount(taker_pays_issuer)),
            )
            .unwrap();
        new_fields
            .insert(
                sf::TAKER_GETS,
                STValue::Amount(STAmount::Mpt {
                    negative: false,
                    value: 42,
                    mpt_id: mpt_gets_id,
                }),
            )
            .unwrap();
        new_fields
            .insert(
                sf::MPTOKEN_ISSUANCE_ID,
                STValue::Hash192(Hash192::from_bytes(mpt_issuance_id)),
            )
            .unwrap();

        let mut created_node = STObject::new();
        created_node
            .insert(sf::NEW_FIELDS, STValue::Object(new_fields))
            .unwrap();

        let mut nodes = STArray::new();
        nodes.push(sf::CREATED_NODE, created_node).unwrap();

        let mut meta = STObject::new();
        meta.insert(sf::AFFECTED_NODES, STValue::Array(nodes))
            .unwrap();

        let mut seen = BTreeSet::new();
        collect_affected_accounts_from_meta(&meta, &mut seen);

        assert!(seen.contains(taker_pays_issuer.as_bytes()));
        assert!(seen.contains(taker_gets_mpt_issuer.as_bytes()));
        assert!(seen.contains(mpt_issuance_issuer.as_bytes()));
    }

    fn build_valid_header_bytes(seq: u32, parent_hash: [u8; 32], tx_root: [u8; 32]) -> Vec<u8> {
        let mut h = Vec::with_capacity(118);
        h.extend_from_slice(&seq.to_be_bytes());
        h.extend_from_slice(&100_000_000_000_000_000u64.to_be_bytes());
        h.extend_from_slice(&parent_hash);
        h.extend_from_slice(&tx_root);
        h.extend_from_slice(&[0xAB; 32]); // account_hash
        h.extend_from_slice(&700_000_000u32.to_be_bytes());
        h.extend_from_slice(&700_000_004u32.to_be_bytes());
        h.push(10);
        h.push(0);
        assert_eq!(h.len(), 118);
        h
    }

    #[test]
    fn ledger_json_rejects_missing_header_malformed_hex_and_tampered_tx_root() {
        let mut roar_idx = BTreeMap::new();

        // 1. Missing ledger_data and missing canonical header fields must return Err.
        let missing_hdr = json!({ "transactions": [] });
        assert!(ledger_json_to_struct(&missing_hdr, 100).is_err());
        assert!(ledger_json_to_binary(&missing_hdr, 100, &mut roar_idx).is_err());

        // Build a valid tx + meta pair and matching 118-byte header.
        let mut tx = STObject::new();
        tx.insert(sf::TRANSACTION_TYPE, STValue::UInt16(0)).unwrap();
        tx.insert(sf::ACCOUNT, STValue::Account(Some(acct(0x11))))
            .unwrap();
        let tx_bytes = serialize(&tx).unwrap();
        let mut meta = STObject::new();
        meta.insert(sf::TRANSACTION_RESULT, STValue::UInt8(0))
            .unwrap();
        let meta_bytes = serialize(&meta).unwrap();
        let tx_root = challenger_archive::export::compute_tx_tree_root(&[(
            tx_bytes.clone(),
            meta_bytes.clone(),
        )])
        .unwrap();
        let header = build_valid_header_bytes(100, [0x01; 32], tx_root);
        let ledger_hash = sha512_half_prefixed(b"LWR\0", &header);

        // 2. Valid ledger_data + tx_blob + metaData succeeds.
        let valid_val = json!({
            "ledger_data": hex::encode_upper(&header),
            "ledger_hash": hex::encode_upper(ledger_hash),
            "transactions": [{
                "tx_blob": hex::encode_upper(&tx_bytes),
                "metaData": hex::encode_upper(&meta_bytes),
            }]
        });
        let bl = ledger_json_to_struct(&valid_val, 100).unwrap();
        assert_eq!(bl.txs.len(), 1);
        assert!(ledger_json_to_binary(&valid_val, 100, &mut roar_idx).is_ok());
        assert!(verify_binary_header_chain(std::slice::from_ref(&bl)).is_ok());

        // 3. Malformed tx_blob or meta hex must return Err (no unwrap_or_default).
        let bad_tx_hex = json!({
            "ledger_data": hex::encode_upper(&header),
            "transactions": [{
                "tx_blob": "ZZZZ_NOT_HEX",
                "meta": hex::encode_upper(&meta_bytes),
            }]
        });
        assert!(ledger_json_to_struct(&bad_tx_hex, 100).is_err());
        assert!(ledger_json_to_binary(&bad_tx_hex, 100, &mut roar_idx).is_err());

        let missing_meta = json!({
            "ledger_data": hex::encode_upper(&header),
            "transactions": [{
                "tx_blob": hex::encode_upper(&tx_bytes),
            }]
        });
        assert!(ledger_json_to_struct(&missing_meta, 100).is_err());
        assert!(ledger_json_to_binary(&missing_meta, 100, &mut roar_idx).is_err());

        // 4. Valid 118-byte header paired with tampered tx_blob must fail tx_root verification.
        let mut tampered_tx = tx_bytes.clone();
        *tampered_tx.last_mut().unwrap() ^= 0xFF;
        let tampered_val = json!({
            "ledger_data": hex::encode_upper(&header),
            "transactions": [{
                "tx_blob": hex::encode_upper(&tampered_tx),
                "meta": hex::encode_upper(&meta_bytes),
            }]
        });
        let err = ledger_json_to_struct(&tampered_val, 100).unwrap_err();
        assert!(
            err.contains("tx-tree root mismatch"),
            "expected tx-tree root mismatch, got: {err}"
        );
        assert!(ledger_json_to_binary(&tampered_val, 100, &mut roar_idx).is_err());

        // 5. verify_binary_header_chain also rejects tampered tx_blob before sealing packs.
        let mut tampered_bl = bl;
        *tampered_bl.txs[0].0.last_mut().unwrap() ^= 0x01;
        let chain_err = verify_binary_header_chain(&[tampered_bl]).unwrap_err();
        assert!(
            chain_err.contains("tx-tree root mismatch"),
            "expected tx-tree root mismatch in chain verify, got: {chain_err}"
        );
    }

    struct MockTailStore {
        objects: std::sync::Mutex<BTreeMap<String, Vec<u8>>>,
        fail_put_prefix: std::sync::Mutex<Option<String>>,
    }

    impl MockTailStore {
        fn new(fail_put_prefix: Option<&str>) -> Self {
            Self {
                objects: std::sync::Mutex::new(BTreeMap::new()),
                fail_put_prefix: std::sync::Mutex::new(fail_put_prefix.map(str::to_owned)),
            }
        }
    }

    impl TailPackStore for MockTailStore {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
            Ok(self.objects.lock().unwrap().get(key).cloned())
        }

        async fn exists(&self, key: &str) -> Result<bool, String> {
            Ok(self.objects.lock().unwrap().contains_key(key))
        }

        async fn put(&self, key: &str, body: Vec<u8>, _content_type: &str) -> Result<(), String> {
            if let Some(ref prefix) = *self.fail_put_prefix.lock().unwrap() {
                if key.starts_with(prefix) {
                    return Err(format!("injected PUT failure for {key}"));
                }
            }
            self.objects.lock().unwrap().insert(key.to_owned(), body);
            Ok(())
        }
    }

    #[tokio::test]
    async fn live_tail_pack_flush_fails_closed_preserves_cursor_and_retries_cleanly() {
        let base: u32 = 80_000_000; // post-XLS-20 so nft_idx_v1 is also required
        let pack_size: u32 = 4;
        let tmp_root = std::env::temp_dir().join(format!(
            "chal-tail-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let staging_dir = tmp_root.join("staging");
        let cursor_path = tmp_root.join("cursor.txt");
        tokio::fs::create_dir_all(&staging_dir).await.unwrap();
        persist_cursor_atomic(&cursor_path, base + pack_size - 1)
            .await
            .unwrap();

        // Build a valid 4-ledger parent_hash chain with empty tx sets.
        let empty_tx_root = challenger_archive::export::compute_tx_tree_root(&[]).unwrap();
        let mut prev_hash = [0x11; 32];
        for s in base..(base + pack_size) {
            let hdr = build_valid_header_bytes(s, prev_hash, empty_tx_root);
            prev_hash = sha512_half_prefixed(b"LWR\0", &hdr);
            let bl = BinaryLedger {
                seq: s,
                header: hdr,
                txs: Vec::new(),
            };
            let p = staging_dir.join(format!("{s:09}.bin"));
            tokio::fs::write(&p, encode_binary_ledger(&bl))
                .await
                .unwrap();
        }

        let codec = Arc::new(PackCodec::ZstdDict(1, Vec::new()));

        // 1. Missing staged file must fail closed without advancing cursor.
        let missing_path = staging_dir.join(format!("{:09}.bin", base + 1));
        let saved_missing = tokio::fs::read(&missing_path).await.unwrap();
        tokio::fs::remove_file(&missing_path).await.unwrap();
        let store_clean = MockTailStore::new(None);
        let miss_err = complete_live_tail_ledger(
            &store_clean,
            &staging_dir,
            &cursor_path,
            None,
            &codec,
            pack_size,
            1,
            false,
            base + pack_size - 1,
        )
        .await
        .unwrap_err();
        assert!(miss_err.contains("missing staged ledger"), "{miss_err}");
        assert_eq!(
            tokio::fs::read_to_string(&cursor_path)
                .await
                .unwrap()
                .trim(),
            (base + pack_size - 1).to_string()
        );
        tokio::fs::write(&missing_path, &saved_missing)
            .await
            .unwrap();

        // 2. Inject PUT failure on tx_idx_v3 -> cursor must NOT advance and staged files stay.
        let store = MockTailStore::new(Some("tx_idx_v3/"));
        let err = complete_live_tail_ledger(
            &store,
            &staging_dir,
            &cursor_path,
            None,
            &codec,
            pack_size,
            1,
            false,
            base + pack_size - 1,
        )
        .await
        .unwrap_err();
        assert!(err.contains("injected PUT failure"), "{err}");
        assert_eq!(
            tokio::fs::read_to_string(&cursor_path)
                .await
                .unwrap()
                .trim(),
            (base + pack_size - 1).to_string(),
            "cursor.txt must not advance past failed pack boundary"
        );
        for s in base..(base + pack_size) {
            assert!(
                staging_dir.join(format!("{s:09}.bin")).exists(),
                "staged ledger {s} must be retained on PUT failure"
            );
        }

        // 3. Even if ledgers_v3/*.cpack (> 100 KB) already exists from a peer, missing tx_idx_v3
        //    must NOT trigger active-active skip.
        store
            .objects
            .lock()
            .unwrap()
            .insert(format!("ledgers_v3/{base:09}.cpack"), vec![0u8; 150_000]);
        *store.fail_put_prefix.lock().unwrap() = None;

        complete_live_tail_ledger(
            &store,
            &staging_dir,
            &cursor_path,
            None,
            &codec,
            pack_size,
            1,
            false,
            base + pack_size - 1,
        )
        .await
        .expect("retry flush should upload all 4 objects and advance cursor");

        {
            let objs = store.objects.lock().unwrap();
            assert!(objs.contains_key(&format!("ledgers_v3/{base:09}.cpack")));
            assert!(objs.contains_key(&format!("acct_idx_v3/{base:09}.roar.zst")));
            assert!(objs.contains_key(&format!("tx_idx_v3/{base:09}.txfp.zst")));
            assert!(objs.contains_key(&format!("nft_idx_v1/{base:09}.roar.zst")));
        }
        assert_eq!(
            tokio::fs::read_to_string(&cursor_path)
                .await
                .unwrap()
                .trim(),
            (base + pack_size).to_string(),
            "cursor.txt must advance only after all 4 objects are flushed"
        );
        for s in base..(base + pack_size) {
            assert!(
                !staging_dir.join(format!("{s:09}.bin")).exists(),
                "staged ledger {s} should be cleaned up after successful flush"
            );
        }

        let _ = tokio::fs::remove_dir_all(&tmp_root).await;
    }

    #[tokio::test]
    async fn live_tail_invalidates_decodable_corrupt_staged_ledgers_on_tx_root_and_chain_error() {
        let base: u32 = 80_000_000;
        let pack_size: u32 = 2;
        let tmp_root = std::env::temp_dir().join(format!(
            "chal-tail-corrupt-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let staging_dir = tmp_root.join("staging");
        let cursor_path = tmp_root.join("cursor.txt");
        tokio::fs::create_dir_all(&staging_dir).await.unwrap();
        persist_cursor_atomic(&cursor_path, base + 1).await.unwrap();

        let empty_tx_root = challenger_archive::export::compute_tx_tree_root(&[]).unwrap();
        let bad_tx_root = [0xFF; 32];

        // 1. Decodable-but-corrupt staged ledger (wrong tx_root) must be rejected & deleted by
        //    ensure_staged_ledger (so it tries to re-fetch instead of caching corruption forever).
        let bad_bl = BinaryLedger {
            seq: base,
            header: build_valid_header_bytes(base, [0x11; 32], bad_tx_root),
            txs: Vec::new(),
        };
        let p0 = staging_dir.join(format!("{base:09}.bin"));
        tokio::fs::write(&p0, encode_binary_ledger(&bad_bl))
            .await
            .unwrap();
        assert!(p0.exists());
        let http = reqwest::Client::new();
        let ensure_err = ensure_staged_ledger(
            &http,
            &["http://127.0.0.1:1".to_owned()],
            &staging_dir,
            base,
        )
        .await
        .unwrap_err();
        assert!(!ensure_err.is_empty());
        assert!(
            !p0.exists(),
            "ensure_staged_ledger must remove decodable-but-corrupt staged ledger"
        );

        // 2. Two individually valid ledgers with a broken parent_hash chain must fail
        //    complete_live_tail_ledger, preserve cursor.txt, and remove staged files for re-fetch.
        let hdr0 = build_valid_header_bytes(base, [0x11; 32], empty_tx_root);
        let hdr1 = build_valid_header_bytes(base + 1, [0x99; 32], empty_tx_root); // wrong parent_hash
        let p1 = staging_dir.join(format!("{:09}.bin", base + 1));
        tokio::fs::write(
            &p0,
            encode_binary_ledger(&BinaryLedger {
                seq: base,
                header: hdr0,
                txs: Vec::new(),
            }),
        )
        .await
        .unwrap();
        tokio::fs::write(
            &p1,
            encode_binary_ledger(&BinaryLedger {
                seq: base + 1,
                header: hdr1,
                txs: Vec::new(),
            }),
        )
        .await
        .unwrap();

        let codec = Arc::new(PackCodec::ZstdDict(1, Vec::new()));
        let store = MockTailStore::new(None);
        let chain_err = complete_live_tail_ledger(
            &store,
            &staging_dir,
            &cursor_path,
            None,
            &codec,
            pack_size,
            1,
            false,
            base + 1,
        )
        .await
        .unwrap_err();
        assert!(
            chain_err.contains("parent_hash"),
            "expected parent_hash error, got: {chain_err}"
        );
        assert_eq!(
            tokio::fs::read_to_string(&cursor_path)
                .await
                .unwrap()
                .trim(),
            (base + 1).to_string(),
            "cursor.txt must not advance on chain verification failure"
        );
        assert!(
            !p0.exists() && !p1.exists(),
            "staged files must be invalidated on chain verification failure"
        );

        let _ = tokio::fs::remove_dir_all(&tmp_root).await;
    }

    #[tokio::test]
    async fn xrpla_bootstrap_propagates_worker_errors_dedups_pending_and_fails_on_leftovers() {
        let mk_ledger = |seq: u32| BinaryLedger {
            seq,
            header: vec![0u8; 118],
            txs: Vec::new(),
        };

        // (1) Worker Err causes finish_xrpla_bootstrap to return Err.
        {
            let pending = tokio::sync::Mutex::new(XrplaPendingState::default());
            let handles = vec![
                tokio::spawn(async { Ok::<(), String>(()) }),
                tokio::spawn(async { Err::<(), String>("dir fetch failed".into()) }),
            ];
            let err = finish_xrpla_bootstrap(handles, &pending).await.unwrap_err();
            assert!(
                err.contains("dir fetch failed"),
                "expected worker error propagation, got: {err}"
            );
        }

        // (2) Duplicate seq ledgers do not trigger premature pack emission; pack emits only
        //     once all distinct expected seqs arrive, and subsequent overlapping ledgers for
        //     completed or pre-existing pack bases are ignored cleanly without leaving leftovers.
        {
            let mut state = XrplaPendingState::default();
            state.completed_pack_bases.insert(96); // pre-populated skipped/existing base on resume
            let ready = collect_ready_xrpla_buckets(
                &mut state.pending,
                &mut state.completed_pack_bases,
                vec![
                    mk_ledger(98),
                    mk_ledger(99),
                    mk_ledger(100),
                    mk_ledger(100),
                    mk_ledger(101),
                    mk_ledger(101),
                ],
                96,
                103,
                4,
            );
            assert!(
                ready.is_empty(),
                "duplicate seqs and pre-completed bases must not trigger premature pack emission"
            );
            assert!(!state.pending.contains_key(&96));
            assert_eq!(state.pending.get(&100).map(|m| m.len()), Some(2));

            let ready2 = collect_ready_xrpla_buckets(
                &mut state.pending,
                &mut state.completed_pack_bases,
                vec![mk_ledger(102), mk_ledger(103)],
                96,
                103,
                4,
            );
            assert_eq!(ready2.len(), 1);
            assert_eq!(ready2[0].0, 100);
            let seqs: Vec<u32> = ready2[0].1.iter().map(|l| l.seq).collect();
            assert_eq!(seqs, vec![100, 101, 102, 103]);
            assert!(state.pending.is_empty());
            assert!(state.completed_pack_bases.contains(&100));

            // Overlapping duplicate ledgers for already-completed base 100 must be ignored.
            let ready3 = collect_ready_xrpla_buckets(
                &mut state.pending,
                &mut state.completed_pack_bases,
                vec![mk_ledger(100), mk_ledger(101)],
                96,
                103,
                4,
            );
            assert!(ready3.is_empty());
            assert!(
                state.pending.is_empty(),
                "completed pack base must not recreate partial bucket"
            );
        }

        // (3) Leftover incomplete buckets in pending_shared cause finish_xrpla_bootstrap to return Err.
        {
            let mut state = XrplaPendingState::default();
            let ready = collect_ready_xrpla_buckets(
                &mut state.pending,
                &mut state.completed_pack_bases,
                vec![mk_ledger(200), mk_ledger(201)],
                200,
                203,
                4,
            );
            assert!(ready.is_empty());
            let pending = tokio::sync::Mutex::new(state);
            let handles = vec![tokio::spawn(async { Ok::<(), String>(()) })];
            let err = finish_xrpla_bootstrap(handles, &pending).await.unwrap_err();
            assert!(
                err.contains("incomplete pack bucket"),
                "expected incomplete bucket error, got: {err}"
            );
        }

        // (4) Resume check requires .cpack AND both companion index objects (.roar.zst + .txfp.zst).
        {
            let store = MockTailStore::new(None);
            let base = 300_000u32;
            store
                .put(
                    &format!("ledgers_v3/{base:09}.cpack"),
                    vec![1],
                    "application/octet-stream",
                )
                .await
                .unwrap();
            assert!(
                !xrpla_pack_exists_complete(&store, "ledgers_v3", "acct_idx_v3", "tx_idx_v3", base)
                    .await
                    .unwrap(),
                "pack with only .cpack must not be treated as complete on resume"
            );
            store
                .put(
                    &format!("acct_idx_v3/{base:09}.roar.zst"),
                    vec![1],
                    "application/zstd",
                )
                .await
                .unwrap();
            assert!(
                !xrpla_pack_exists_complete(&store, "ledgers_v3", "acct_idx_v3", "tx_idx_v3", base)
                    .await
                    .unwrap(),
                "pack missing .txfp.zst must not be treated as complete on resume"
            );
            store
                .put(
                    &format!("tx_idx_v3/{base:09}.txfp.zst"),
                    vec![1],
                    "application/zstd",
                )
                .await
                .unwrap();
            assert!(
                xrpla_pack_exists_complete(&store, "ledgers_v3", "acct_idx_v3", "tx_idx_v3", base)
                    .await
                    .unwrap(),
                "pack with .cpack + .roar.zst + .txfp.zst must be treated as complete on resume"
            );
        }
    }

    #[tokio::test]
    async fn live_tail_cursor_loader_distinguishes_missing_from_corrupt_or_unreadable() {
        let root = std::env::temp_dir().join(format!(
            "chal-cursor-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        tokio::fs::create_dir_all(&root).await.unwrap();

        // 1. Missing file -> Ok(None) (first run).
        let missing = root.join("missing_cursor.txt");
        assert_eq!(load_live_tail_cursor(&missing).await.unwrap(), None);

        // 2. Empty file -> Err.
        let empty = root.join("empty_cursor.txt");
        tokio::fs::write(&empty, b"   \n").await.unwrap();
        let err_empty = load_live_tail_cursor(&empty).await.unwrap_err();
        assert!(
            err_empty.contains("empty"),
            "expected empty cursor error, got: {err_empty}"
        );

        // 3. Non-numeric file -> Err.
        let non_num = root.join("non_numeric_cursor.txt");
        tokio::fs::write(&non_num, b"corrupt-seq\n").await.unwrap();
        let err_num = load_live_tail_cursor(&non_num).await.unwrap_err();
        assert!(
            err_num.contains("corrupt live-tail cursor"),
            "expected parse error, got: {err_num}"
        );

        // 4. Zero sequence -> Err.
        let zero = root.join("zero_cursor.txt");
        tokio::fs::write(&zero, b"0\n").await.unwrap();
        let err_zero = load_live_tail_cursor(&zero).await.unwrap_err();
        assert!(
            err_zero.contains("must be > 0"),
            "expected zero-seq error, got: {err_zero}"
        );

        // 5. Unreadable path (directory at cursor path -> EISDIR, works even as root) -> Err.
        let unreadable = root.join("unreadable_cursor.txt");
        tokio::fs::create_dir_all(&unreadable).await.unwrap();
        let err_unreadable = load_live_tail_cursor(&unreadable).await.unwrap_err();
        assert!(
            err_unreadable.contains("failed to read live-tail cursor"),
            "expected read error, got: {err_unreadable}"
        );

        // 6. Valid persisted cursor round-trips through persist_cursor_atomic -> load_live_tail_cursor.
        let valid = root.join("cursor.txt");
        persist_cursor_atomic(&valid, 95_123_456).await.unwrap();
        assert_eq!(
            load_live_tail_cursor(&valid).await.unwrap(),
            Some(95_123_456)
        );

        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn undecodable_tx_metadata_aborts_pack_and_uploads_nothing() {
        let base: u32 = 80_000_000;
        let pack_size: u32 = 2;
        let tmp_root = std::env::temp_dir().join(format!(
            "chal-undecodable-meta-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let staging_dir = tmp_root.join("staging");
        let cursor_path = tmp_root.join("cursor.txt");
        tokio::fs::create_dir_all(&staging_dir).await.unwrap();
        persist_cursor_atomic(&cursor_path, base + 1).await.unwrap();

        // Build a valid tx blob and a metadata blob containing an unknown field code
        // (type code 15 / extended field 250) so decode_stobject fails while SHAMap hashing succeeds.
        let mut tx = STObject::new();
        tx.insert(sf::TRANSACTION_TYPE, STValue::UInt16(0)).unwrap();
        tx.insert(sf::ACCOUNT, STValue::Account(Some(acct(0x11))))
            .unwrap();
        let tx_bytes = serialize(&tx).unwrap();
        let bad_meta_bytes: Vec<u8> = vec![0xF0, 0xFA, 0x01, 0x02];
        assert!(
            decode_stobject(&bad_meta_bytes).is_err(),
            "test fixture metadata must fail decode_stobject"
        );

        let mut seen_accts = BTreeSet::new();
        assert!(
            collect_tx_affected_accounts(&tx_bytes, &bad_meta_bytes, &mut seen_accts).is_err(),
            "collect_tx_affected_accounts must fail on undecodable metadata"
        );
        let mut seen_nfts = BTreeSet::new();
        assert!(
            collect_tx_affected_nfts(&tx_bytes, &bad_meta_bytes, &mut seen_nfts).is_err(),
            "collect_tx_affected_nfts must fail on undecodable metadata"
        );

        // Stage a hash-consistent 2-ledger pack where ledger `base` contains the undecodable tx meta.
        let txs_0 = vec![(tx_bytes, bad_meta_bytes)];
        let tx_root_0 = challenger_archive::export::compute_tx_tree_root(&txs_0).unwrap();
        let hdr_0 = build_valid_header_bytes(base, [0x11; 32], tx_root_0);
        let hash_0 = sha512_half_prefixed(b"LWR\0", &hdr_0);
        let bl_0 = BinaryLedger {
            seq: base,
            header: hdr_0,
            txs: txs_0,
        };
        // Verify ledger passes cryptographic verification despite undecodable metadata.
        challenger_archive::export::verify_binary_ledger(&bl_0, base, None).unwrap();

        let empty_tx_root = challenger_archive::export::compute_tx_tree_root(&[]).unwrap();
        let hdr_1 = build_valid_header_bytes(base + 1, hash_0, empty_tx_root);
        let bl_1 = BinaryLedger {
            seq: base + 1,
            header: hdr_1,
            txs: Vec::new(),
        };

        tokio::fs::write(
            staging_dir.join(format!("{base:09}.bin")),
            encode_binary_ledger(&bl_0),
        )
        .await
        .unwrap();
        tokio::fs::write(
            staging_dir.join(format!("{:09}.bin", base + 1)),
            encode_binary_ledger(&bl_1),
        )
        .await
        .unwrap();

        let store = MockTailStore::new(None);
        let codec = Arc::new(PackCodec::ZstdDict(1, Vec::new()));
        let err = complete_live_tail_ledger(
            &store,
            &staging_dir,
            &cursor_path,
            None,
            &codec,
            pack_size,
            1,
            false,
            base + 1,
        )
        .await
        .unwrap_err();

        assert!(
            err.contains(&format!("ledger {base} tx[0]")) && err.contains("meta STObject"),
            "expected ledger seq + tx index decode error, got: {err}"
        );
        assert!(
            store.objects.lock().unwrap().is_empty(),
            "no pack or index object may be uploaded when tx/meta decode fails"
        );

        let _ = tokio::fs::remove_dir_all(&tmp_root).await;
    }
}
