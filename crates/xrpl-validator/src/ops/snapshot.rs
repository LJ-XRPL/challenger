//! `challenger snapshot` — Cryptographically verified Bonneville state snapshots (`CHSNAP01`).
//!
//! Exports, verifies (recomputing the full 16-way SHAMap `account_hash` and `LWR\0` header hash),
//! and imports validated ledger snapshots into a fresh `LedgerManager` / `xrpl-bonneville` store.

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use xrpl_crypto::sha512_half;
use xrpl_nodestore::LedgerSnapshot;
use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind, LEDGER_HEADER_HASHED_LEN};

use crate::config::ValidatorConfig;
use crate::error::ValidatorError;
use crate::ledger_store::LedgerManager;
use crate::ops::flag_val;

const SNAPSHOT_MAGIC: &[u8; 8] = b"CHSNAP01";

pub fn help_text() -> &'static str {
    "challenger snapshot — Verified Bonneville state snapshot export/verify/import\n\n\
USAGE:\n  \
  challenger snapshot export --db <DIR> --out <FILE>\n  \
  challenger snapshot verify --file <FILE>\n  \
  challenger snapshot import --file <FILE> --db <DIR>\n"
}

pub fn run(args: &[String]) -> Result<ExitCode, ValidatorError> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{}", help_text());
        return Ok(ExitCode::SUCCESS);
    }
    match args[0].as_str() {
        "export" => {
            let db = PathBuf::from(
                flag_val(&args[1..], "--db")
                    .ok_or_else(|| ValidatorError::Config("--db <DIR> is required".to_owned()))?,
            );
            let out =
                PathBuf::from(flag_val(&args[1..], "--out").ok_or_else(|| {
                    ValidatorError::Config("--out <FILE> is required".to_owned())
                })?);
            let mut cfg = ValidatorConfig::default_for_standalone();
            cfg.resolved_node_db_path = db;
            cfg.start_fresh = false;
            let mut mgr = LedgerManager::open_or_init(&cfg)?;
            let snap = mgr.validated_snapshot()?;
            let count = export_snapshot(&snap, &out)?;
            println!(
                "Exported verified snapshot #{seq} ({hash}) -> {} ({count} state entries)",
                out.display(),
                seq = snap.header.ledger_seq,
                hash = snap.header.hash256()
            );
            Ok(ExitCode::SUCCESS)
        }
        "verify" => {
            let file =
                PathBuf::from(flag_val(&args[1..], "--file").ok_or_else(|| {
                    ValidatorError::Config("--file <FILE> is required".to_owned())
                })?);
            let (snap, count) = load_and_verify_snapshot(&file)?;
            println!(
                "VERIFIED snapshot OK: ledger #{seq} hash={hash} account_hash={} ({count} SLEs)",
                hex::encode_upper(snap.header.account_hash),
                seq = snap.header.ledger_seq,
                hash = snap.header.hash256()
            );
            Ok(ExitCode::SUCCESS)
        }
        "import" => {
            let file =
                PathBuf::from(flag_val(&args[1..], "--file").ok_or_else(|| {
                    ValidatorError::Config("--file <FILE> is required".to_owned())
                })?);
            let db = PathBuf::from(
                flag_val(&args[1..], "--db")
                    .ok_or_else(|| ValidatorError::Config("--db <DIR> is required".to_owned()))?,
            );
            let expected_hash_opt = flag_val(&args[1..], "--expected-hash");
            let allow_unverified = args[1..].iter().any(|a| a == "--allow-unverified-snapshot");
            let expected_hash = match expected_hash_opt {
                Some(raw) => Some(raw.parse::<xrpl_crypto::Hash256>().map_err(|_| {
                    ValidatorError::Config(format!("invalid --expected-hash `{raw}`"))
                })?),
                None if allow_unverified => None,
                None => {
                    return Err(ValidatorError::Config(
                        "snapshot import requires --expected-hash <LEDGER_HASH> as a trust anchor (or --allow-unverified-snapshot for local dev)"
                            .to_owned(),
                    ));
                }
            };
            let (mut snap, count) = load_and_verify_snapshot(&file)?;
            let seq = snap.header.ledger_seq;
            let hash = snap.header.hash256();
            if let Some(exp) = expected_hash {
                if hash != exp {
                    return Err(ValidatorError::Database(format!(
                        "snapshot ledger hash mismatch: got {hash}, expected {exp}"
                    )));
                }
            }
            snap.header.validated = true;
            snap.header.accepted = true;
            fs::create_dir_all(&db)?;
            let mut cfg = ValidatorConfig::default_for_standalone();
            cfg.resolved_node_db_path = db.clone();
            cfg.start_fresh = true;
            let mut mgr = LedgerManager::open_or_init(&cfg)?;
            mgr.store_acquired_ledger(snap.header, snap.state_map, snap.tx_map)?;
            mgr.mark_validated(hash, seq)?;
            println!(
                "Imported verified snapshot #{seq} ({hash}, {count} SLEs) into {}",
                db.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        other => Err(ValidatorError::Config(format!(
            "unknown `snapshot` subcommand `{other}` (expected export | verify | import)"
        ))),
    }
}

/// Writes `snap` to `out_path` in the `CHSNAP01` format with trailing integrity checksum.
pub fn export_snapshot(snap: &LedgerSnapshot, out_path: &Path) -> Result<usize, ValidatorError> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let header_raw = snap.header.encode_raw(false);
    let entries: Vec<([u8; 32], Vec<u8>)> = snap
        .state_map
        .iter()
        .map(|(k, v)| (*k, v.to_vec()))
        .collect();

    let mut payload = Vec::with_capacity(8 + 4 + header_raw.len() + 8 + entries.len() * 128);
    payload.extend_from_slice(SNAPSHOT_MAGIC);
    payload.extend_from_slice(&(header_raw.len() as u32).to_be_bytes());
    payload.extend_from_slice(&header_raw);
    payload.extend_from_slice(&(entries.len() as u64).to_be_bytes());
    for (k, v) in &entries {
        payload.extend_from_slice(k);
        payload.extend_from_slice(&(v.len() as u32).to_be_bytes());
        payload.extend_from_slice(v);
    }
    let checksum = sha512_half(&payload);

    let mut tmp_os = out_path.as_os_str().to_os_string();
    tmp_os.push(".chsnap.tmp");
    let tmp_path = PathBuf::from(tmp_os);
    {
        let mut writer = BufWriter::new(File::create(&tmp_path)?);
        writer.write_all(&payload)?;
        writer.write_all(&checksum)?;
        writer.flush()?;
        writer
            .into_inner()
            .map_err(|e| ValidatorError::Io(e.into_error()))?
            .sync_all()?;
    }
    fs::rename(&tmp_path, out_path)?;
    Ok(entries.len())
}

/// Fast-bootstraps an empty `db_dir` from a local `CHSNAP01` file or HTTP(S) URL
/// (optionally `.zst`-compressed, decompressed via `zstd -d`), verifying the file checksum,
/// `LWR\0` header hash, and full 16-way SHAMap `account_hash` before importing.
///
/// Returns `Ok(None)` if `db_dir` already contains a persisted `validated.dat` (idempotent).
pub fn bootstrap_snapshot_into_db(
    source: &str,
    db_dir: &Path,
) -> Result<Option<(u32, xrpl_crypto::Hash256, usize)>, ValidatorError> {
    if db_dir.join("validated.dat").exists() {
        return Ok(None);
    }
    fs::create_dir_all(db_dir)?;

    let is_url = source.starts_with("http://") || source.starts_with("https://");
    let is_zst = source.ends_with(".zst");
    let mut temp_files: Vec<PathBuf> = Vec::new();

    let raw_path = if is_url {
        let dl_path = db_dir.join(if is_zst {
            ".bootstrap.chsnap.zst.tmp"
        } else {
            ".bootstrap.chsnap.tmp"
        });
        let status = std::process::Command::new("curl")
            .args(["-fsSL", "--retry", "3", "-o"])
            .arg(&dl_path)
            .arg(source)
            .status()
            .map_err(|e| ValidatorError::Config(format!("failed to launch curl: {e}")))?;
        if !status.success() {
            let _ = fs::remove_file(&dl_path);
            return Err(ValidatorError::Config(format!(
                "failed to download bootstrap snapshot from {source} (curl exit {status})"
            )));
        }
        temp_files.push(dl_path.clone());
        dl_path
    } else {
        PathBuf::from(source)
    };

    let chsnap_path = if is_zst {
        let dec_path = db_dir.join(".bootstrap.chsnap.dec.tmp");
        let status = std::process::Command::new("zstd")
            .args(["-d", "-f", "-q", "-o"])
            .arg(&dec_path)
            .arg(&raw_path)
            .status()
            .map_err(|e| ValidatorError::Config(format!("failed to launch zstd: {e}")))?;
        if !status.success() {
            for f in &temp_files {
                let _ = fs::remove_file(f);
            }
            let _ = fs::remove_file(&dec_path);
            return Err(ValidatorError::Config(format!(
                "failed to decompress .zst snapshot {source} (zstd exit {status})"
            )));
        }
        temp_files.push(dec_path.clone());
        dec_path
    } else {
        raw_path
    };

    let result = (|| -> Result<(u32, xrpl_crypto::Hash256, usize), ValidatorError> {
        let (snap, count) = load_and_verify_snapshot(&chsnap_path)?;
        let seq = snap.header.ledger_seq;
        let hash = snap.header.hash256();
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = db_dir.to_path_buf();
        cfg.start_fresh = true;
        let mut mgr = LedgerManager::open_or_init(&cfg)?;
        mgr.store_acquired_ledger(snap.header, snap.state_map, snap.tx_map)?;
        mgr.mark_validated(hash, seq)?;
        Ok((seq, hash, count))
    })();

    for f in temp_files {
        let _ = fs::remove_file(f);
    }

    result.map(Some)
}

/// Loads a `CHSNAP01` file, verifies file checksum, `LWR\0` header hash, and full 16-way SHAMap
/// `account_hash` root, returning the verified [`LedgerSnapshot`].
pub fn load_and_verify_snapshot(path: &Path) -> Result<(LedgerSnapshot, usize), ValidatorError> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut all = Vec::new();
    reader.read_to_end(&mut all)?;
    if all.len() < 8 + 4 + LEDGER_HEADER_HASHED_LEN + 8 + 32 {
        return Err(ValidatorError::Database(
            "snapshot file truncated".to_owned(),
        ));
    }
    let split = all.len() - 32;
    let (body, footer) = all.split_at(split);
    if &body[0..8] != SNAPSHOT_MAGIC {
        return Err(ValidatorError::Database(
            "invalid snapshot magic (expected CHSNAP01)".to_owned(),
        ));
    }
    let expected_sum = sha512_half(body);
    if footer != expected_sum {
        return Err(ValidatorError::Database(
            "snapshot integrity checksum mismatch".to_owned(),
        ));
    }

    let mut pos = 8usize;
    let hdr_len = u32::from_be_bytes(
        body.get(pos..pos + 4)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| ValidatorError::Database("truncated snapshot header length".to_owned()))?,
    ) as usize;
    pos += 4;
    let hdr_end = pos
        .checked_add(hdr_len)
        .filter(|&end| end.checked_add(8).is_some_and(|n| n <= body.len()))
        .ok_or_else(|| ValidatorError::Database("corrupt snapshot header length".to_owned()))?;
    let header = LedgerHeader::decode_raw(&body[pos..hdr_end], false)?;
    pos = hdr_end;

    let count = usize::try_from(u64::from_be_bytes(
        body.get(pos..pos + 8)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| ValidatorError::Database("truncated snapshot entry count".to_owned()))?,
    ))
        .map_err(|_| ValidatorError::Database("corrupt snapshot entry count".to_owned()))?;
    pos += 8;

    let mut state_map = SHAMap::new(SHAMapKind::State);
    for _ in 0..count {
        if body.len().saturating_sub(pos) < 36 {
            return Err(ValidatorError::Database(
                "truncated snapshot entry".to_owned(),
            ));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&body[pos..pos + 32]);
        pos += 32;
        let vlen = u32::from_be_bytes(
            body.get(pos..pos + 4)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| ValidatorError::Database("truncated snapshot value length".to_owned()))?,
        ) as usize;
        pos += 4;
        let val_end = pos
            .checked_add(vlen)
            .filter(|&end| end <= body.len())
            .ok_or_else(|| ValidatorError::Database("truncated snapshot value".to_owned()))?;
        state_map.upsert(key, body[pos..val_end].to_vec())?;
        pos = val_end;
    }
    if pos != body.len() {
        return Err(ValidatorError::Database(
            "trailing unparsed bytes in snapshot".to_owned(),
        ));
    }

    let recomputed_root = state_map.root_hash();
    if recomputed_root != header.account_hash {
        return Err(ValidatorError::Database(format!(
            "SHAMap account_hash mismatch: recomputed={} header={}",
            hex::encode_upper(recomputed_root),
            hex::encode_upper(header.account_hash)
        )));
    }

    let snap = LedgerSnapshot {
        header,
        state_map,
        tx_map: SHAMap::new(SHAMapKind::TransactionWithMeta),
    };
    Ok((snap, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_export_verify_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!(
            "challenger_snap_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db_dir = dir.join("db");
        let snap_file = dir.join("ledger.chsnap");

        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = db_dir;
        cfg.start_fresh = true;
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let snap = mgr.validated_snapshot().unwrap();
        let orig_hash = snap.header.hash256();

        let count = export_snapshot(&snap, &snap_file).unwrap();
        assert!(count >= 1);

        let (verified, vcount) = load_and_verify_snapshot(&snap_file).unwrap();
        assert_eq!(vcount, count);
        assert_eq!(verified.header.hash256(), orig_hash);

        // Tamper 1 byte -> must fail verification
        let mut bytes = fs::read(&snap_file).unwrap();
        bytes[20] ^= 0xFF;
        fs::write(&snap_file, &bytes).unwrap();
        assert!(load_and_verify_snapshot(&snap_file).is_err());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn bootstrap_snapshot_into_empty_db_is_verified_and_idempotent() {
        let dir = std::env::temp_dir().join(format!(
            "challenger_boot_snap_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let src_db = dir.join("src");
        let dst_db = dir.join("dst");
        let snap_file = dir.join("ledger.chsnap");

        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = src_db;
        cfg.start_fresh = true;
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let snap = mgr.validated_snapshot().unwrap();
        let orig_hash = snap.header.hash256();
        let orig_seq = snap.header.ledger_seq;
        let count = export_snapshot(&snap, &snap_file).unwrap();

        let imported = bootstrap_snapshot_into_db(snap_file.to_str().unwrap(), &dst_db)
            .unwrap()
            .expect("empty db must import snapshot");
        assert_eq!(imported, (orig_seq, orig_hash, count));

        // Second call must be a no-op because validated.dat already exists.
        let second = bootstrap_snapshot_into_db(snap_file.to_str().unwrap(), &dst_db).unwrap();
        assert!(second.is_none());

        let _ = fs::remove_dir_all(dir);
    }
}
