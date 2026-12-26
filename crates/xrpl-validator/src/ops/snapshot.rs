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
/// Maximum allowed snapshot size (compressed download, decompressed output, or on-disk file): 2 GiB.
const MAX_SNAPSHOT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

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
            if has_existing_db_state(&db)? {
                return Err(ValidatorError::Database(format!(
                    "refusing to import snapshot into non-empty database directory `{}`: clear existing Bonneville/NodeStore files first",
                    db.display()
                )));
            }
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
            cfg.start_fresh = false;
            cfg.standalone = false;
            cfg.bootstrap_ledger = Some(hash);
            let mut mgr = LedgerManager::open_or_init(&cfg)?;
            mgr.import_state_snapshot(snap.header, snap.state_map)?;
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

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct ChildGuard(Option<std::process::Child>);

impl ChildGuard {
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.0.as_mut().and_then(|c| c.stdout.take())
    }

    fn wait(mut self) -> std::io::Result<std::process::ExitStatus> {
        self.0.take().expect("child already waited").wait()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn create_unique_temp_file(
    dir: &Path,
    prefix: &str,
    suffix: &str,
) -> Result<(File, TempFileGuard), ValidatorError> {
    let pid = std::process::id();
    for attempt in 0u32..16 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = dir.join(format!("{prefix}.{pid}.{nanos}.{attempt}{suffix}"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => return Ok((file, TempFileGuard(path))),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(ValidatorError::Io(e)),
        }
    }
    Err(ValidatorError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "failed to allocate unique temporary snapshot file",
    )))
}

const DOWNLOAD_MAX_RETRIES: usize = 3;
const DOWNLOAD_RETRY_BASE_BACKOFF: std::time::Duration = if cfg!(test) {
    std::time::Duration::ZERO
} else {
    std::time::Duration::from_millis(500)
};
const DOWNLOAD_RETRY_MAX_BACKOFF: std::time::Duration = std::time::Duration::from_secs(5);

fn is_retryable_download_error(err: &ValidatorError) -> bool {
    match err {
        ValidatorError::Database(_) => false,
        ValidatorError::Config(msg)
            if msg.starts_with("failed to launch curl:")
                || msg.starts_with("failed to capture curl stdout") =>
        {
            false
        }
        ValidatorError::Config(_) => true,
        ValidatorError::Io(io_err) => matches!(
            io_err.kind(),
            std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::BrokenPipe
        ),
        _ => false,
    }
}

fn curl_download_command(source: &str, max_filesize: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new("curl");
    cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-redirs",
        "5",
        "--max-time",
        "300",
        "--max-filesize",
        max_filesize,
        "--",
    ])
    .arg(source)
    .stdout(std::process::Stdio::piped());
    cmd
}

fn download_with_retries<F>(
    dl_path: &Path,
    max_retries: usize,
    attempt_fn: F,
) -> Result<(), ValidatorError>
where
    F: FnMut(&mut File) -> Result<(), ValidatorError>,
{
    download_with_retries_with_backoff(
        dl_path,
        max_retries,
        DOWNLOAD_RETRY_BASE_BACKOFF,
        attempt_fn,
    )
}

fn download_with_retries_with_backoff<F>(
    dl_path: &Path,
    max_retries: usize,
    base_backoff: std::time::Duration,
    mut attempt_fn: F,
) -> Result<(), ValidatorError>
where
    F: FnMut(&mut File) -> Result<(), ValidatorError>,
{
    let mut last_err = None;
    for attempt in 0..=max_retries {
        let mut out_file = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(dl_path)?;
        match attempt_fn(&mut out_file) {
            Ok(()) => return Ok(()),
            Err(e) => {
                drop(out_file);
                let _ = fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(dl_path);
                let retryable = is_retryable_download_error(&e);
                last_err = Some(e);
                if !retryable || attempt >= max_retries {
                    break;
                }
                if !base_backoff.is_zero() {
                    let delay = base_backoff
                        .saturating_mul(1u32 << attempt.min(4))
                        .min(DOWNLOAD_RETRY_MAX_BACKOFF);
                    std::thread::sleep(delay);
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| ValidatorError::Config("snapshot download failed".to_owned())))
}

fn zstd_decompress_command(raw_path: &Path) -> std::process::Command {
    let mut cmd = std::process::Command::new("zstd");
    cmd.args(["-d", "-c", "-q", "--"])
        .arg(raw_path)
        .stdout(std::process::Stdio::piped());
    cmd
}

fn copy_capped<R: Read, W: Write>(
    reader: R,
    writer: &mut W,
    max_bytes: u64,
    label: &str,
) -> Result<u64, ValidatorError> {
    let written = std::io::copy(&mut reader.take(max_bytes + 1), writer)?;
    if written > max_bytes {
        return Err(ValidatorError::Database(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    Ok(written)
}

fn has_existing_db_state(db_dir: &Path) -> std::io::Result<bool> {
    let entries = match fs::read_dir(db_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    for fname in [
        "validated.dat",
        "validated.dat.tmp",
        "journal.log",
        "checkpoint.bin",
        "checkpoint.bin.tmp",
        "nodes.log",
        "nodes.idx",
    ] {
        match fs::symlink_metadata(db_dir.join(fname)) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    if crate::tx_store::TxLedgerStore::has_files(db_dir) {
        return Ok(true);
    }
    for entry in entries {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("objects-") && n.ends_with(".log"))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Fast-bootstraps an empty `db_dir` from a local `CHSNAP01` file or HTTPS URL
/// (optionally `.zst`-compressed, decompressed via `zstd -d -c`), verifying the file checksum,
/// `LWR\0` header hash against `expected_hash`, and full 16-way SHAMap `account_hash` before
/// importing.
///
/// Returns `Ok(None)` if `db_dir` already contains a persisted `validated.dat` (idempotent).
pub fn bootstrap_snapshot_into_db(
    source: &str,
    db_dir: &Path,
    expected_hash: xrpl_crypto::Hash256,
) -> Result<Option<(u32, xrpl_crypto::Hash256, usize)>, ValidatorError> {
    let validated_dat = db_dir.join("validated.dat");
    match fs::symlink_metadata(&validated_dat) {
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(ValidatorError::Io(e)),
    }
    if has_existing_db_state(db_dir)? {
        return Err(ValidatorError::Database(format!(
            "refusing to bootstrap snapshot into non-empty database directory `{}`: clear existing Bonneville/NodeStore files first",
            db_dir.display()
        )));
    }

    let lower = source.to_ascii_lowercase();
    if lower.starts_with("http://") {
        return Err(ValidatorError::Config(
            "plaintext http:// bootstrap snapshot URLs are rejected; use https:// or a local file path"
                .to_owned(),
        ));
    }
    let is_url = lower.starts_with("https://");
    let is_zst = source.ends_with(".zst");
    fs::create_dir_all(db_dir)?;

    let mut _dl_guard: Option<TempFileGuard> = None;
    let raw_path = if is_url {
        let (out_file, dl_guard) = create_unique_temp_file(
            db_dir,
            ".bootstrap.chsnap",
            if is_zst { ".zst.tmp" } else { ".tmp" },
        )?;
        drop(out_file);
        let dl_path = dl_guard.0.clone();
        _dl_guard = Some(dl_guard);
        let max_filesize = MAX_SNAPSHOT_BYTES.to_string();
        download_with_retries(&dl_path, DOWNLOAD_MAX_RETRIES, |out_file| {
            let mut child = ChildGuard::new(
                curl_download_command(source, &max_filesize)
                    .spawn()
                    .map_err(|e| ValidatorError::Config(format!("failed to launch curl: {e}")))?,
            );
            let stdout = child.take_stdout().ok_or_else(|| {
                ValidatorError::Config("failed to capture curl stdout".to_owned())
            })?;
            copy_capped(stdout, out_file, MAX_SNAPSHOT_BYTES, "downloaded snapshot")?;
            let status = child
                .wait()
                .map_err(|e| ValidatorError::Config(format!("failed to wait on curl: {e}")))?;
            if !status.success() {
                if status.code() == Some(63) {
                    return Err(ValidatorError::Database(format!(
                        "downloaded snapshot exceeds maximum allowed size ({MAX_SNAPSHOT_BYTES} bytes)"
                    )));
                }
                return Err(ValidatorError::Config(format!(
                    "failed to download bootstrap snapshot from {source} (curl exit {status})"
                )));
            }
            Ok(())
        })?;
        dl_path
    } else {
        PathBuf::from(source)
    };

    let mut _dec_guard: Option<TempFileGuard> = None;
    let chsnap_path = if is_zst {
        let (mut out_file, dec_guard) =
            create_unique_temp_file(db_dir, ".bootstrap.chsnap", ".dec.tmp")?;
        let dec_path = dec_guard.0.clone();
        _dec_guard = Some(dec_guard);
        let mut child = ChildGuard::new(
            zstd_decompress_command(&raw_path)
                .spawn()
                .map_err(|e| ValidatorError::Config(format!("failed to launch zstd: {e}")))?,
        );
        let stdout = child
            .take_stdout()
            .ok_or_else(|| ValidatorError::Config("failed to capture zstd stdout".to_owned()))?;
        let copy_res = copy_capped(
            stdout,
            &mut out_file,
            MAX_SNAPSHOT_BYTES,
            "decompressed snapshot",
        );
        drop(out_file);
        copy_res?;
        let status = child
            .wait()
            .map_err(|e| ValidatorError::Config(format!("failed to wait on zstd: {e}")))?;
        if !status.success() {
            return Err(ValidatorError::Config(format!(
                "failed to decompress .zst snapshot {source} (zstd exit {status})"
            )));
        }
        dec_path
    } else {
        raw_path
    };

    let result = (|| -> Result<(u32, xrpl_crypto::Hash256, usize), ValidatorError> {
        let (snap, count) = load_and_verify_snapshot(&chsnap_path)?;
        let seq = snap.header.ledger_seq;
        let hash = snap.header.hash256();
        if hash != expected_hash {
            return Err(ValidatorError::Database(format!(
                "bootstrap snapshot ledger hash mismatch: got {hash}, expected {expected_hash}"
            )));
        }
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = db_dir.to_path_buf();
        cfg.start_fresh = false;
        cfg.standalone = false;
        cfg.bootstrap_ledger = Some(expected_hash);
        let mut mgr = LedgerManager::open_or_init(&cfg)?;
        mgr.import_state_snapshot(snap.header, snap.state_map)?;
        mgr.mark_validated(hash, seq)?;
        Ok((seq, hash, count))
    })();

    if result.is_err() {
        let _ = fs::remove_file(&validated_dat);
    }

    result.map(Some)
}

/// Loads a `CHSNAP01` file, verifies file checksum, `LWR\0` header hash, and full 16-way SHAMap
/// `account_hash` root, returning the verified [`LedgerSnapshot`].
pub fn load_and_verify_snapshot(path: &Path) -> Result<(LedgerSnapshot, usize), ValidatorError> {
    let file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len > MAX_SNAPSHOT_BYTES {
        return Err(ValidatorError::Database(format!(
            "snapshot file size ({file_len} bytes) exceeds maximum allowed ({MAX_SNAPSHOT_BYTES} bytes)"
        )));
    }
    let mut reader = BufReader::new(file).take(MAX_SNAPSHOT_BYTES + 1);
    let mut all = Vec::new();
    reader.read_to_end(&mut all)?;
    if (all.len() as u64) > MAX_SNAPSHOT_BYTES {
        return Err(ValidatorError::Database(format!(
            "snapshot file exceeds maximum allowed size ({MAX_SNAPSHOT_BYTES} bytes)"
        )));
    }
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
            .ok_or_else(|| {
                ValidatorError::Database("truncated snapshot header length".to_owned())
            })?,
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
                .ok_or_else(|| {
                    ValidatorError::Database("truncated snapshot value length".to_owned())
                })?,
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

        let imported = bootstrap_snapshot_into_db(snap_file.to_str().unwrap(), &dst_db, orig_hash)
            .unwrap()
            .expect("empty db must import snapshot");
        assert_eq!(imported, (orig_seq, orig_hash, count));

        // Second call must be a no-op because validated.dat already exists.
        let second =
            bootstrap_snapshot_into_db(snap_file.to_str().unwrap(), &dst_db, orig_hash).unwrap();
        assert!(second.is_none());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn bootstrap_snapshot_rejects_mismatched_expected_hash() {
        let dir = std::env::temp_dir().join(format!(
            "challenger_boot_mismatch_{}_{}",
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
        let wrong_hash = xrpl_crypto::Hash256([0xFF; 32]);
        assert_ne!(snap.header.hash256(), wrong_hash);
        export_snapshot(&snap, &snap_file).unwrap();

        let err = bootstrap_snapshot_into_db(snap_file.to_str().unwrap(), &dst_db, wrong_hash)
            .expect_err("mismatched expected hash must fail closed");
        assert!(
            err.to_string().contains("mismatch"),
            "unexpected error: {err}"
        );
        assert!(
            !dst_db.join("validated.dat").exists(),
            "validated.dat must not be created on hash mismatch"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn bootstrap_snapshot_rejects_plaintext_http_url() {
        let dir = std::env::temp_dir().join(format!(
            "challenger_boot_http_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let dst_db = dir.join("dst");
        let err = bootstrap_snapshot_into_db(
            "http://example.invalid/ledger.chsnap",
            &dst_db,
            xrpl_crypto::Hash256([0x11; 32]),
        )
        .expect_err("plaintext http:// URL must be rejected");
        assert!(
            err.to_string().contains("http://"),
            "unexpected error: {err}"
        );
        assert!(!dst_db.join("validated.dat").exists());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn load_and_verify_snapshot_rejects_oversized_file() {
        let dir = std::env::temp_dir().join(format!(
            "challenger_snap_oversize_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let big_file = dir.join("oversized.chsnap");
        let f = File::create(&big_file).unwrap();
        // Sparse file exceeding MAX_SNAPSHOT_BYTES; rejected via metadata before allocation.
        f.set_len(MAX_SNAPSHOT_BYTES + 1).unwrap();
        drop(f);

        let err = load_and_verify_snapshot(&big_file)
            .expect_err("oversized snapshot file must be rejected before full allocation");
        assert!(
            err.to_string().contains("exceeds maximum allowed"),
            "unexpected error: {err}"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn bootstrap_snapshot_with_nonzero_tx_hash_and_failed_retry() {
        let dir = std::env::temp_dir().join(format!(
            "challenger_boot_nonzero_tx_{}_{}",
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
        let mut snap = mgr.validated_snapshot().unwrap();
        // Simulate a real validated ledger with a non-zero tx_hash while CHSNAP01 carries state_map only.
        snap.header.ledger_seq = 42;
        snap.header.tx_hash = [0xAB; 32];
        snap.header.hash = xrpl_shamap::compute_ledger_header_hash(&snap.header);
        let expected_hash = snap.header.hash256();
        let count = export_snapshot(&snap, &snap_file).unwrap();

        // First attempt fails (wrong expected hash) and must NOT leave validated.dat behind.
        let wrong_hash = xrpl_crypto::Hash256([0xCC; 32]);
        assert!(
            bootstrap_snapshot_into_db(snap_file.to_str().unwrap(), &dst_db, wrong_hash).is_err()
        );
        assert!(!dst_db.join("validated.dat").exists());

        // Retry with the true expected hash must succeed and persist a bootable Bonneville DB.
        let imported =
            bootstrap_snapshot_into_db(snap_file.to_str().unwrap(), &dst_db, expected_hash)
                .expect("retry after failed import must succeed")
                .expect("empty db must import snapshot");
        assert_eq!(imported, (42, expected_hash, count));
        assert!(dst_db.join("validated.dat").exists());

        // Re-opening dst_db via LedgerManager::open_or_init must boot on ledger #42.
        let mut reopen_cfg = ValidatorConfig::default_for_standalone();
        reopen_cfg.resolved_node_db_path = dst_db;
        reopen_cfg.start_fresh = false;
        let reopened = LedgerManager::open_or_init(&reopen_cfg).unwrap();
        assert_eq!(reopened.validated(), (42, expected_hash));
        assert!(reopened.get_header(&expected_hash).is_some());
        // State-only snapshot with non-zero tx_hash must NOT fabricate an empty tx_map in
        // flat_tx_cache, and off-loop history loaders must report unavailable (None), not badSyntax.
        assert!(reopened.get_resident_tx_map(&expected_hash).is_none());
        assert!(reopened
            .get_cached_header_and_tx_map(&expected_hash)
            .is_none());
        assert!(reopened
            .get_header_and_tx_map(&expected_hash)
            .unwrap()
            .is_none());
        assert!(crate::rpc::history::load_tx_map_if_available(
            reopened.tx_store().as_ref(),
            &expected_hash.0,
        )
        .unwrap()
        .is_none());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn snapshot_import_and_bootstrap_refuse_non_empty_bonneville_db() {
        let dir = std::env::temp_dir().join(format!(
            "challenger_snap_nonempty_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let src_db = dir.join("src");
        let stale_db = dir.join("stale");
        let snap_file = dir.join("ledger.chsnap");

        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = src_db;
        cfg.start_fresh = true;
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let snap = mgr.validated_snapshot().unwrap();
        let orig_hash = snap.header.hash256();
        export_snapshot(&snap, &snap_file).unwrap();

        // Populate stale_db with a Bonneville journal.log (no validated.dat).
        fs::create_dir_all(&stale_db).unwrap();
        fs::write(stale_db.join("journal.log"), b"stale").unwrap();

        let boot_err =
            bootstrap_snapshot_into_db(snap_file.to_str().unwrap(), &stale_db, orig_hash)
                .expect_err("bootstrap_snapshot_into_db must refuse non-empty Bonneville DB");
        assert!(
            boot_err.to_string().contains("non-empty"),
            "unexpected error: {boot_err}"
        );

        let import_args = vec![
            "import".to_owned(),
            "--file".to_owned(),
            snap_file.to_string_lossy().into_owned(),
            "--db".to_owned(),
            stale_db.to_string_lossy().into_owned(),
            "--allow-unverified-snapshot".to_owned(),
        ];
        let import_err =
            run(&import_args).expect_err("snapshot import must refuse non-empty Bonneville DB");
        assert!(
            import_err.to_string().contains("non-empty"),
            "unexpected error: {import_err}"
        );

        // Also detect Bonneville objects-*.log segments.
        let seg_db = dir.join("seg");
        fs::create_dir_all(&seg_db).unwrap();
        fs::write(seg_db.join("objects-000001.log"), b"stale").unwrap();
        assert!(has_existing_db_state(&seg_db).unwrap());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn curl_and_zstd_commands_use_option_separator_and_streaming_cap() {
        let curl = curl_download_command("https://example.invalid/snap.zst", "1024");
        let curl_args: Vec<&str> = curl.get_args().map(|a| a.to_str().unwrap()).collect();
        assert!(
            !curl_args.contains(&"-o"),
            "curl must stream to stdout, not -o"
        );
        assert!(
            !curl_args.contains(&"--retry"),
            "curl must not use --retry on piped stdout; retries are handled in Rust"
        );
        assert!(curl_args.windows(2).any(|w| w == ["--max-redirs", "5"]));
        assert_eq!(
            curl_args.get(curl_args.len().saturating_sub(2)..),
            Some(["--", "https://example.invalid/snap.zst"].as_slice())
        );

        let zstd = zstd_decompress_command(Path::new("-leading-dash.chsnap.zst"));
        let zstd_args: Vec<&str> = zstd.get_args().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(
            zstd_args.get(zstd_args.len().saturating_sub(2)..),
            Some(["--", "-leading-dash.chsnap.zst"].as_slice())
        );

        let mut sink = Vec::new();
        assert_eq!(
            copy_capped(&[0x55u8; 8][..], &mut sink, 8, "test").unwrap(),
            8
        );
        sink.clear();
        let err = copy_capped(&[0x55u8; 9][..], &mut sink, 8, "downloaded snapshot")
            .expect_err("stream exceeding cap must fail");
        assert!(err.to_string().contains("exceeds maximum allowed size"));
    }

    #[test]
    fn cli_rejects_all_zero_bootstrap_snapshot_hash() {
        let zero = "0000000000000000000000000000000000000000000000000000000000000000";
        assert!(
            crate::config::CliArgs::parse_from(["--bootstrap-snapshot-hash", zero]).is_err(),
            "all-zero --bootstrap-snapshot-hash must be rejected"
        );
        assert!(
            crate::config::CliArgs::parse_from([&format!("--bootstrap-snapshot-hash={zero}")])
                .is_err(),
            "all-zero --bootstrap-snapshot-hash= must be rejected"
        );
    }

    #[test]
    fn download_with_retries_truncates_partial_output_and_caps_attempts() {
        let dir = std::env::temp_dir().join(format!(
            "challenger_snap_retry_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let (f, guard) = create_unique_temp_file(&dir, ".retry", ".tmp").unwrap();
        drop(f);
        let dl_path = guard.0.clone();

        // Fail twice with partial writes, succeed on attempt 3 -> file must contain only attempt 3's bytes.
        let mut attempts = 0usize;
        download_with_retries(&dl_path, DOWNLOAD_MAX_RETRIES, |out| {
            attempts += 1;
            if attempts < 3 {
                out.write_all(b"PARTIAL_GARBAGE")?;
                return Err(ValidatorError::Config(format!(
                    "transient failure {attempts}"
                )));
            }
            out.write_all(b"CLEAN_PAYLOAD")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(attempts, 3);
        assert_eq!(fs::read(&dl_path).unwrap(), b"CLEAN_PAYLOAD");

        // Always failing must run 1 + DOWNLOAD_MAX_RETRIES attempts and return the error.
        let mut fail_attempts = 0usize;
        let err = download_with_retries(&dl_path, DOWNLOAD_MAX_RETRIES, |out| {
            fail_attempts += 1;
            out.write_all(b"STALE")?;
            Err(ValidatorError::Config("always fails".to_owned()))
        })
        .expect_err("exhausted retries must return error");
        assert_eq!(fail_attempts, DOWNLOAD_MAX_RETRIES + 1);
        assert!(err.to_string().contains("always fails"));
        assert!(fs::read(&dl_path).unwrap().is_empty());

        drop(guard);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn download_with_retries_aborts_immediately_on_size_cap_violation() {
        let dir = std::env::temp_dir().join(format!(
            "challenger_snap_cap_abort_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let (f, guard) = create_unique_temp_file(&dir, ".cap", ".tmp").unwrap();
        drop(f);
        let dl_path = guard.0.clone();

        let mut attempts = 0usize;
        let err = download_with_retries(&dl_path, DOWNLOAD_MAX_RETRIES, |out| {
            attempts += 1;
            copy_capped(&[0x55u8; 9][..], out, 8, "downloaded snapshot").map(|_| ())
        })
        .expect_err("size-cap violation must fail");
        assert_eq!(
            attempts, 1,
            "non-transient size-cap error must not be retried"
        );
        assert!(
            err.to_string().contains("exceeds maximum allowed size"),
            "unexpected error: {err}"
        );
        assert!(
            fs::read(&dl_path).unwrap().is_empty(),
            "dl_path must be truncated empty after size-cap failure"
        );

        drop(guard);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn has_existing_db_state_treats_not_found_as_false_and_propagates_io_errors() {
        let dir = std::env::temp_dir().join(format!(
            "challenger_db_state_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        assert!(!has_existing_db_state(&dir.join("missing")).unwrap());

        fs::create_dir_all(&dir).unwrap();
        let not_a_dir = dir.join("regular_file");
        fs::write(&not_a_dir, b"x").unwrap();
        assert!(
            has_existing_db_state(&not_a_dir).is_err(),
            "non-NotFound filesystem errors must propagate instead of returning false"
        );

        let _ = fs::remove_dir_all(dir);
    }
}
