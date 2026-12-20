//! Global 256-Shard `tx` Prefix Index Builder (`CHALTXG1` -> `tx_global/{b0:02x}.idx`).
//!
//! 1-pass scatter over all `tx_idx_v3/{base:09}.txfp.zst` shards into 256 local bucket files
//! keyed by `tx_hash[0]`, followed by parallel rayon sort + 4,096-sub-bucket 16 KB header
//! generation and upload to R2. Relays pre-warm all 256 headers (4 MB total RAM) and resolve
//! ANY unhinted 2013–2026 XRPL tx hash in 1 single ~60 KB R2 Range-GET (~35 ms).

use crate::r2::ObjectStore;
use rayon::prelude::*;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{BufWriter, Cursor, ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tracing::{info, warn};

pub const TXG_MAGIC: &[u8; 8] = b"CHALTXG1";
pub const TXG_VERSION: u32 = 1;
pub const TXG_SUB_BUCKETS: usize = 4096; // 12 bits: (p8[1] << 4) | (p8[2] >> 4)
pub const TXG_HEADER_BYTES: usize = 16 + (TXG_SUB_BUCKETS + 1) * 4; // 16,404 bytes

#[cfg(unix)]
const O_NOFOLLOW: i32 = {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0o100_000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        0o400_000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
};

fn csprng_hex_suffix() -> Result<String, String> {
    let mut buf = [0u8; 16];
    #[cfg(unix)]
    {
        let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
        f.read_exact(&mut buf)
            .map_err(|e| format!("read /dev/urandom: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        h.update(nanos.to_le_bytes());
        h.update(std::process::id().to_le_bytes());
        buf.copy_from_slice(&h.finalize()[..16]);
    }
    Ok(hex::encode(buf))
}

/// Creates a private `0700` temporary work directory with a 128-bit CSPRNG hex suffix.
pub fn create_private_work_dir() -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    for _ in 0..8 {
        let candidate = base.join(format!("challenger-tx-global-{}", csprng_hex_suffix()?));
        let mut builder = DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        builder.mode(0o700);
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "create private work_dir {}: {e}",
                    candidate.display()
                ));
            }
        }
    }
    Err("failed to create unique private work_dir after 8 attempts".into())
}

#[cfg(unix)]
fn current_effective_uid() -> Result<u32, String> {
    #[cfg(target_os = "linux")]
    {
        let status = fs::read_to_string("/proc/self/status")
            .map_err(|e| format!("read /proc/self/status: {e}"))?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let euid_str = rest
                    .split_whitespace()
                    .nth(1)
                    .ok_or_else(|| "malformed Uid line in /proc/self/status".to_string())?;
                return euid_str
                    .parse::<u32>()
                    .map_err(|e| format!("parse euid from /proc/self/status: {e}"));
            }
        }
        Err("missing Uid line in /proc/self/status".into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = std::process::Command::new("id")
            .arg("-u")
            .output()
            .map_err(|e| format!("run id -u: {e}"))?;
        if !out.status.success() {
            return Err("id -u failed".into());
        }
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u32>()
            .map_err(|e| format!("parse id -u output: {e}"))
    }
}

fn prepare_and_verify_work_dir(work_dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(work_dir) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder
                .create(work_dir)
                .map_err(|e| format!("create work_dir {}: {e}", work_dir.display()))?;
        }
        Err(e) => return Err(format!("stat work_dir {}: {e}", work_dir.display())),
    }

    let meta = fs::symlink_metadata(work_dir)
        .map_err(|e| format!("stat work_dir {}: {e}", work_dir.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to use symlink work_dir: {}",
            work_dir.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!(
            "work_dir is not a directory: {}",
            work_dir.display()
        ));
    }
    #[cfg(unix)]
    {
        let euid = current_effective_uid()?;
        if meta.uid() != euid {
            return Err(format!(
                "work_dir {} is owned by uid {}, expected effective uid {}",
                work_dir.display(),
                meta.uid(),
                euid
            ));
        }
        if (meta.mode() & 0o077) != 0 {
            return Err(format!(
                "work_dir {} has overly permissive mode {:o}; expected 0700",
                work_dir.display(),
                meta.mode() & 0o777
            ));
        }
    }
    Ok(())
}

fn open_shard_write(path: &Path) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(O_NOFOLLOW);
    opts.open(path)
        .map_err(|e| format!("open {} for write: {e}", path.display()))
}

fn open_shard_read(path: &Path) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(O_NOFOLLOW);
    opts.open(path)
        .map_err(|e| format!("open {} for read: {e}", path.display()))
}

pub async fn run_build_tx_global(
    store: Arc<ObjectStore>,
    from_seq: u32,
    to_seq: u32,
    work_dir: PathBuf,
    overwrite: bool,
) -> Result<(), String> {
    let t_all = Instant::now();
    prepare_and_verify_work_dir(&work_dir)?;

    let scatter_done_marker = work_dir.join(".scatter_done");
    let scatter_done = match fs::symlink_metadata(&scatter_done_marker) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!(
                "refusing to use symlink marker: {}",
                scatter_done_marker.display()
            ));
        }
        Ok(m) if m.is_file() => true,
        Ok(_) => {
            return Err(format!(
                "scatter_done marker is not a regular file: {}",
                scatter_done_marker.display()
            ));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(format!("stat marker: {e}")),
    };

    if !scatter_done {
        info!(from = from_seq, to = to_seq, dir = %work_dir.display(), "phase 1: scattering tx_idx_v3 into 256 shards");
        let mut writers: Vec<BufWriter<File>> = Vec::with_capacity(256);
        for b0 in 0..256u16 {
            let p = work_dir.join(format!("{b0:02x}.raw"));
            let f = open_shard_write(&p)?;
            writers.push(BufWriter::with_capacity(256 * 1024, f));
        }

        let start_base = ((from_seq.max(32_000)) / 1000) * 1000;
        let end_base = (to_seq / 1000) * 1000;
        const BATCH: u32 = 32;
        let mut base = start_base;
        let mut packs_done: u64 = 0;
        let mut total_txs: u64 = 0;

        while base <= end_base {
            let mut handles = Vec::with_capacity(BATCH as usize);
            for i in 0..BATCH {
                let b = base + i * 1000;
                if b > end_base {
                    break;
                }
                let st = Arc::clone(&store);
                handles.push(tokio::spawn(async move {
                    let key = format!("tx_idx_v3/{b:09}.txfp.zst");
                    for attempt in 1..=3 {
                        match st.get(&key).await {
                            Ok(Some(comp)) => {
                                let raw = tokio::task::spawn_blocking(move || {
                                    const MAX_TXFP_DECOMPRESSED: u64 = 32 * 1024 * 1024;
                                    let dec =
                                        zstd::stream::Decoder::new(Cursor::new(&comp)).ok()?;
                                    let mut buf = Vec::new();
                                    dec.take(MAX_TXFP_DECOMPRESSED + 1)
                                        .read_to_end(&mut buf)
                                        .ok()?;
                                    if buf.len() as u64 > MAX_TXFP_DECOMPRESSED {
                                        return None;
                                    }
                                    Some(buf)
                                })
                                .await
                                .ok()
                                .flatten();
                                return raw;
                            }
                            Ok(None) => return None,
                            Err(e) => {
                                if attempt == 3 {
                                    warn!(key, err = %e, "failed tx_idx_v3 fetch");
                                }
                                tokio::time::sleep(std::time::Duration::from_millis(250 * attempt))
                                    .await;
                            }
                        }
                    }
                    None
                }));
            }

            for h in handles {
                if let Ok(Some(raw)) = h.await {
                    if raw.len() >= 12 && &raw[0..8] == b"CHALTXFP" {
                        let count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
                        let max_end = raw.len().min(12 + count * 12);
                        let mut pos = 12usize;
                        while pos + 12 <= max_end {
                            let rec = &raw[pos..pos + 12];
                            let b0 = rec[0] as usize;
                            writers[b0]
                                .write_all(rec)
                                .map_err(|e| format!("write shard {b0:02x}: {e}"))?;
                            total_txs += 1;
                            pos += 12;
                        }
                        packs_done += 1;
                    }
                }
            }

            base = base.saturating_add(BATCH * 1000);
            if packs_done % 1000 < BATCH as u64 {
                info!(
                    at_seq = base.min(end_base),
                    packs = packs_done,
                    txs = total_txs,
                    elapsed_s = t_all.elapsed().as_secs(),
                    "tx_global scatter progress"
                );
            }
        }

        for w in &mut writers {
            w.flush().map_err(|e| format!("flush shard: {e}"))?;
        }
        drop(writers);
        let mut marker_file = open_shard_write(&scatter_done_marker)?;
        marker_file
            .write_all(format!("{total_txs}\n").as_bytes())
            .map_err(|e| format!("write marker: {e}"))?;
        info!(
            packs = packs_done,
            total_txs,
            elapsed_s = t_all.elapsed().as_secs(),
            "phase 1 scatter complete"
        );
    } else {
        info!("resuming phase 2 (scatter already complete)");
    }

    // Phase 2: Sort each shard in RAM, build 16 KB 4096-sub-bucket header, upload to R2
    let mut uploaded = 0usize;
    for b0 in 0..256u16 {
        let key = format!("tx_global/{b0:02x}.idx");
        let raw_path = work_dir.join(format!("{b0:02x}.raw"));
        if !overwrite && store.exists(&key).await.unwrap_or(false) {
            let _ = fs::remove_file(&raw_path);
            continue;
        }
        match fs::symlink_metadata(&raw_path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to read symlink shard: {}",
                    raw_path.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("stat {}: {e}", raw_path.display())),
        }

        let t_s = Instant::now();
        let raw_path_c = raw_path.clone();
        let (out_bytes, entry_count) =
            tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, usize), String> {
                let mut f = open_shard_read(&raw_path_c)?;
                let mut bytes = Vec::new();
                f.read_to_end(&mut bytes)
                    .map_err(|e| format!("read {}: {e}", raw_path_c.display()))?;
                let n = bytes.len() / 12;
                let mut recs: Vec<([u8; 8], u32)> = Vec::with_capacity(n);
                for i in 0..n {
                    let p = i * 12;
                    let mut p8 = [0u8; 8];
                    p8.copy_from_slice(&bytes[p..p + 8]);
                    let seq = u32::from_le_bytes(bytes[p + 8..p + 12].try_into().unwrap());
                    recs.push((p8, seq));
                }
                recs.par_sort_unstable();
                recs.dedup();
                let count = recs.len();

                // Build 4,096-sub-bucket cumulative offset table (12 bits: p8[1] << 4 | p8[2] >> 4)
                let mut counts = vec![0u32; TXG_SUB_BUCKETS];
                for (p8, _) in &recs {
                    let sb = ((p8[1] as usize) << 4) | ((p8[2] as usize) >> 4);
                    counts[sb] += 1;
                }
                let mut out = Vec::with_capacity(TXG_HEADER_BYTES + count * 12);
                out.extend_from_slice(TXG_MAGIC);
                out.extend_from_slice(&TXG_VERSION.to_le_bytes());
                out.extend_from_slice(&(count as u32).to_le_bytes());
                let mut acc = 0u32;
                for c in counts {
                    out.extend_from_slice(&acc.to_le_bytes());
                    acc += c;
                }
                out.extend_from_slice(&acc.to_le_bytes());
                for (p8, seq) in recs {
                    out.extend_from_slice(&p8);
                    out.extend_from_slice(&seq.to_le_bytes());
                }
                Ok((out, count))
            })
            .await
            .map_err(|e| e.to_string())??;

        let mb = out_bytes.len() as f64 / 1_048_576.0;
        for attempt in 1..=3 {
            match store
                .put(&key, out_bytes.clone(), "application/octet-stream")
                .await
            {
                Ok(()) => break,
                Err(e) if attempt < 3 => {
                    warn!(key, attempt, err = %e, "retrying tx_global PUT");
                    tokio::time::sleep(std::time::Duration::from_secs(2 * attempt)).await;
                }
                Err(e) => return Err(e),
            }
        }
        let _ = fs::remove_file(&raw_path);
        uploaded += 1;
        info!(
            shard = format!("{b0:02x}"),
            entries = entry_count,
            mb = format!("{mb:.2}"),
            ms = t_s.elapsed().as_millis() as u64,
            "uploaded CHALTXG1 shard to R2"
        );
    }

    let _ = fs::remove_file(&scatter_done_marker);
    info!(
        shards_uploaded = uploaded,
        elapsed_secs = t_all.elapsed().as_secs(),
        "ALL_TX_GLOBAL_SHARDS_COMPLETE"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_private_work_dir_creates_unique_0700_dirs() {
        let d1 = create_private_work_dir().expect("create dir 1");
        let d2 = create_private_work_dir().expect("create dir 2");
        assert_ne!(d1, d2, "work dirs must have unpredictable unique names");
        prepare_and_verify_work_dir(&d1).expect("d1 must pass verification");
        prepare_and_verify_work_dir(&d2).expect("d2 must pass verification");

        #[cfg(unix)]
        {
            let m1 = fs::symlink_metadata(&d1).expect("stat d1");
            assert!(!m1.file_type().is_symlink());
            assert!(m1.is_dir());
            assert_eq!(m1.mode() & 0o777, 0o700, "work_dir must be mode 0700");
        }

        let _ = fs::remove_dir_all(&d1);
        let _ = fs::remove_dir_all(&d2);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_work_dir_and_shard_files() {
        use std::os::unix::fs::symlink;

        let real_dir = create_private_work_dir().expect("create real_dir");
        let parent = create_private_work_dir().expect("create parent");
        let link_dir = parent.join("work_link");
        symlink(&real_dir, &link_dir).expect("create dir symlink");

        let err = prepare_and_verify_work_dir(&link_dir).unwrap_err();
        assert!(
            err.contains("symlink"),
            "expected symlink rejection, got: {err}"
        );

        let victim = parent.join("victim.txt");
        fs::write(&victim, b"untouched").expect("write victim");
        let shard_link = real_dir.join("00.raw");
        symlink(&victim, &shard_link).expect("create shard symlink");

        assert!(
            open_shard_write(&shard_link).is_err(),
            "open_shard_write must reject symlink via O_NOFOLLOW"
        );
        assert!(
            open_shard_read(&shard_link).is_err(),
            "open_shard_read must reject symlink via O_NOFOLLOW"
        );
        assert_eq!(
            fs::read(&victim).expect("read victim"),
            b"untouched",
            "symlink target must not be clobbered"
        );

        let _ = fs::remove_dir_all(&real_dir);
        let _ = fs::remove_dir_all(&parent);
    }
}
