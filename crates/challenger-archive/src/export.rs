//! Verifiable Lakehouse -> DuckDB/Parquet JSONL export bridge.
//!
//! Reads `CHALPACK` v2/v3 ledger packs from local disk or Cloudflare R2,
//! cryptographically verifies every ledger's canonical 118-byte header hash
//! (`SHA512Half("LWR\0" || header)`), `parent_hash` chain continuity, and
//! transaction-tree SHAMap root (`MIN\0` / `SND\0` / `TXN\0`) before emitting
//! any rows, and streams normalized flat NDJSON/JSONL records suitable for
//! DuckDB `read_json_auto(...)` -> ZSTD Parquet ingestion.

use crate::binary::{decode_binary_ledger, BinaryLedger};
use crate::pack::{decode_footer, read_ledger_from_pack_with_footer};
use crate::r2::ObjectStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::info;
use xrpl_codec::{
    deserialize as decode_stobject, encode_vl_len_extended, sf, ter_code_to_name, STAmount,
    TransactionType,
};

/// Canonical XRPL binary ledger header length in bytes.
pub const LEDGER_HEADER_LEN: usize = 118;

const SHAMAP_BRANCH_FACTOR: usize = 16;
const SHAMAP_MAX_DEPTH: u8 = 64;

/// Normalized flat transaction row emitted as NDJSON/JSONL for DuckDB/Parquet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportTxRow {
    pub ledger_seq: u32,
    pub close_time: u32,
    pub ledger_hash: String,
    pub tx_hash: String,
    pub tx_type: String,
    pub account: Option<String>,
    pub destination: Option<String>,
    pub fee_drops: Option<u64>,
    pub result_code: String,
    pub verified: bool,
}

/// Verified header metadata extracted from a canonical 118-byte XRPL ledger header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedLedgerHeader {
    pub seq: u32,
    pub close_time: u32,
    pub parent_hash: [u8; 32],
    pub tx_root: [u8; 32],
    pub ledger_hash: [u8; 32],
}

/// Summary counters returned after exporting a range of ledgers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExportStats {
    pub ledgers_exported: u64,
    pub rows_exported: u64,
}

/// Computes `SHA-512Half(prefix || parts...)`.
#[must_use]
pub fn sha512_half_prefixed(prefix: &[u8; 4], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(prefix);
    for p in parts {
        h.update(p);
    }
    let full = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

/// Computes the canonical XRPL transaction hash `SHA512Half("TXN\0" || tx_blob)`.
#[must_use]
pub fn compute_tx_hash(tx_blob: &[u8]) -> [u8; 32] {
    sha512_half_prefixed(b"TXN\0", &[tx_blob])
}

/// Computes the canonical `TransactionWithMeta` SHAMap leaf hash:
/// `SHA512Half("SND\0" || VL(tx_blob) || VL(meta_blob) || tx_hash)`.
pub fn compute_tx_leaf_hash(
    tx_blob: &[u8],
    meta_blob: &[u8],
    tx_hash: &[u8; 32],
) -> Result<[u8; 32], String> {
    let mut payload = Vec::with_capacity(tx_blob.len() + meta_blob.len() + 8);
    encode_vl_len_extended(tx_blob.len(), &mut payload)
        .map_err(|e| format!("VL encode tx_blob failed: {e}"))?;
    payload.extend_from_slice(tx_blob);
    encode_vl_len_extended(meta_blob.len(), &mut payload)
        .map_err(|e| format!("VL encode meta_blob failed: {e}"))?;
    payload.extend_from_slice(meta_blob);
    Ok(sha512_half_prefixed(b"SND\0", &[&payload, tx_hash]))
}

#[inline]
fn select_branch(depth: u8, key: &[u8; 32]) -> usize {
    let byte = key[(depth / 2) as usize];
    let shift = 4 * (1 - (depth % 2));
    usize::from((byte >> shift) & 0x0F)
}

fn compute_shamap_inner_hash(children: &[[u8; 32]; SHAMAP_BRANCH_FACTOR]) -> [u8; 32] {
    if children.iter().all(|h| *h == [0u8; 32]) {
        return [0u8; 32];
    }
    let mut buf = [0u8; SHAMAP_BRANCH_FACTOR * 32];
    for (i, child) in children.iter().enumerate() {
        buf[i * 32..(i + 1) * 32].copy_from_slice(child);
    }
    sha512_half_prefixed(b"MIN\0", &[&buf])
}

fn compute_shamap_subtree(items: &[([u8; 32], [u8; 32])], depth: u8) -> Result<[u8; 32], String> {
    if items.is_empty() {
        return Ok([0u8; 32]);
    }
    if depth > 0 && items.len() == 1 {
        return Ok(items[0].1);
    }
    if depth >= SHAMAP_MAX_DEPTH {
        return Err("duplicate transaction hash in ledger SHAMap".into());
    }
    // `items` is pre-sorted ascending by 32-byte key in `compute_tx_tree_root`, so
    // entries sharing each nibble branch at `depth` form contiguous sub-slices.
    // Recursing over borrowed sub-slices avoids allocating 16 Vecs per recursion level.
    let mut child_hashes = [[0u8; 32]; SHAMAP_BRANCH_FACTOR];
    let mut start = 0usize;
    while start < items.len() {
        let branch = select_branch(depth, &items[start].0);
        let mut end = start + 1;
        while end < items.len() && select_branch(depth, &items[end].0) == branch {
            end += 1;
        }
        child_hashes[branch] = compute_shamap_subtree(&items[start..end], depth + 1)?;
        start = end;
    }
    Ok(compute_shamap_inner_hash(&child_hashes))
}

/// Computes the canonical 32-byte XRPL `TransactionWithMeta` SHAMap root hash
/// (`transaction_hash` field in the 118-byte ledger header).
pub fn compute_tx_tree_root(txs: &[(Vec<u8>, Vec<u8>)]) -> Result<[u8; 32], String> {
    if txs.is_empty() {
        return Ok([0u8; 32]);
    }
    let mut leaves = Vec::with_capacity(txs.len());
    for (tx_blob, meta_blob) in txs {
        let tx_hash = compute_tx_hash(tx_blob);
        let leaf_hash = compute_tx_leaf_hash(tx_blob, meta_blob, &tx_hash)?;
        leaves.push((tx_hash, leaf_hash));
    }
    // Reject duplicate transaction hashes up front before SHAMap recursion to prevent
    // 64-level memory amplification OOM DoS on crafted inputs.
    leaves.sort_unstable_by_key(|(tx_hash, _)| *tx_hash);
    if leaves.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err("duplicate transaction hash in ledger SHAMap".into());
    }
    // Root node in XRPL SHAMap is always an InnerNode at depth 0 (MIN\0).
    compute_shamap_subtree(&leaves, 0)
}

fn parse_header_unchecked(header: &[u8]) -> Result<VerifiedLedgerHeader, String> {
    if header.len() != LEDGER_HEADER_LEN {
        return Err(format!(
            "invalid XRPL ledger header length {} (expected {LEDGER_HEADER_LEN})",
            header.len()
        ));
    }
    let seq = u32::from_be_bytes(
        header[0..4]
            .try_into()
            .map_err(|_| "invalid XRPL ledger header".to_string())?,
    );
    let mut parent_hash = [0u8; 32];
    parent_hash.copy_from_slice(&header[12..44]);
    let mut tx_root = [0u8; 32];
    tx_root.copy_from_slice(&header[44..76]);
    let close_time = u32::from_be_bytes(
        header[112..116]
            .try_into()
            .map_err(|_| "invalid XRPL ledger header".to_string())?,
    );
    let ledger_hash = sha512_half_prefixed(b"LWR\0", &[header]);
    Ok(VerifiedLedgerHeader {
        seq,
        close_time,
        parent_hash,
        tx_root,
        ledger_hash,
    })
}

/// Cryptographically verifies a `BinaryLedger`:
/// 1. Canonical 118-byte header length & embedded `seq == expected_seq == bl.seq`.
/// 2. `parent_hash` continuity against `prev_ledger` when sequential (`seq == prev + 1`).
/// 3. Transaction-tree SHAMap root (`MIN\0` / `SND\0` / `TXN\0`) matches `header[44..76]`.
pub fn verify_binary_ledger(
    bl: &BinaryLedger,
    expected_seq: u32,
    prev_ledger: Option<(u32, [u8; 32])>,
) -> Result<VerifiedLedgerHeader, String> {
    if bl.seq != expected_seq {
        return Err(format!(
            "binary ledger seq {} does not match expected slot seq {expected_seq}",
            bl.seq
        ));
    }
    let hdr = parse_header_unchecked(&bl.header)?;
    if hdr.seq != bl.seq {
        return Err(format!(
            "ledger {} header embedded seq {} mismatch",
            bl.seq, hdr.seq
        ));
    }
    if let Some((prev_seq, prev_hash)) = prev_ledger {
        if bl.seq == prev_seq + 1 && hdr.parent_hash != prev_hash {
            return Err(format!(
                "ledger {} parent_hash chain broken: header has {}, expected {}",
                bl.seq,
                hex::encode_upper(hdr.parent_hash),
                hex::encode_upper(prev_hash)
            ));
        }
    }
    let computed_tx_root = compute_tx_tree_root(&bl.txs)?;
    if computed_tx_root != hdr.tx_root {
        return Err(format!(
            "ledger {} tx-tree root mismatch: computed {}, header has {}",
            bl.seq,
            hex::encode_upper(computed_tx_root),
            hex::encode_upper(hdr.tx_root)
        ));
    }
    Ok(hdr)
}

/// Verifies (when `verify == true`) and extracts normalized flat transaction rows
/// for a single `BinaryLedger`.
///
/// Fail-closed guarantee: when `verify == true`, all cryptographic checks run
/// before any row is constructed or returned.
pub fn extract_tx_rows(
    bl: &BinaryLedger,
    expected_seq: u32,
    prev_ledger: Option<(u32, [u8; 32])>,
    verify: bool,
) -> Result<(VerifiedLedgerHeader, Vec<ExportTxRow>), String> {
    let hdr = if verify {
        verify_binary_ledger(bl, expected_seq, prev_ledger)?
    } else {
        parse_header_unchecked(&bl.header)?
    };
    let ledger_hash_hex = hex::encode_upper(hdr.ledger_hash);
    let mut rows = Vec::with_capacity(bl.txs.len());

    for (tx_blob, meta_blob) in &bl.txs {
        let tx_hash_hex = hex::encode_upper(compute_tx_hash(tx_blob));
        let tx_obj = decode_stobject(tx_blob)
            .map_err(|e| format!("ledger {} tx {tx_hash_hex} decode failed: {e}", bl.seq))?;
        let meta_obj = decode_stobject(meta_blob)
            .map_err(|e| format!("ledger {} tx {tx_hash_hex} meta decode failed: {e}", bl.seq))?;

        let tx_type = match tx_obj.get_u16(&sf::TRANSACTION_TYPE) {
            Some(code) => TransactionType::from_u16(code)
                .map(|t| t.name().to_owned())
                .unwrap_or_else(|| format!("Unknown({code})")),
            None => "Unknown".to_owned(),
        };
        let account = tx_obj.get_account(&sf::ACCOUNT).map(|a| a.to_base58());
        let destination = tx_obj.get_account(&sf::DESTINATION).map(|a| a.to_base58());
        let fee_drops = tx_obj.get_amount(&sf::FEE).and_then(|amt| match amt {
            STAmount::Xrp { drops, .. } => Some(drops),
            _ => None,
        });
        let result_code = match meta_obj.get_u8(&sf::TRANSACTION_RESULT) {
            Some(code) => ter_code_to_name(code)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("TER({code})")),
            None => "UNKNOWN".to_owned(),
        };

        rows.push(ExportTxRow {
            ledger_seq: bl.seq,
            close_time: hdr.close_time,
            ledger_hash: ledger_hash_hex.clone(),
            tx_hash: tx_hash_hex,
            tx_type,
            account,
            destination,
            fee_drops,
            result_code,
            verified: verify,
        });
    }

    Ok((hdr, rows))
}

/// Streams verified flat JSONL rows for ledgers `[start_seq..=end_seq]` from a single
/// `CHALPACK` v2/v3 pack blob into `writer`.
///
/// Fail-closed: every ledger is cryptographically verified before any of its rows are
/// written to `writer`.
pub fn export_pack_range_to_writer<W: Write>(
    pack_bytes: &[u8],
    dict: Option<&[u8]>,
    start_seq: u32,
    end_seq: u32,
    verify: bool,
    prev_ledger: &mut Option<(u32, [u8; 32])>,
    writer: &mut W,
) -> Result<ExportStats, String> {
    let footer = decode_footer(pack_bytes)?;
    let pack_end = footer
        .base_seq
        .checked_add(footer.count)
        .and_then(|v| v.checked_sub(1))
        .ok_or_else(|| "pack range overflow".to_string())?;
    if start_seq < footer.base_seq || end_seq > pack_end {
        return Err(format!(
            "requested range {start_seq}..={end_seq} exceeds CHALPACK coverage {}..={pack_end}",
            footer.base_seq
        ));
    }
    let from = start_seq;
    let to = end_seq;
    let mut stats = ExportStats::default();

    for seq in from..=to {
        let raw = read_ledger_from_pack_with_footer(pack_bytes, &footer, seq, dict)?
            .ok_or_else(|| format!("ledger {seq} missing in CHALPACK base={}", footer.base_seq))?;
        let bl = decode_binary_ledger(&raw)
            .map_err(|e| format!("failed to decode binary ledger {seq}: {e}"))?;
        let (hdr, rows) = extract_tx_rows(&bl, seq, *prev_ledger, verify)?;
        for row in &rows {
            serde_json::to_writer(&mut *writer, row)
                .map_err(|e| format!("JSON serialize failed at ledger {seq}: {e}"))?;
            writer
                .write_all(b"\n")
                .map_err(|e| format!("write failed at ledger {seq}: {e}"))?;
        }
        *prev_ledger = Some((hdr.seq, hdr.ledger_hash));
        stats.ledgers_exported += 1;
        stats.rows_exported += rows.len() as u64;
    }

    Ok(stats)
}

async fn load_pack_for_base(store: &ObjectStore, base: u32) -> Result<Vec<u8>, String> {
    let v3_key = format!("ledgers_v3/{base:09}.cpack");
    if let Some(bytes) = store.get(&v3_key).await? {
        return Ok(bytes);
    }
    let v2_key = format!("ledgers_v2/{base:09}.cpack");
    if let Some(bytes) = store.get(&v2_key).await? {
        return Ok(bytes);
    }
    Err(format!(
        "pack not found in store (tried {v3_key} and {v2_key})"
    ))
}

struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn finalize_export_output(
    mut writer: Box<dyn Write>,
    export_result: Result<(), String>,
    tmp_path: Option<PathBuf>,
    out_path: Option<&Path>,
) -> Result<(), String> {
    let mut guard = TempFileGuard(tmp_path.clone());
    let res = export_result.and_then(|()| {
        writer
            .flush()
            .map_err(|e| format!("flush output failed: {e}"))
    });
    drop(writer);
    res?;

    if let (Some(tmp), Some(final_path)) = (tmp_path, out_path) {
        std::fs::rename(&tmp, final_path).map_err(|e| {
            format!(
                "rename {} -> {} failed: {e}",
                tmp.display(),
                final_path.display()
            )
        })?;
        guard.disarm();
    }
    Ok(())
}

/// Runs the `export-jsonl` CLI subcommand across `[start_seq..=end_seq]`.
///
/// Streams NDJSON/JSONL either to `out_path` (written atomically via temp file + rename
/// so a mid-stream verification failure never leaves a corrupt output file) or directly
/// to `stdout`.
pub async fn run_export_jsonl(
    store: Arc<ObjectStore>,
    dict_bytes: Option<Vec<u8>>,
    start_seq: u32,
    end_seq: u32,
    pack_size: u32,
    verify: bool,
    out_path: Option<PathBuf>,
) -> Result<ExportStats, String> {
    if start_seq == 0 || end_seq < start_seq {
        return Err(format!(
            "export-jsonl requires valid --start <SEQ> --end <SEQ> (got {start_seq}..={end_seq})"
        ));
    }
    let pack_size = pack_size.max(1);

    // Auto-fetch the zstd dictionary from the store if not explicitly supplied via --dict.
    let dict_bytes = match dict_bytes {
        Some(d) => Some(d),
        None => store.get("dicts/xrpl-v1.zdict").await?,
    };

    let (mut writer, tmp_path): (Box<dyn Write>, Option<PathBuf>) = match &out_path {
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("create_dir_all {}: {e}", parent.display()))?;
                }
            }
            let tmp = path.with_extension(format!("jsonl.tmp.{}", std::process::id()));
            let f = File::create(&tmp)
                .map_err(|e| format!("create temp output {}: {e}", tmp.display()))?;
            (Box::new(BufWriter::with_capacity(256 * 1024, f)), Some(tmp))
        }
        None => (
            Box::new(BufWriter::with_capacity(256 * 1024, io::stdout().lock())),
            None,
        ),
    };

    let first_base = (start_seq / pack_size) * pack_size;
    let last_base = (end_seq / pack_size) * pack_size;
    let mut prev_ledger: Option<(u32, [u8; 32])> = None;
    let mut total = ExportStats::default();

    let mut base = first_base;
    let export_result: Result<(), String> = loop {
        let pack_bytes = match load_pack_for_base(&store, base).await {
            Ok(b) => b,
            Err(e) => break Err(e),
        };
        let pack_from = start_seq.max(base);
        let pack_to = end_seq.min(base.saturating_add(pack_size - 1));
        match export_pack_range_to_writer(
            &pack_bytes,
            dict_bytes.as_deref(),
            pack_from,
            pack_to,
            verify,
            &mut prev_ledger,
            &mut writer,
        ) {
            Ok(st) => {
                total.ledgers_exported += st.ledgers_exported;
                total.rows_exported += st.rows_exported;
            }
            Err(e) => break Err(e),
        }
        if base >= last_base {
            break Ok(());
        }
        base = base.saturating_add(pack_size);
    };

    let expected_ledgers = u64::from(end_seq - start_seq) + 1;
    let export_result = export_result.and_then(|()| {
        if total.ledgers_exported != expected_ledgers {
            Err(format!(
                "incomplete ledger export: expected {expected_ledgers} ledgers for {start_seq}..={end_seq}, got {}",
                total.ledgers_exported
            ))
        } else {
            Ok(())
        }
    });

    finalize_export_output(writer, export_result, tmp_path, out_path.as_deref())?;

    info!(
        start = start_seq,
        end = end_seq,
        ledgers = total.ledgers_exported,
        rows = total.rows_exported,
        verified = verify,
        out = ?out_path,
        "export-jsonl complete"
    );

    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::encode_binary_ledger;
    use crate::pack::{encode_pack_with_codec, PackCodec, PackEntry};
    use xrpl_codec::{serialize as encode_stobject, STObject};
    use xrpl_crypto::AccountId;

    fn build_payment_tx(
        account: [u8; 20],
        destination: [u8; 20],
        fee_drops: u64,
        seq: u32,
        ter_code: u8,
    ) -> (Vec<u8>, Vec<u8>) {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx.set_amount(
            sf::FEE,
            STAmount::Xrp {
                drops: fee_drops,
                negative: false,
            },
        )
        .unwrap();
        tx.set_account(sf::ACCOUNT, AccountId(account)).unwrap();
        tx.set_account(sf::DESTINATION, AccountId(destination))
            .unwrap();
        let tx_blob = encode_stobject(&tx).unwrap();

        let mut meta = STObject::new();
        meta.set_u8(sf::TRANSACTION_RESULT, ter_code).unwrap();
        let meta_blob = encode_stobject(&meta).unwrap();

        (tx_blob, meta_blob)
    }

    fn build_valid_header(
        seq: u32,
        parent_hash: [u8; 32],
        tx_root: [u8; 32],
        close_time: u32,
    ) -> Vec<u8> {
        let mut h = Vec::with_capacity(LEDGER_HEADER_LEN);
        h.extend_from_slice(&seq.to_be_bytes());
        h.extend_from_slice(&100_000_000_000_000_000u64.to_be_bytes());
        h.extend_from_slice(&parent_hash);
        h.extend_from_slice(&tx_root);
        h.extend_from_slice(&[0xAB; 32]); // account_hash
        h.extend_from_slice(&(close_time.saturating_sub(4)).to_be_bytes());
        h.extend_from_slice(&close_time.to_be_bytes());
        h.push(10); // close_time_resolution
        h.push(0); // close_flags
        assert_eq!(h.len(), LEDGER_HEADER_LEN);
        h
    }

    fn build_valid_ledger(
        seq: u32,
        parent_hash: [u8; 32],
        close_time: u32,
        txs: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> (BinaryLedger, [u8; 32]) {
        let tx_root = compute_tx_tree_root(&txs).unwrap();
        let header = build_valid_header(seq, parent_hash, tx_root, close_time);
        let ledger_hash = sha512_half_prefixed(b"LWR\0", &[&header]);
        (BinaryLedger { seq, header, txs }, ledger_hash)
    }

    #[test]
    fn verify_and_export_chalpack_v3_roundtrip() {
        let acct_a = [0x11; 20];
        let acct_b = [0x22; 20];
        let acct_c = [0x33; 20];

        let tx1 = build_payment_tx(acct_a, acct_b, 12, 1, 0); // tesSUCCESS
        let tx2 = build_payment_tx(acct_b, acct_c, 15, 2, 104); // tecUNFUNDED_PAYMENT
        let tx3 = build_payment_tx(acct_c, acct_a, 20, 3, 0); // tesSUCCESS

        let (l100, h100) = build_valid_ledger(100, [0x01; 32], 700_000_000, vec![tx1, tx2]);
        let (l101, _h101) = build_valid_ledger(101, h100, 700_000_004, vec![]);
        let (l102, h102) = build_valid_ledger(
            102,
            sha512_half_prefixed(b"LWR\0", &[&l101.header]),
            700_000_008,
            vec![tx3],
        );

        let raw_100 = encode_binary_ledger(&l100);
        let raw_101 = encode_binary_ledger(&l101);
        let raw_102 = encode_binary_ledger(&l102);

        // Train a small dict (or use raw bytes as zstd dict) for CHALPACK v3.
        let dict = vec![0x42u8; 4096];
        let entries = vec![
            PackEntry {
                seq: 100,
                json_bytes: raw_100,
            },
            PackEntry {
                seq: 101,
                json_bytes: raw_101,
            },
            PackEntry {
                seq: 102,
                json_bytes: raw_102,
            },
        ];
        let pack_bytes =
            encode_pack_with_codec(100, 10, &entries, &PackCodec::ZstdDict(3, dict.clone()))
                .unwrap();

        let mut out = Vec::new();
        let mut prev = None;
        let stats = export_pack_range_to_writer(
            &pack_bytes,
            Some(&dict),
            100,
            102,
            true,
            &mut prev,
            &mut out,
        )
        .unwrap();

        assert_eq!(stats.ledgers_exported, 3);
        assert_eq!(stats.rows_exported, 3);
        assert_eq!(prev, Some((102, h102)));

        let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
        assert_eq!(lines.len(), 3);

        let r0: ExportTxRow = serde_json::from_str(lines[0]).unwrap();
        let r1: ExportTxRow = serde_json::from_str(lines[1]).unwrap();
        let r2: ExportTxRow = serde_json::from_str(lines[2]).unwrap();

        assert_eq!(r0.ledger_seq, 100);
        assert_eq!(r0.close_time, 700_000_000);
        assert_eq!(r0.ledger_hash, hex::encode_upper(h100));
        assert_eq!(r0.tx_type, "Payment");
        assert_eq!(r0.account, Some(AccountId(acct_a).to_base58()));
        assert_eq!(r0.destination, Some(AccountId(acct_b).to_base58()));
        assert_eq!(r0.fee_drops, Some(12));
        assert_eq!(r0.result_code, "tesSUCCESS");
        assert!(r0.verified);

        assert_eq!(r1.ledger_seq, 100);
        assert_eq!(r1.fee_drops, Some(15));
        assert_eq!(r1.result_code, "tecUNFUNDED_PAYMENT");
        assert!(r1.verified);

        assert_eq!(r2.ledger_seq, 102);
        assert_eq!(r2.close_time, 700_000_008);
        assert_eq!(r2.ledger_hash, hex::encode_upper(h102));
        assert_eq!(r2.fee_drops, Some(20));
        assert_eq!(r2.result_code, "tesSUCCESS");
        assert!(r2.verified);
    }

    #[test]
    fn fail_closed_on_tx_blob_tamper_emits_zero_rows() {
        let tx1 = build_payment_tx([0x11; 20], [0x22; 20], 12, 1, 0);
        let (mut l100, _h100) = build_valid_ledger(100, [0x01; 32], 700_000_000, vec![tx1]);

        // Tamper with a single byte inside tx_blob after header tx_root was computed.
        let last = l100.txs[0].0.len() - 1;
        l100.txs[0].0[last] ^= 0xFF;

        let entries = vec![PackEntry {
            seq: 100,
            json_bytes: encode_binary_ledger(&l100),
        }];
        let pack_bytes = encode_pack_with_codec(100, 1, &entries, &PackCodec::Zstd(3)).unwrap();

        let mut out = Vec::new();
        let mut prev = None;
        let err =
            export_pack_range_to_writer(&pack_bytes, None, 100, 100, true, &mut prev, &mut out)
                .unwrap_err();

        assert!(
            err.contains("tx-tree root mismatch"),
            "unexpected error: {err}"
        );
        // Fail-closed: zero bytes written!
        assert!(out.is_empty(), "tampered ledger must never emit any rows");
    }

    #[test]
    fn fail_closed_on_meta_blob_tamper_emits_zero_rows() {
        let tx1 = build_payment_tx([0x11; 20], [0x22; 20], 12, 1, 0);
        let (mut l100, _h100) = build_valid_ledger(100, [0x01; 32], 700_000_000, vec![tx1]);

        // Flip result code byte in meta_blob without updating header tx_root.
        let last = l100.txs[0].1.len() - 1;
        l100.txs[0].1[last] ^= 0x01;

        let entries = vec![PackEntry {
            seq: 100,
            json_bytes: encode_binary_ledger(&l100),
        }];
        let pack_bytes = encode_pack_with_codec(100, 1, &entries, &PackCodec::Zstd(3)).unwrap();

        let mut out = Vec::new();
        let mut prev = None;
        let err =
            export_pack_range_to_writer(&pack_bytes, None, 100, 100, true, &mut prev, &mut out)
                .unwrap_err();

        assert!(
            err.contains("tx-tree root mismatch"),
            "unexpected error: {err}"
        );
        assert!(out.is_empty(), "tampered metadata must never emit any rows");
    }

    #[test]
    fn fail_closed_on_broken_parent_hash_chain() {
        let tx1 = build_payment_tx([0x11; 20], [0x22; 20], 12, 1, 0);
        let tx2 = build_payment_tx([0x33; 20], [0x44; 20], 15, 2, 0);

        let (l100, _h100) = build_valid_ledger(100, [0x01; 32], 700_000_000, vec![tx1]);
        // Ledger 101 has a valid tx_root of its own, but a forged parent_hash!
        let (l101, _h101) = build_valid_ledger(101, [0xFF; 32], 700_000_004, vec![tx2]);

        let entries = vec![
            PackEntry {
                seq: 100,
                json_bytes: encode_binary_ledger(&l100),
            },
            PackEntry {
                seq: 101,
                json_bytes: encode_binary_ledger(&l101),
            },
        ];
        let pack_bytes = encode_pack_with_codec(100, 2, &entries, &PackCodec::Zstd(3)).unwrap();

        let mut out = Vec::new();
        let mut prev = None;
        let err =
            export_pack_range_to_writer(&pack_bytes, None, 100, 101, true, &mut prev, &mut out)
                .unwrap_err();

        assert!(
            err.contains("parent_hash chain broken"),
            "unexpected error: {err}"
        );
        // Only verified ledger 100's single row was emitted; tampered ledger 101 emitted 0 rows.
        let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
        assert_eq!(lines.len(), 1);
        let r0: ExportTxRow = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(r0.ledger_seq, 100);
    }

    #[tokio::test]
    async fn run_export_jsonl_local_store_atomic_file_and_tamper_cleanup() {
        let unique = format!(
            "chal_export_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let store = Arc::new(ObjectStore::Local(root.clone()));

        let dict = vec![0x5Au8; 4096];
        store
            .put(
                "dicts/xrpl-v1.zdict",
                dict.clone(),
                "application/octet-stream",
            )
            .await
            .unwrap();

        let tx1 = build_payment_tx([0x11; 20], [0x22; 20], 10, 1, 0);
        let (l1000, h1000) = build_valid_ledger(1000, [0x09; 32], 710_000_000, vec![tx1]);
        let pack_v3 = encode_pack_with_codec(
            1000,
            1000,
            &[PackEntry {
                seq: 1000,
                json_bytes: encode_binary_ledger(&l1000),
            }],
            &PackCodec::ZstdDict(3, dict),
        )
        .unwrap();
        store
            .put(
                "ledgers_v3/000001000.cpack",
                pack_v3,
                "application/octet-stream",
            )
            .await
            .unwrap();

        let out_file = root.join("export.jsonl");
        let stats = run_export_jsonl(
            Arc::clone(&store),
            None, // auto-loads dicts/xrpl-v1.zdict from store
            1000,
            1000,
            1000,
            true,
            Some(out_file.clone()),
        )
        .await
        .unwrap();

        assert_eq!(stats.ledgers_exported, 1);
        assert_eq!(stats.rows_exported, 1);
        let content = std::fs::read_to_string(&out_file).unwrap();
        let row: ExportTxRow = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(row.ledger_seq, 1000);
        assert_eq!(row.ledger_hash, hex::encode_upper(h1000));
        assert!(row.verified);

        // Now overwrite pack with tampered tx_root -> --out must NOT be created!
        let mut tampered = l1000.clone();
        tampered.header[50] ^= 0xFF;
        let bad_pack = encode_pack_with_codec(
            1000,
            1000,
            &[PackEntry {
                seq: 1000,
                json_bytes: encode_binary_ledger(&tampered),
            }],
            &PackCodec::Zstd(3),
        )
        .unwrap();
        store
            .put(
                "ledgers_v3/000001000.cpack",
                bad_pack,
                "application/octet-stream",
            )
            .await
            .unwrap();

        let bad_out = root.join("should_not_exist.jsonl");
        let err = run_export_jsonl(
            Arc::clone(&store),
            None,
            1000,
            1000,
            1000,
            true,
            Some(bad_out.clone()),
        )
        .await
        .unwrap_err();
        assert!(err.contains("tx-tree root mismatch"));
        assert!(
            !bad_out.exists(),
            "failed export must not leave output file"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn duplicate_tx_hashes_rejected_without_recursion_amplification() {
        // 10,000 duplicate empty (tx, meta) pairs must be rejected immediately in O(N log N)
        // with zero per-level bucket allocations.
        let dup_txs = vec![(Vec::new(), Vec::new()); 10_000];
        let err = compute_tx_tree_root(&dup_txs).unwrap_err();
        assert!(
            err.contains("duplicate transaction hash"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn shamap_subtree_borrowed_slices_handles_deep_shared_prefix() {
        // Two distinct keys sharing the first 31 bytes (62 nibbles) force recursion to depth 62.
        let mut k1 = [0xAA; 32];
        let mut k2 = [0xAA; 32];
        k1[31] = 0x10;
        k2[31] = 0x1F;
        let h1 = [0x11; 32];
        let h2 = [0x22; 32];

        let root_a = compute_shamap_subtree(&[(k1, h1), (k2, h2)], 0).unwrap();
        assert_ne!(root_a, [0u8; 32]);

        // Duplicate key at depth 64 still errors cleanly if called directly.
        let err = compute_shamap_subtree(&[(k1, h1), (k1, h2)], 0).unwrap_err();
        assert!(err.contains("duplicate transaction hash"));
    }

    #[test]
    fn finalize_export_output_removes_temp_file_on_flush_error_and_preserves_destination() {
        struct FailOnFlushWriter {
            inner: File,
        }

        impl Write for FailOnFlushWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.inner.write(buf)
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "simulated disk full on flush",
                ))
            }
        }

        let root = std::env::temp_dir().join(format!(
            "chal-export-flush-err-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();

        let dest_path = root.join("existing.jsonl");
        std::fs::write(&dest_path, b"{\"existing\":true}\n").unwrap();

        let tmp_path = dest_path.with_extension("jsonl.tmp.test");
        let mut writer: Box<dyn Write> = Box::new(FailOnFlushWriter {
            inner: File::create(&tmp_path).unwrap(),
        });
        writer.write_all(b"{\"new\":true}\n").unwrap();
        assert!(tmp_path.exists());

        let err = finalize_export_output(
            writer,
            Ok(()),
            Some(tmp_path.clone()),
            Some(dest_path.as_path()),
        )
        .unwrap_err();

        assert!(
            err.contains("flush output failed") && err.contains("simulated disk full on flush"),
            "unexpected flush error: {err}"
        );
        assert!(
            !tmp_path.exists(),
            "temporary export file must be removed on flush error"
        );
        assert_eq!(
            std::fs::read(&dest_path).unwrap(),
            b"{\"existing\":true}\n",
            "pre-existing destination must be preserved unchanged on flush error"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
