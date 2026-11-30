//! Lightweight, crash-safe append-only store (`txs.log` / `txs-NNNNNN.log`) for
//! ledger headers (`HotLedger`) and transaction trees (`HotTransactionNode`).
//!
//! Account state (`SHAMapKind::State`) lives exclusively in Bonneville `FlatState`.
//! Because `TxLedgerStore` never stores millions of account state nodes, it stays
//! compact on disk and in RAM and opens quickly without a multi-gigabyte `nodes.idx`.
//!
//! When `online_delete` is configured (`Some(n)` with `n > 0`), `TxLedgerStore`
//! rotates to a new `txs-NNNNNN.log` segment every `n` ledgers and retains at most
//! two segments (the active segment plus the previous sealed segment, i.e. `n..2n`
//! ledgers). Retired segments are dropped and unlinked off-lock via deferred
//! `Arc<TxSegmentHandle>` reclamation so concurrent `pread` RPC readers never
//! observe torn reads or `ENOENT`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use xrpl_nodestore::crc32::crc32 as crc32_ieee;
use xrpl_nodestore::{NodeObject, NodeObjectType, NodeStore, NodeStoreError};

const TX_LOG_LEGACY_FILENAME: &str = "txs.log";
const TX_LOG_SEG_PREFIX: &str = "txs-";
const TX_LOG_SEG_SUFFIX: &str = ".log";
const TX_LOG_MAGIC: [u8; 8] = *b"XRPLTXS1";
const TX_LOG_VERSION: u32 = 1;
const TX_LOG_HEADER_LEN: u64 = 16;

const REC_OBJECT: u8 = 1;
const REC_SEQ: u8 = 2;
const MAX_RECORD_LEN: usize = 64 * 1024 * 1024;

/// Default `online_delete` ledger retention window for `TxLedgerStore` when neither
/// `--online-delete` nor `[node_db] online_delete` is configured.
pub const DEFAULT_TX_STORE_ONLINE_DELETE: u32 = 2_000;

#[derive(Debug, Clone, Copy)]
struct ObjectLoc {
    data_offset: u64,
    data_len: u32,
    object_type: NodeObjectType,
}

/// Shared file handle for one `txs*.log` segment. When retired by rotation, its
/// `unlink_on_drop` flag is set so the underlying file is unlinked only after all
/// in-flight concurrent `pread` readers have dropped their `Arc` clone.
struct TxSegmentHandle {
    file: File,
    path: PathBuf,
    unlink_on_drop: AtomicBool,
}

impl TxSegmentHandle {
    fn new(file: File, path: PathBuf) -> Self {
        Self {
            file,
            path,
            unlink_on_drop: AtomicBool::new(false),
        }
    }

    fn mark_unlink_on_drop(&self) {
        self.unlink_on_drop.store(true, Ordering::Release);
    }
}

impl Drop for TxSegmentHandle {
    fn drop(&mut self) {
        if self.unlink_on_drop.load(Ordering::Acquire) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

struct TxSegment {
    id: u64,
    handle: Arc<TxSegmentHandle>,
    log_end: u64,
    index: HashMap<[u8; 32], ObjectLoc>,
    seq_index: BTreeMap<u32, [u8; 32]>,
}

struct TxStoreInner {
    /// Ordered oldest → newest; the back element is the active writable segment.
    segments: VecDeque<TxSegment>,
    next_segment_id: u64,
}

/// Lightweight segmented append-only [`NodeStore`] for ledger headers and transaction trees.
///
/// Uses an `RwLock` over per-segment offset maps and positional `pread`/`pwrite`
/// (`FileExt::read_exact_at` / `write_all_at`) so concurrent RPC readers never
/// serialize against each other or against disk I/O.
pub struct TxLedgerStore {
    dir: PathBuf,
    /// Rotation interval in ledgers (`None` = unpruned, keep all history).
    online_delete: Option<u32>,
    inner: RwLock<TxStoreInner>,
}

impl std::fmt::Debug for TxLedgerStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxLedgerStore")
            .field("dir", &self.dir)
            .field("online_delete", &self.online_delete)
            .finish_non_exhaustive()
    }
}

fn segment_path(dir: &Path, id: u64) -> PathBuf {
    if id == 0 {
        dir.join(TX_LOG_LEGACY_FILENAME)
    } else {
        dir.join(format!("{TX_LOG_SEG_PREFIX}{id:06}{TX_LOG_SEG_SUFFIX}"))
    }
}

fn parse_segment_id(file_name: &str) -> Option<u64> {
    if file_name == TX_LOG_LEGACY_FILENAME {
        return Some(0);
    }
    let rest = file_name.strip_prefix(TX_LOG_SEG_PREFIX)?;
    let digits = rest.strip_suffix(TX_LOG_SEG_SUFFIX)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id: u64 = digits.parse().ok()?;
    (id > 0).then_some(id)
}

fn discover_segments(dir: &Path) -> Result<Vec<(u64, PathBuf)>, NodeStoreError> {
    let mut found: Vec<(u64, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some(id) = parse_segment_id(&name) {
            found.push((id, entry.path()));
        }
    }
    found.sort_by_key(|(id, _)| *id);
    Ok(found)
}

fn open_or_create_segment(id: u64, path: PathBuf) -> Result<TxSegment, NodeStoreError> {
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&path)?;

    let file_len = file.metadata()?.len();
    let mut index = HashMap::new();
    let mut seq_index = BTreeMap::new();

    let log_end = if file_len == 0 {
        let mut hdr = [0u8; TX_LOG_HEADER_LEN as usize];
        hdr[..8].copy_from_slice(&TX_LOG_MAGIC);
        hdr[8..12].copy_from_slice(&TX_LOG_VERSION.to_be_bytes());
        file.write_all(&hdr)?;
        file.sync_data()?;
        TX_LOG_HEADER_LEN
    } else {
        if file_len < TX_LOG_HEADER_LEN {
            return Err(NodeStoreError::DataCorrupt(format!(
                "{} shorter than {TX_LOG_HEADER_LEN}-byte header ({file_len} bytes)",
                path.display()
            )));
        }
        let mut hdr = [0u8; TX_LOG_HEADER_LEN as usize];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut hdr)?;
        if hdr[..8] != TX_LOG_MAGIC {
            return Err(NodeStoreError::DataCorrupt(format!(
                "{} has invalid magic header",
                path.display()
            )));
        }
        let version = u32::from_be_bytes(hdr[8..12].try_into().expect("4-byte version"));
        if version != TX_LOG_VERSION {
            return Err(NodeStoreError::DataCorrupt(format!(
                "unsupported {} version {version}",
                path.display()
            )));
        }

        let mut offset = TX_LOG_HEADER_LEN;
        while offset < file_len {
            file.seek(SeekFrom::Start(offset))?;
            let mut kind_buf = [0u8; 1];
            if file.read_exact(&mut kind_buf).is_err() {
                break;
            }
            match kind_buf[0] {
                REC_OBJECT => {
                    // kind(1) + hash(32) + obj_type(1) + len(4) = 38 bytes header
                    let mut meta = [0u8; 37];
                    if file.read_exact(&mut meta).is_err() {
                        break;
                    }
                    let hash: [u8; 32] = meta[0..32].try_into().expect("32-byte hash");
                    let raw_type = meta[32];
                    let data_len =
                        u32::from_be_bytes(meta[33..37].try_into().expect("4-byte len"));
                    let Ok(obj_type) = NodeObjectType::from_u8(raw_type) else {
                        break;
                    };
                    if (data_len as usize) > MAX_RECORD_LEN {
                        break;
                    }
                    let rec_total = 38u64 + u64::from(data_len) + 4;
                    if offset + rec_total > file_len {
                        break;
                    }
                    let data_offset = offset + 38;
                    let mut data_and_crc = vec![0u8; data_len as usize + 4];
                    if file.read_exact(&mut data_and_crc).is_err() {
                        break;
                    }
                    let (data, crc_bytes) = data_and_crc.split_at(data_len as usize);
                    let stored_crc =
                        u32::from_be_bytes(crc_bytes.try_into().expect("4-byte crc"));
                    let mut crc_input = Vec::with_capacity(38 + data.len());
                    crc_input.push(REC_OBJECT);
                    crc_input.extend_from_slice(&meta);
                    crc_input.extend_from_slice(data);
                    if crc32_ieee(&crc_input) != stored_crc {
                        break;
                    }
                    index.insert(
                        hash,
                        ObjectLoc {
                            data_offset,
                            data_len,
                            object_type: obj_type,
                        },
                    );
                    offset += rec_total;
                }
                REC_SEQ => {
                    // kind(1) + seq(4) + hash(32) + crc(4) = 41 bytes
                    if offset + 41 > file_len {
                        break;
                    }
                    let mut body = [0u8; 40];
                    if file.read_exact(&mut body).is_err() {
                        break;
                    }
                    let stored_crc =
                        u32::from_be_bytes(body[36..40].try_into().expect("4-byte crc"));
                    let mut crc_input = [0u8; 37];
                    crc_input[0] = REC_SEQ;
                    crc_input[1..37].copy_from_slice(&body[0..36]);
                    if crc32_ieee(&crc_input) != stored_crc {
                        break;
                    }
                    let seq = u32::from_be_bytes(body[0..4].try_into().expect("4-byte seq"));
                    let hash: [u8; 32] = body[4..36].try_into().expect("32-byte hash");
                    seq_index.insert(seq, hash);
                    offset += 41;
                }
                _ => break,
            }
        }
        if offset < file_len {
            file.set_len(offset)?;
            file.sync_data()?;
        }
        offset
    };

    Ok(TxSegment {
        id,
        handle: Arc::new(TxSegmentHandle::new(file, path)),
        log_end,
        index,
        seq_index,
    })
}

impl TxLedgerStore {
    /// Opens or creates `TxLedgerStore` inside `dir` with default unpruned retention
    /// (preserves exact compatibility for tests and callers that don't set `online_delete`).
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, NodeStoreError> {
        Self::open_with_retention(dir, None)
    }

    /// Opens or creates `TxLedgerStore` inside `dir`, rotating and pruning older
    /// `txs-NNNNNN.log` segments every `online_delete` ledgers when `Some(n)` with `n > 0`.
    /// Passing `None` or `Some(0)` disables automatic pruning.
    pub fn open_with_retention(
        dir: impl AsRef<Path>,
        online_delete: Option<u32>,
    ) -> Result<Self, NodeStoreError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let online_delete = online_delete.filter(|&n| n > 0);

        let mut discovered = discover_segments(&dir)?;

        // When pruning is enabled, immediately unlink any leftover segments beyond the
        // newest two before scanning so restarts never waste time reading stale history.
        if online_delete.is_some() && discovered.len() > 2 {
            let excess = discovered.len() - 2;
            for (_, old_path) in discovered.drain(..excess) {
                let _ = fs::remove_file(old_path);
            }
        }

        let mut segments = VecDeque::new();
        let mut max_id = 0u64;
        for (id, path) in discovered {
            max_id = max_id.max(id);
            segments.push_back(open_or_create_segment(id, path)?);
        }

        if segments.is_empty() {
            let first_id = if online_delete.is_some() { 1 } else { 0 };
            let seg = open_or_create_segment(first_id, segment_path(&dir, first_id))?;
            max_id = first_id;
            segments.push_back(seg);
        }

        let mut next_segment_id = max_id.saturating_add(1).max(1);

        // If the newest existing segment (for example a legacy unpruned `txs.log`)
        // already holds at least `online_delete` ledgers, seal it and start a fresh
        // active segment immediately so it will be pruned after `online_delete` new ledgers.
        if let Some(limit) = online_delete {
            if segments
                .back()
                .is_some_and(|s| s.seq_index.len() >= limit as usize)
            {
                let new_id = next_segment_id;
                next_segment_id = next_segment_id.saturating_add(1);
                let new_seg = open_or_create_segment(new_id, segment_path(&dir, new_id))?;
                segments.push_back(new_seg);
                while segments.len() > 2 {
                    if let Some(old) = segments.pop_front() {
                        old.handle.mark_unlink_on_drop();
                        drop(old);
                    }
                }
            }
        }

        Ok(Self {
            dir,
            online_delete,
            inner: RwLock::new(TxStoreInner {
                segments,
                next_segment_id,
            }),
        })
    }

    /// Directory holding `txs*.log` segments.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Configured `online_delete` rotation window in ledgers (`None` = unpruned).
    #[must_use]
    pub const fn online_delete(&self) -> Option<u32> {
        self.online_delete
    }

    /// Number of active/retained segment files currently open.
    #[must_use]
    pub fn segment_count(&self) -> usize {
        self.inner.read().map_or(0, |g| g.segments.len())
    }

    /// Number of indexed objects across all retained segments.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .map_or(0, |g| g.segments.iter().map(|s| s.index.len()).sum())
    }

    /// Total size of all retained `txs*.log` files on disk in bytes.
    #[must_use]
    pub fn log_bytes(&self) -> u64 {
        self.inner
            .read()
            .map_or(0, |g| g.segments.iter().map(|s| s.log_end).sum())
    }

    /// Returns `true` if `dir` contains `txs.log` or any rotated `txs-NNNNNN.log` segment.
    #[must_use]
    pub fn has_files(dir: &Path) -> bool {
        discover_segments(dir).is_ok_and(|v| !v.is_empty())
    }

    /// Removes `txs.log` and all `txs-NNNNNN.log` files inside `dir` (used on `--start`).
    pub fn remove_files(dir: &Path) -> std::io::Result<()> {
        if !dir.exists() {
            return Ok(());
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if parse_segment_id(&name).is_some() {
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(())
    }

    fn append_object(inner: &mut TxStoreInner, obj: &NodeObject) -> Result<(), NodeStoreError> {
        if inner
            .segments
            .iter()
            .rev()
            .any(|seg| seg.index.contains_key(&obj.hash))
        {
            return Ok(());
        }
        if obj.data.is_empty() || obj.data.len() > MAX_RECORD_LEN {
            return Err(NodeStoreError::InvalidObject(format!(
                "invalid tx_store object length: {}",
                obj.data.len()
            )));
        }
        let data_len = u32::try_from(obj.data.len())
            .map_err(|_| NodeStoreError::InvalidObject("object exceeds u32 length".to_owned()))?;
        let mut buf = Vec::with_capacity(38 + obj.data.len() + 4);
        buf.push(REC_OBJECT);
        buf.extend_from_slice(&obj.hash);
        buf.push(obj.object_type as u8);
        buf.extend_from_slice(&data_len.to_be_bytes());
        buf.extend_from_slice(&obj.data);
        let crc = crc32_ieee(&buf);
        buf.extend_from_slice(&crc.to_be_bytes());

        let active = inner
            .segments
            .back_mut()
            .ok_or_else(|| NodeStoreError::DataCorrupt("tx_store has no active segment".into()))?;
        let start = active.log_end;
        active.handle.file.write_all_at(&buf, start)?;
        active.log_end = start + buf.len() as u64;
        active.index.insert(
            obj.hash,
            ObjectLoc {
                data_offset: start + 38,
                data_len,
                object_type: obj.object_type,
            },
        );
        Ok(())
    }

    fn maybe_rotate_locked(
        &self,
        inner: &mut TxStoreInner,
    ) -> Result<Vec<TxSegment>, NodeStoreError> {
        let Some(limit) = self.online_delete else {
            return Ok(Vec::new());
        };
        let should_rotate = inner
            .segments
            .back()
            .is_some_and(|s| s.seq_index.len() >= limit as usize);
        if !should_rotate {
            return Ok(Vec::new());
        }

        let new_id = inner.next_segment_id;
        inner.next_segment_id = inner.next_segment_id.saturating_add(1);
        let new_seg = open_or_create_segment(new_id, segment_path(&self.dir, new_id))?;
        inner.segments.push_back(new_seg);

        let mut retired = Vec::new();
        while inner.segments.len() > 2 {
            if let Some(old) = inner.segments.pop_front() {
                old.handle.mark_unlink_on_drop();
                retired.push(old);
            }
        }
        Ok(retired)
    }
}

impl NodeStore for TxLedgerStore {
    fn fetch(&self, hash: &[u8; 32]) -> Result<Option<NodeObject>, NodeStoreError> {
        let (handle, loc) = {
            let inner = self
                .inner
                .read()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            let mut found = None;
            for seg in inner.segments.iter().rev() {
                if let Some(&loc) = seg.index.get(hash) {
                    found = Some((Arc::clone(&seg.handle), loc));
                    break;
                }
            }
            let Some(hit) = found else {
                return Ok(None);
            };
            hit
        };
        let mut data = vec![0u8; loc.data_len as usize];
        handle.file.read_exact_at(&mut data, loc.data_offset)?;
        Ok(Some(NodeObject {
            object_type: loc.object_type,
            hash: *hash,
            data,
        }))
    }

    fn store(&self, object: NodeObject) -> Result<(), NodeStoreError> {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        Self::append_object(&mut inner, &object)
    }

    fn store_batch(&self, objects: &[NodeObject]) -> Result<(), NodeStoreError> {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        for obj in objects {
            Self::append_object(&mut inner, obj)?;
        }
        Ok(())
    }

    fn contains(&self, hash: &[u8; 32]) -> Result<bool, NodeStoreError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        Ok(inner
            .segments
            .iter()
            .rev()
            .any(|seg| seg.index.contains_key(hash)))
    }

    fn record_ledger_seq(&self, seq: u32, hash: [u8; 32]) -> Result<(), NodeStoreError> {
        let retired = {
            let mut inner = self
                .inner
                .write()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            if inner
                .segments
                .iter()
                .rev()
                .any(|seg| seg.seq_index.get(&seq) == Some(&hash))
            {
                return Ok(());
            }
            let mut buf = [0u8; 41];
            buf[0] = REC_SEQ;
            buf[1..5].copy_from_slice(&seq.to_be_bytes());
            buf[5..37].copy_from_slice(&hash);
            let crc = crc32_ieee(&buf[0..37]);
            buf[37..41].copy_from_slice(&crc.to_be_bytes());

            let active = inner
                .segments
                .back_mut()
                .ok_or_else(|| NodeStoreError::DataCorrupt("tx_store has no active segment".into()))?;
            let start = active.log_end;
            active.handle.file.write_all_at(&buf, start)?;
            active.log_end = start + 41;
            active.seq_index.insert(seq, hash);

            self.maybe_rotate_locked(&mut inner)?
        };
        // Drop retired segment HashMaps and unlink retired files outside `RwLock`.
        for seg in retired {
            tracing::info!(
                segment_id = seg.id,
                pruned_ledgers = seg.seq_index.len(),
                pruned_objects = seg.index.len(),
                pruned_bytes = seg.log_end,
                "TxLedgerStore online_delete pruned retired segment"
            );
            drop(seg);
        }
        Ok(())
    }

    fn fetch_ledger_hash_by_seq(&self, seq: u32) -> Result<Option<[u8; 32]>, NodeStoreError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        for seg in inner.segments.iter().rev() {
            if let Some(&h) = seg.seq_index.get(&seq) {
                return Ok(Some(h));
            }
        }
        Ok(None)
    }

    fn sync(&self) -> Result<(), NodeStoreError> {
        let handle = {
            let inner = self
                .inner
                .read()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            inner.segments.back().map(|s| Arc::clone(&s.handle))
        };
        if let Some(h) = handle {
            h.file.sync_data()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("xrpl_tx_store_{name}_{nanos}"))
    }

    fn obj(seq: u32) -> NodeObject {
        let mut hash = [0u8; 32];
        hash[..4].copy_from_slice(&seq.to_be_bytes());
        NodeObject {
            object_type: NodeObjectType::HotLedger,
            hash,
            data: vec![(seq & 0xff) as u8; 128],
        }
    }

    #[test]
    fn online_delete_rotates_and_prunes_oldest_segments_and_persists_across_reopen() {
        let dir = temp_dir("online_delete");
        {
            let store = TxLedgerStore::open_with_retention(&dir, Some(4)).unwrap();
            for seq in 1..=12u32 {
                let o = obj(seq);
                store.store(o.clone()).unwrap();
                store.record_ledger_seq(seq, o.hash).unwrap();
            }
            store.sync().unwrap();

            // At seq=12 with limit=4:
            // seg 1 held 1..=4 (pruned at seq=8), seg 2 held 5..=8 (pruned at seq=12),
            // seg 3 holds 9..=12 (sealed), seg 4 is fresh active.
            assert_eq!(store.segment_count(), 2);
            assert!(store.fetch_ledger_hash_by_seq(1).unwrap().is_none());
            assert!(store.fetch_ledger_hash_by_seq(4).unwrap().is_none());
            assert!(store.fetch_ledger_hash_by_seq(8).unwrap().is_none());
            for seq in 9..=12u32 {
                let h = store.fetch_ledger_hash_by_seq(seq).unwrap().expect("recent seq");
                let fetched = store.fetch(&h).unwrap().expect("recent object");
                assert_eq!(fetched.data.len(), 128);
            }
            assert!(!segment_path(&dir, 1).exists());
            assert!(!segment_path(&dir, 2).exists());
        }

        // Reopen and verify pruned state is durable and intact.
        let reopened = TxLedgerStore::open_with_retention(&dir, Some(4)).unwrap();
        assert!(reopened.fetch_ledger_hash_by_seq(8).unwrap().is_none());
        for seq in 9..=12u32 {
            assert!(reopened.fetch_ledger_hash_by_seq(seq).unwrap().is_some());
        }
        TxLedgerStore::remove_files(&dir).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_txs_log_rotates_and_prunes_cleanly_when_online_delete_enabled() {
        let dir = temp_dir("legacy_migrate");
        // Simulate a legacy unpruned `txs.log` with 6 ledgers.
        {
            let legacy = TxLedgerStore::open(&dir).unwrap();
            for seq in 1..=6u32 {
                let o = obj(seq);
                legacy.store(o.clone()).unwrap();
                legacy.record_ledger_seq(seq, o.hash).unwrap();
            }
            legacy.sync().unwrap();
            assert!(dir.join(TX_LOG_LEGACY_FILENAME).exists());
        }

        // Reopen with online_delete=3: legacy `txs.log` is sealed as prev, seg 1 is active.
        let store = TxLedgerStore::open_with_retention(&dir, Some(3)).unwrap();
        assert_eq!(store.segment_count(), 2);
        // Legacy ledgers are still readable before rotation.
        assert!(store.fetch_ledger_hash_by_seq(1).unwrap().is_some());

        // Write 3 new ledgers → triggers rotation and unlinks legacy `txs.log`.
        for seq in 7..=9u32 {
            let o = obj(seq);
            store.store(o.clone()).unwrap();
            store.record_ledger_seq(seq, o.hash).unwrap();
        }
        assert!(!dir.join(TX_LOG_LEGACY_FILENAME).exists());
        assert!(store.fetch_ledger_hash_by_seq(1).unwrap().is_none());
        for seq in 7..=9u32 {
            assert!(store.fetch_ledger_hash_by_seq(seq).unwrap().is_some());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
