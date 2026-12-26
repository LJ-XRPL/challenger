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
/// `--online-delete` nor `[node_db] online_delete` is configured (~30 min of tx history).
pub const DEFAULT_TX_STORE_ONLINE_DELETE: u32 = 512;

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
    retired_seqs: Vec<u32>,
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
    has_retired_seqs: AtomicBool,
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

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

fn create_segment_atomic(dir: &Path, id: u64) -> Result<TxSegment, NodeStoreError> {
    let path = segment_path(dir, id);
    let tmp_path = path.with_extension("log.tmp");
    let mut hdr = [0u8; TX_LOG_HEADER_LEN as usize];
    hdr[..8].copy_from_slice(&TX_LOG_MAGIC);
    hdr[8..12].copy_from_slice(&TX_LOG_VERSION.to_be_bytes());
    {
        let mut tmp = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        tmp.write_all(&hdr)?;
        tmp.sync_data()?;
    }
    fs::rename(&tmp_path, &path)?;
    sync_dir(dir)?;
    let file = OpenOptions::new().read(true).write(true).open(&path)?;
    Ok(TxSegment {
        id,
        handle: Arc::new(TxSegmentHandle::new(file, path)),
        log_end: TX_LOG_HEADER_LEN,
        index: HashMap::new(),
        seq_index: BTreeMap::new(),
    })
}

fn is_aborted_segment(path: &Path) -> std::io::Result<bool> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if len < TX_LOG_HEADER_LEN {
        return Ok(true);
    }
    let mut hdr = [0u8; TX_LOG_HEADER_LEN as usize];
    file.read_exact(&mut hdr)?;
    Ok(hdr == [0u8; TX_LOG_HEADER_LEN as usize])
}

fn open_existing_segment(id: u64, path: PathBuf) -> Result<TxSegment, NodeStoreError> {
    let mut file = OpenOptions::new().read(true).write(true).open(&path)?;

    let file_len = file.metadata()?.len();
    let mut index = HashMap::new();
    let mut seq_index = BTreeMap::new();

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
                let data_len = u32::from_be_bytes(meta[33..37].try_into().expect("4-byte len"));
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
                let stored_crc = u32::from_be_bytes(crc_bytes.try_into().expect("4-byte crc"));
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
                let stored_crc = u32::from_be_bytes(body[36..40].try_into().expect("4-byte crc"));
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
    let log_end = offset;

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

        let discovered = discover_segments(&dir)?;

        // Open and validate segments newest-to-oldest, removing a trailing aborted
        // rotation file (`< 16` bytes or zeroed header) before unlinking any excess
        // older segments.
        let mut segments = VecDeque::new();
        let mut excess_paths = Vec::new();
        let mut max_id = 0u64;
        for (id, path) in discovered.into_iter().rev() {
            if online_delete.is_some() && segments.len() >= 2 {
                excess_paths.push(path);
                continue;
            }
            if segments.is_empty() && is_aborted_segment(&path)? {
                tracing::warn!(
                    segment_id = id,
                    path = %path.display(),
                    "removing aborted TxLedgerStore rotation segment"
                );
                let _ = fs::remove_file(&path);
                continue;
            }
            let seg = open_existing_segment(id, path)?;
            max_id = max_id.max(id);
            segments.push_front(seg);
        }

        for old_path in excess_paths {
            let _ = fs::remove_file(old_path);
        }

        if segments.is_empty() {
            let first_id = if online_delete.is_some() { 1 } else { 0 };
            let seg = create_segment_atomic(&dir, first_id)?;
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
                if let Some(active) = segments.back() {
                    active.handle.file.sync_data()?;
                }
                let new_id = next_segment_id;
                let new_seg = create_segment_atomic(&dir, new_id)?;
                next_segment_id = new_id.saturating_add(1);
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
            has_retired_seqs: AtomicBool::new(false),
            inner: RwLock::new(TxStoreInner {
                segments,
                next_segment_id,
                retired_seqs: Vec::new(),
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

    /// Drains ledger sequences retired by `online_delete` segment rotations since the last call.
    #[must_use]
    pub fn drain_retired_seqs(&self) -> Vec<u32> {
        if !self.has_retired_seqs.load(Ordering::Acquire) {
            return Vec::new();
        }
        let Ok(mut inner) = self.inner.write() else {
            return Vec::new();
        };
        self.has_retired_seqs.store(false, Ordering::Release);
        std::mem::take(&mut inner.retired_seqs)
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

    /// Returns `true` if no objects are indexed across any retained segment.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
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
            .back()
            .is_some_and(|seg| seg.index.contains_key(&obj.hash))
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

        if let Some(active) = inner.segments.back() {
            active.handle.file.sync_data()?;
        }
        let new_id = inner.next_segment_id;
        let new_seg = create_segment_atomic(&self.dir, new_id)?;
        inner.next_segment_id = new_id.saturating_add(1);
        inner.segments.push_back(new_seg);

        let mut retired = Vec::new();
        while inner.segments.len() > 2 {
            if let Some(old) = inner.segments.pop_front() {
                for &seq in old.seq_index.keys() {
                    if !inner
                        .segments
                        .iter()
                        .any(|s| s.seq_index.contains_key(&seq))
                    {
                        inner.retired_seqs.push(seq);
                    }
                }
                old.handle.mark_unlink_on_drop();
                retired.push(old);
            }
        }
        if !inner.retired_seqs.is_empty() {
            self.has_retired_seqs.store(true, Ordering::Release);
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
                .back()
                .is_some_and(|seg| seg.seq_index.get(&seq) == Some(&hash))
            {
                inner.retired_seqs.retain(|&s| s != seq);
                if inner.retired_seqs.is_empty() {
                    self.has_retired_seqs.store(false, Ordering::Release);
                }
                return Ok(());
            }
            let mut buf = [0u8; 41];
            buf[0] = REC_SEQ;
            buf[1..5].copy_from_slice(&seq.to_be_bytes());
            buf[5..37].copy_from_slice(&hash);
            let crc = crc32_ieee(&buf[0..37]);
            buf[37..41].copy_from_slice(&crc.to_be_bytes());

            let active = inner.segments.back_mut().ok_or_else(|| {
                NodeStoreError::DataCorrupt("tx_store has no active segment".into())
            })?;
            let start = active.log_end;
            active.handle.file.write_all_at(&buf, start)?;
            active.log_end = start + 41;
            active.seq_index.insert(seq, hash);
            inner.retired_seqs.retain(|&s| s != seq);
            if inner.retired_seqs.is_empty() {
                self.has_retired_seqs.store(false, Ordering::Release);
            }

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
                let h = store
                    .fetch_ledger_hash_by_seq(seq)
                    .unwrap()
                    .expect("recent seq");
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

    #[test]
    fn cross_segment_dedup_retains_objects_and_seqs_after_rotation() {
        let dir = temp_dir("cross_seg_dedup");
        let store = TxLedgerStore::open_with_retention(&dir, Some(2)).unwrap();
        let shared = obj(99);

        // Segment 1: seq 1..=2 with `shared`, rotates to segment 2.
        for seq in 1..=2u32 {
            let o = obj(seq);
            store.store(shared.clone()).unwrap();
            store.store(o.clone()).unwrap();
            store.record_ledger_seq(seq, o.hash).unwrap();
        }
        // Segment 2: re-store `shared` and re-record seq 2, then fill segment 2 so segment 1 is pruned.
        store.store(shared.clone()).unwrap();
        store.record_ledger_seq(2, obj(2).hash).unwrap();
        let o3 = obj(3);
        store.store(o3.clone()).unwrap();
        store.record_ledger_seq(3, o3.hash).unwrap();

        assert!(!segment_path(&dir, 1).exists());
        assert!(store.fetch(&shared.hash).unwrap().is_some());
        assert_eq!(
            store.fetch_ledger_hash_by_seq(2).unwrap(),
            Some(obj(2).hash)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn aborted_rotation_segment_is_recovered_without_losing_older_segments() {
        let dir = temp_dir("aborted_rotation");
        {
            let store = TxLedgerStore::open_with_retention(&dir, Some(2)).unwrap();
            for seq in 1..=3u32 {
                let o = obj(seq);
                store.store(o.clone()).unwrap();
                store.record_ledger_seq(seq, o.hash).unwrap();
            }
            store.sync().unwrap();
            // Now seg 1 (seq 1..=2) and seg 2 (seq 3) exist.
            assert!(segment_path(&dir, 1).exists());
            assert!(segment_path(&dir, 2).exists());
        }

        // Case 1: trailing truncated (< 16 bytes) newest segment 3.
        fs::write(segment_path(&dir, 3), b"XRPL").unwrap();
        {
            let reopened = TxLedgerStore::open_with_retention(&dir, Some(2)).unwrap();
            assert!(!segment_path(&dir, 3).exists());
            assert!(segment_path(&dir, 1).exists());
            assert!(segment_path(&dir, 2).exists());
            for seq in 1..=3u32 {
                assert!(reopened.fetch_ledger_hash_by_seq(seq).unwrap().is_some());
            }
        }

        // Case 2: trailing 16-byte zeroed-header newest segment 3.
        fs::write(segment_path(&dir, 3), [0u8; 16]).unwrap();
        {
            let reopened = TxLedgerStore::open_with_retention(&dir, Some(2)).unwrap();
            assert!(!segment_path(&dir, 3).exists());
            for seq in 1..=3u32 {
                assert!(reopened.fetch_ledger_hash_by_seq(seq).unwrap().is_some());
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tx_insert_batch_lookup_roundtrip_and_object_validation() {
        let dir = temp_dir("roundtrip_batch");
        let ledger_obj = obj(1);
        let mut tx_hash_a = [0u8; 32];
        tx_hash_a[0] = 0xAA;
        let tx_obj_a = NodeObject {
            object_type: NodeObjectType::HotTransactionNode,
            hash: tx_hash_a,
            data: vec![1, 2, 3, 4, 5, 6, 7],
        };
        let mut tx_hash_b = [0u8; 32];
        tx_hash_b[0] = 0xBB;
        let tx_obj_b = NodeObject {
            object_type: NodeObjectType::HotTransactionNode,
            hash: tx_hash_b,
            data: vec![9; 256],
        };

        {
            let store = TxLedgerStore::open(&dir).unwrap();
            assert!(store.is_empty());
            assert_eq!(store.len(), 0);
            assert!(store.fetch(&[0xFF; 32]).unwrap().is_none());
            assert!(!store.contains(&[0xFF; 32]).unwrap());

            // Empty payload must be rejected fail-closed.
            let empty_obj = NodeObject {
                object_type: NodeObjectType::HotTransactionNode,
                hash: [0xEE; 32],
                data: Vec::new(),
            };
            assert!(matches!(
                store.store(empty_obj),
                Err(NodeStoreError::InvalidObject(_))
            ));

            store.store(ledger_obj.clone()).unwrap();
            store
                .store_batch(&[tx_obj_a.clone(), tx_obj_b.clone()])
                .unwrap();
            store.record_ledger_seq(1, ledger_obj.hash).unwrap();
            assert_eq!(store.len(), 3);
            assert!(!store.is_empty());

            // Duplicate store in the same active segment is idempotent (no log growth).
            let bytes_before = store.log_bytes();
            store.store(tx_obj_a.clone()).unwrap();
            store.record_ledger_seq(1, ledger_obj.hash).unwrap();
            assert_eq!(store.log_bytes(), bytes_before);

            for expected in [&ledger_obj, &tx_obj_a, &tx_obj_b] {
                assert!(store.contains(&expected.hash).unwrap());
                let got = store.fetch(&expected.hash).unwrap().expect("stored object");
                assert_eq!(got.object_type, expected.object_type);
                assert_eq!(got.hash, expected.hash);
                assert_eq!(got.data, expected.data);
            }
            assert_eq!(
                store.fetch_ledger_hash_by_seq(1).unwrap(),
                Some(ledger_obj.hash)
            );
            store.sync().unwrap();
        }

        // Reopen from disk and verify full round-trip durability.
        let reopened = TxLedgerStore::open(&dir).unwrap();
        assert_eq!(reopened.len(), 3);
        for expected in [&ledger_obj, &tx_obj_a, &tx_obj_b] {
            let got = reopened
                .fetch(&expected.hash)
                .unwrap()
                .expect("durable object");
            assert_eq!(got.object_type, expected.object_type);
            assert_eq!(got.data, expected.data);
        }
        assert_eq!(
            reopened.fetch_ledger_hash_by_seq(1).unwrap(),
            Some(ledger_obj.hash)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ledger_range_pruning_bounds_invariant() {
        let dir = temp_dir("pruning_bounds");
        let limit = 3u32;
        let store = TxLedgerStore::open_with_retention(&dir, Some(limit)).unwrap();
        assert_eq!(store.online_delete(), Some(limit));

        for seq in 1..=20u32 {
            let o = obj(seq);
            store.store(o.clone()).unwrap();
            store.record_ledger_seq(seq, o.hash).unwrap();

            // Invariant 1: Never retain more than 2 segments.
            assert!(
                store.segment_count() <= 2,
                "segment_count={} exceeded 2 at seq={seq}",
                store.segment_count()
            );

            // Invariant 2: Every ledger in the active retention window `(seq - limit + 1)..=seq`
            // is strictly preserved and readable.
            let min_retained = seq.saturating_sub(limit).saturating_add(1);
            for keep_seq in min_retained..=seq {
                let h = store
                    .fetch_ledger_hash_by_seq(keep_seq)
                    .unwrap()
                    .unwrap_or_else(|| {
                        panic!("seq {keep_seq} missing from retention window at tip {seq}")
                    });
                assert!(
                    store.fetch(&h).unwrap().is_some(),
                    "object for seq {keep_seq} missing at tip {seq}"
                );
            }

            // Invariant 3: Ledgers strictly older than `seq - 2 * limit` have been pruned.
            if seq > 2 * limit {
                let expired = seq - 2 * limit;
                assert!(
                    store.fetch_ledger_hash_by_seq(expired).unwrap().is_none(),
                    "expired seq {expired} should have been pruned by tip {seq}"
                );
            }
        }
        drop(store);
        let _ = fs::remove_dir_all(&dir);

        // `Some(0)` disables pruning just like `None`.
        let dir_zero = temp_dir("pruning_zero");
        let unpruned = TxLedgerStore::open_with_retention(&dir_zero, Some(0)).unwrap();
        assert_eq!(unpruned.online_delete(), None);
        for seq in 1..=10u32 {
            let o = obj(seq);
            unpruned.store(o.clone()).unwrap();
            unpruned.record_ledger_seq(seq, o.hash).unwrap();
        }
        assert_eq!(unpruned.segment_count(), 1);
        for seq in 1..=10u32 {
            assert!(unpruned.fetch_ledger_hash_by_seq(seq).unwrap().is_some());
        }
        let _ = fs::remove_dir_all(&dir_zero);
    }

    #[test]
    fn corrupt_record_resilience_truncates_tail_and_rejects_bad_header() {
        let dir = temp_dir("corrupt_resilience");
        let seg_file = segment_path(&dir, 0);

        // Seed 4 valid ledgers into unpruned `txs.log`.
        {
            let store = TxLedgerStore::open(&dir).unwrap();
            for seq in 1..=4u32 {
                let o = obj(seq);
                store.store(o.clone()).unwrap();
                store.record_ledger_seq(seq, o.hash).unwrap();
            }
            store.sync().unwrap();
        }
        let clean_len = fs::metadata(&seg_file).unwrap().len();

        // Case A: Truncated trailing REC_OBJECT header -> recovered by truncation, prior data intact.
        {
            let mut f = OpenOptions::new().append(true).open(&seg_file).unwrap();
            f.write_all(&[REC_OBJECT, 0x11, 0x22, 0x33, 0x44]).unwrap();
            f.sync_data().unwrap();
        }
        {
            let reopened = TxLedgerStore::open(&dir).unwrap();
            assert_eq!(reopened.log_bytes(), clean_len);
            for seq in 1..=4u32 {
                let h = reopened
                    .fetch_ledger_hash_by_seq(seq)
                    .unwrap()
                    .expect("seq survived truncated tail");
                assert!(reopened.fetch(&h).unwrap().is_some());
            }
        }

        // Case B: Trailing REC_OBJECT with valid framing but corrupted CRC -> truncated cleanly.
        {
            let mut bad_rec = Vec::new();
            bad_rec.push(REC_OBJECT);
            bad_rec.extend_from_slice(&[0x55u8; 32]); // hash
            bad_rec.push(NodeObjectType::HotLedger as u8);
            bad_rec.extend_from_slice(&4u32.to_be_bytes()); // len = 4
            bad_rec.extend_from_slice(&[1, 2, 3, 4]); // data
            let good_crc = crc32_ieee(&bad_rec);
            bad_rec.extend_from_slice(&(good_crc ^ 0xFFFF_FFFF).to_be_bytes()); // flipped CRC
            let mut f = OpenOptions::new().append(true).open(&seg_file).unwrap();
            f.write_all(&bad_rec).unwrap();
            f.sync_data().unwrap();
        }
        {
            let reopened = TxLedgerStore::open(&dir).unwrap();
            assert_eq!(reopened.log_bytes(), clean_len);
            assert!(reopened.fetch(&[0x55u8; 32]).unwrap().is_none());
            for seq in 1..=4u32 {
                assert!(reopened.fetch_ledger_hash_by_seq(seq).unwrap().is_some());
            }
        }

        // Case C: Trailing REC_SEQ with bad CRC + unknown record tag -> truncated cleanly,
        // and subsequent appends work normally.
        {
            let mut bad_seq = [0u8; 41];
            bad_seq[0] = REC_SEQ;
            bad_seq[1..5].copy_from_slice(&99u32.to_be_bytes());
            bad_seq[5..37].copy_from_slice(&[0x77u8; 32]);
            bad_seq[37..41].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
            let mut f = OpenOptions::new().append(true).open(&seg_file).unwrap();
            f.write_all(&bad_seq).unwrap();
            f.write_all(&[0xFF, 0x00, 0x01]).unwrap();
            f.sync_data().unwrap();
        }
        {
            let reopened = TxLedgerStore::open(&dir).unwrap();
            assert_eq!(reopened.log_bytes(), clean_len);
            assert!(reopened.fetch_ledger_hash_by_seq(99).unwrap().is_none());
            let o5 = obj(5);
            reopened.store(o5.clone()).unwrap();
            reopened.record_ledger_seq(5, o5.hash).unwrap();
            assert_eq!(reopened.fetch_ledger_hash_by_seq(5).unwrap(), Some(o5.hash));
        }

        // Case D: Bad magic header or unsupported version fails closed with DataCorrupt.
        let bad_magic_dir = temp_dir("bad_magic");
        fs::create_dir_all(&bad_magic_dir).unwrap();
        let mut hdr = [0u8; 16];
        hdr[..8].copy_from_slice(b"BADMAGIC");
        hdr[8..12].copy_from_slice(&TX_LOG_VERSION.to_be_bytes());
        fs::write(segment_path(&bad_magic_dir, 0), hdr).unwrap();
        assert!(matches!(
            TxLedgerStore::open(&bad_magic_dir),
            Err(NodeStoreError::DataCorrupt(_))
        ));

        let bad_ver_dir = temp_dir("bad_version");
        fs::create_dir_all(&bad_ver_dir).unwrap();
        let mut vhdr = [0u8; 16];
        vhdr[..8].copy_from_slice(&TX_LOG_MAGIC);
        vhdr[8..12].copy_from_slice(&99u32.to_be_bytes());
        fs::write(segment_path(&bad_ver_dir, 0), vhdr).unwrap();
        assert!(matches!(
            TxLedgerStore::open(&bad_ver_dir),
            Err(NodeStoreError::DataCorrupt(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&bad_magic_dir);
        let _ = fs::remove_dir_all(&bad_ver_dir);
    }

    #[test]
    fn record_ledger_seq_clears_re_recorded_seq_from_retired_seqs() {
        let dir = temp_dir("rerecord_clears_retired");
        let store = TxLedgerStore::open_with_retention(&dir, Some(2)).unwrap();
        for seq in 1..=4u32 {
            let o = obj(seq);
            store.store(o.clone()).unwrap();
            store.record_ledger_seq(seq, o.hash).unwrap();
        }
        // Seqs 1 and 2 were retired when seg 1 rotated out at seq 4.
        // Re-recording seq 2 before draining must remove 2 from `retired_seqs`.
        let o2 = obj(2);
        store.store(o2.clone()).unwrap();
        store.record_ledger_seq(2, o2.hash).unwrap();

        let retired = store.drain_retired_seqs();
        assert!(
            retired.contains(&1),
            "seq 1 should remain retired: {retired:?}"
        );
        assert!(
            !retired.contains(&2),
            "re-recorded seq 2 must be cleared from retired_seqs: {retired:?}"
        );
        assert_eq!(store.fetch_ledger_hash_by_seq(2).unwrap(), Some(o2.hash));
        let _ = fs::remove_dir_all(&dir);
    }
}
