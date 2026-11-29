//! Crash-safe append-only disk [`NodeStore`] (`nodes.log` + `nodes.idx` + bounded LRU cache).

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use crate::cache::{CacheStats, LruCache};
use crate::crc32::{crc32, crc32_chunks};
use crate::error::NodeStoreError;
use crate::object::{NodeObject, NODE_OBJECT_PREFIX_LEN};
use crate::store::{extract_ledger_seq, NodeStore};

const LOG_FILENAME: &str = "nodes.log";
const IDX_FILENAME: &str = "nodes.idx";
const LOG_MAGIC: [u8; 8] = *b"XRPLNSL1";
const IDX_MAGIC: [u8; 8] = *b"XRPLNSI1";
const FORMAT_VERSION: u32 = 1;
const LOG_HEADER_LEN: u64 = 16;
const IDX_HEADER_LEN: usize = 36;
const IDX_ENTRY_LEN: usize = 44;
const IDX_SEQ_ENTRY_LEN: usize = 36;
const RECORD_OVERHEAD: usize = 40; // key[32] + blob_len[4] + crc32[4]
const MIN_BLOB_LEN: u32 = (NODE_OBJECT_PREFIX_LEN + 1) as u32;
const MAX_RECORD_BLOB_LEN: usize = 128 * 1024 * 1024; // 128 MiB sanity bound

/// Configuration options for [`FileNodeStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileNodeStoreConfig {
    /// Maximum number of [`NodeObject`]s cached in the bounded LRU read cache (`0` disables caching).
    pub cache_capacity: usize,
    /// Whether `store` and `store_batch` call `sync_data()` after appending records.
    pub sync_on_write: bool,
}

impl Default for FileNodeStoreConfig {
    fn default() -> Self {
        Self {
            cache_capacity: 16_384,
            sync_on_write: true,
        }
    }
}

/// Integrity verification summary returned by [`FileNodeStore::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerifyStats {
    /// Total number of valid records verified in `nodes.log`.
    pub record_count: u64,
    /// Total bytes verified (including the 16-byte log header).
    pub bytes_verified: u64,
}

/// Compaction summary returned by [`FileNodeStore::compact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompactStats {
    /// Number of unique records preserved in the compacted log.
    pub record_count: u64,
    /// Log size in bytes before compaction.
    pub old_log_bytes: u64,
    /// Log size in bytes after compaction.
    pub new_log_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
struct IndexEntry {
    offset: u64,
    blob_len: u32,
}

#[derive(Debug)]
struct FileIndex {
    entries: HashMap<[u8; 32], IndexEntry>,
    seq_index: HashMap<u32, [u8; 32]>,
    indexed_log_end: u64,
    dirty_index: bool,
    read_file: Arc<File>,
}

#[derive(Debug)]
struct LogWriter {
    file: File,
    log_end: u64,
}

/// Crash-safe append-only disk [`NodeStore`] with binary index recovery,
/// IEEE CRC-32 per-record checksums, compaction, and bounded LRU read cache.
#[derive(Debug)]
pub struct FileNodeStore {
    dir: PathBuf,
    config: FileNodeStoreConfig,
    state: RwLock<FileIndex>,
    writer: Mutex<LogWriter>,
    cache: Mutex<LruCache<[u8; 32], NodeObject>>,
}

impl FileNodeStore {
    /// Opens or creates a [`FileNodeStore`] in `dir` with [`FileNodeStoreConfig::default()`].
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, NodeStoreError> {
        Self::open_with_config(dir, FileNodeStoreConfig::default())
    }

    /// Opens or creates a [`FileNodeStore`] in `dir` with explicit `config`.
    pub fn open_with_config(
        dir: impl AsRef<Path>,
        config: FileNodeStoreConfig,
    ) -> Result<Self, NodeStoreError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let log_path = dir.join(LOG_FILENAME);
        let idx_path = dir.join(IDX_FILENAME);

        let existed = log_path.exists();
        let mut log_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&log_path)?;

        let mut log_len = log_file.metadata()?.len();
        if !existed || log_len == 0 {
            log_file.seek(SeekFrom::Start(0))?;
            write_log_header(&mut log_file)?;
            log_file.sync_data()?;

            let entries = HashMap::new();
            let seq_index = HashMap::new();
            write_index_atomic(&idx_path, LOG_HEADER_LEN, &entries, &seq_index)?;

            let read_file = Arc::new(File::open(&log_path)?);
            log_file.seek(SeekFrom::End(0))?;
            return Ok(Self {
                dir,
                config,
                state: RwLock::new(FileIndex {
                    entries,
                    seq_index,
                    indexed_log_end: LOG_HEADER_LEN,
                    dirty_index: false,
                    read_file,
                }),
                writer: Mutex::new(LogWriter {
                    file: log_file,
                    log_end: LOG_HEADER_LEN,
                }),
                cache: Mutex::new(LruCache::new(config.cache_capacity)),
            });
        }

        validate_log_header(&mut log_file, log_len)?;

        let mut entries: HashMap<[u8; 32], IndexEntry> = HashMap::new();
        let mut seq_index: HashMap<u32, [u8; 32]> = HashMap::new();
        let mut indexed_log_end: u64;
        let mut need_index_write = false;

        match try_load_index(&idx_path, log_len) {
            Some((loaded_end, loaded_entries, loaded_seqs)) => {
                entries = loaded_entries;
                seq_index = loaded_seqs;
                indexed_log_end = loaded_end;

                if indexed_log_end < log_len {
                    let (valid_end, truncated) = replay_log_range(
                        &mut log_file,
                        indexed_log_end,
                        log_len,
                        &mut entries,
                        &mut seq_index,
                    )?;
                    if truncated {
                        log_file.set_len(valid_end)?;
                        log_file.sync_data()?;
                    }
                    log_len = valid_end;
                    indexed_log_end = valid_end;
                    need_index_write = true;
                }
            }
            None => {
                let (valid_end, truncated) = replay_log_range(
                    &mut log_file,
                    LOG_HEADER_LEN,
                    log_len,
                    &mut entries,
                    &mut seq_index,
                )?;
                if truncated {
                    log_file.set_len(valid_end)?;
                    log_file.sync_data()?;
                }
                log_len = valid_end;
                indexed_log_end = valid_end;
                need_index_write = true;
            }
        }

        if need_index_write {
            write_index_atomic(&idx_path, indexed_log_end, &entries, &seq_index)?;
        }

        log_file.seek(SeekFrom::Start(log_len))?;
        let read_file = Arc::new(File::open(&log_path)?);

        Ok(Self {
            dir,
            config,
            state: RwLock::new(FileIndex {
                entries,
                seq_index,
                indexed_log_end,
                dirty_index: false,
                read_file,
            }),
            writer: Mutex::new(LogWriter {
                file: log_file,
                log_end: log_len,
            }),
            cache: Mutex::new(LruCache::new(config.cache_capacity)),
        })
    }

    /// Returns the directory path backing this store.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns the number of unique [`NodeObject`]s indexed in this store.
    pub fn len(&self) -> Result<usize, NodeStoreError> {
        let guard = self
            .state
            .read()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        Ok(guard.entries.len())
    }

    /// Returns `true` if the store contains no objects.
    pub fn is_empty(&self) -> Result<bool, NodeStoreError> {
        Ok(self.len()? == 0)
    }

    /// Returns a snapshot of bounded LRU cache statistics.
    pub fn cache_stats(&self) -> Result<CacheStats, NodeStoreError> {
        let guard = self
            .cache
            .lock()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        Ok(guard.stats())
    }

    /// Clears the in-memory LRU read cache (useful in tests to force disk reads).
    pub fn clear_cache(&self) -> Result<(), NodeStoreError> {
        let mut guard = self
            .cache
            .lock()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        guard.clear();
        Ok(())
    }

    /// Scans the entire data log and validates every record's length, CRC-32, and 9-byte header.
    pub fn verify(&self) -> Result<VerifyStats, NodeStoreError> {
        let mut writer = self
            .writer
            .lock()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        writer.file.flush()?;
        let log_end = writer.log_end;
        let log_path = self.dir.join(LOG_FILENAME);
        let mut file = File::open(&log_path)?;
        let actual_len = file.metadata()?.len();
        if actual_len < LOG_HEADER_LEN || actual_len != log_end {
            return Err(NodeStoreError::DataCorrupt(format!(
                "nodes.log length mismatch during verify: expected {log_end}, found {actual_len}"
            )));
        }
        validate_log_header(&mut file, actual_len)?;
        file.seek(SeekFrom::Start(LOG_HEADER_LEN))?;
        let mut reader = BufReader::new(file);

        let mut offset = LOG_HEADER_LEN;
        let mut record_count = 0u64;
        while offset < log_end {
            let obj = read_and_verify_sequential_record(&mut reader, offset, log_end)?;
            offset += (RECORD_OVERHEAD + obj.encoded_blob_len) as u64;
            record_count += 1;
        }

        Ok(VerifyStats {
            record_count,
            bytes_verified: offset,
        })
    }

    /// Iterates all indexed records in log-offset order, verifying each record on read.
    pub fn for_each(
        &self,
        mut visitor: impl FnMut(NodeObject) -> bool,
    ) -> Result<(), NodeStoreError> {
        let (ordered, read_file) = {
            let guard = self
                .state
                .read()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            let mut items: Vec<([u8; 32], IndexEntry)> =
                guard.entries.iter().map(|(k, v)| (*k, *v)).collect();
            items.sort_by_key(|(_, entry)| entry.offset);
            (items, Arc::clone(&guard.read_file))
        };

        for (hash, entry) in ordered {
            let obj = read_record_from_file(&read_file, &hash, entry)?;
            if !visitor(obj) {
                break;
            }
        }
        Ok(())
    }

    /// Rewrites `nodes.log` containing only unique live records in a crash-safe sequence.
    ///
    /// Removes `nodes.idx` *before* replacing `nodes.log` so any crash between
    /// log swap and index write triggers a clean full index rebuild on next `open()`.
    pub fn compact(&self) -> Result<CompactStats, NodeStoreError> {
        let mut writer = self
            .writer
            .lock()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        writer.file.flush()?;
        writer.file.sync_data()?;
        let old_log_bytes = writer.log_end;

        let (ordered, seq_snapshot, old_read_file) = {
            let guard = self
                .state
                .read()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            let mut items: Vec<([u8; 32], IndexEntry)> =
                guard.entries.iter().map(|(k, v)| (*k, *v)).collect();
            items.sort_by_key(|(_, entry)| entry.offset);
            (items, guard.seq_index.clone(), Arc::clone(&guard.read_file))
        };

        let compact_log_path = self.dir.join("nodes.log.compact.tmp");
        let compact_idx_path = self.dir.join("nodes.idx.compact.tmp");
        let log_path = self.dir.join(LOG_FILENAME);
        let idx_path = self.dir.join(IDX_FILENAME);

        let mut new_entries = HashMap::with_capacity(ordered.len());
        let mut new_offset = LOG_HEADER_LEN;
        let record_count = ordered.len() as u64;

        {
            let compact_file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&compact_log_path)?;
            let mut bw = BufWriter::new(compact_file);
            write_log_header(&mut bw)?;

            let mut buf = Vec::new();
            for (hash, entry) in &ordered {
                let raw_record_len = RECORD_OVERHEAD + entry.blob_len as usize;
                buf.resize(raw_record_len, 0);
                read_exact_at(&old_read_file, &mut buf, entry.offset)?;
                verify_record_buffer(hash, entry.blob_len, &buf)?;
                bw.write_all(&buf)?;
                new_entries.insert(
                    *hash,
                    IndexEntry {
                        offset: new_offset,
                        blob_len: entry.blob_len,
                    },
                );
                new_offset += raw_record_len as u64;
            }
            bw.flush()?;
            let inner = bw.into_inner().map_err(io::Error::from)?;
            inner.sync_data()?;
        }

        // Remove stale index BEFORE swapping the compacted log file.
        match fs::remove_file(&idx_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(NodeStoreError::Io(e)),
        }

        fs::rename(&compact_log_path, &log_path)?;

        let mut new_writer_file = OpenOptions::new().read(true).write(true).open(&log_path)?;
        new_writer_file.seek(SeekFrom::Start(new_offset))?;
        let new_read_file = Arc::new(File::open(&log_path)?);

        write_index_file(&compact_idx_path, new_offset, &new_entries, &seq_snapshot)?;
        fs::rename(&compact_idx_path, &idx_path)?;

        writer.file = new_writer_file;
        writer.log_end = new_offset;

        {
            let mut state = self
                .state
                .write()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            state.entries = new_entries;
            state.seq_index = seq_snapshot;
            state.indexed_log_end = new_offset;
            state.dirty_index = false;
            state.read_file = new_read_file;
        }

        Ok(CompactStats {
            record_count,
            old_log_bytes,
            new_log_bytes: new_offset,
        })
    }
}

impl NodeStore for FileNodeStore {
    fn fetch(&self, hash: &[u8; 32]) -> Result<Option<NodeObject>, NodeStoreError> {
        {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            if let Some(obj) = cache.get(hash) {
                return Ok(Some(obj.clone()));
            }
        }

        let (entry, read_file) = {
            let guard = self
                .state
                .read()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            let Some(entry) = guard.entries.get(hash).copied() else {
                return Ok(None);
            };
            (entry, Arc::clone(&guard.read_file))
        };

        let obj = read_record_from_file(&read_file, hash, entry)?;

        {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            cache.insert(*hash, obj.clone());
        }

        Ok(Some(obj))
    }

    fn store(&self, obj: NodeObject) -> Result<(), NodeStoreError> {
        self.store_batch(&[obj])
    }

    fn store_batch(&self, objs: &[NodeObject]) -> Result<(), NodeStoreError> {
        if objs.is_empty() {
            return Ok(());
        }

        let mut writer = self
            .writer
            .lock()
            .map_err(|_| NodeStoreError::LockPoisoned)?;

        let mut to_append: Vec<(&NodeObject, u32, usize)> = Vec::new();
        {
            let state = self
                .state
                .read()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            let mut batch_seen: HashSet<[u8; 32]> = HashSet::with_capacity(objs.len());
            for obj in objs {
                if obj.data.is_empty() {
                    return Err(NodeStoreError::InvalidObject(
                        "NodeObject payload cannot be empty".to_owned(),
                    ));
                }
                let blob_len_usize = NODE_OBJECT_PREFIX_LEN + obj.data.len();
                if blob_len_usize > MAX_RECORD_BLOB_LEN {
                    return Err(NodeStoreError::InvalidObject(format!(
                        "NodeObject blob exceeds maximum record size ({blob_len_usize} > {MAX_RECORD_BLOB_LEN})"
                    )));
                }
                if state.entries.contains_key(&obj.hash) || !batch_seen.insert(obj.hash) {
                    continue;
                }
                let blob_len = u32::try_from(blob_len_usize).map_err(|_| {
                    NodeStoreError::InvalidObject("NodeObject blob overflows u32".to_owned())
                })?;
                to_append.push((obj, blob_len, blob_len_usize));
            }
        }

        if to_append.is_empty() {
            return Ok(());
        }

        let total_bytes: usize = to_append
            .iter()
            .map(|(_, _, blob_len)| RECORD_OVERHEAD + *blob_len)
            .sum();
        let mut buf = Vec::with_capacity(total_bytes);
        let mut pending_entries = Vec::with_capacity(to_append.len());
        let mut cursor = writer.log_end;

        for (obj, blob_len, blob_len_usize) in &to_append {
            let record_start = buf.len();
            buf.extend_from_slice(&obj.hash);
            buf.extend_from_slice(&blob_len.to_be_bytes());
            obj.encode_blob_into(&mut buf);
            let checksum = crc32(&buf[record_start..record_start + 36 + *blob_len_usize]);
            buf.extend_from_slice(&checksum.to_be_bytes());

            pending_entries.push((
                *obj,
                IndexEntry {
                    offset: cursor,
                    blob_len: *blob_len,
                },
            ));
            cursor += (RECORD_OVERHEAD + *blob_len_usize) as u64;
        }

        let start_offset = writer.log_end;
        writer.file.seek(SeekFrom::Start(start_offset))?;
        writer.file.write_all(&buf)?;
        writer.file.flush()?;
        if self.config.sync_on_write {
            writer.file.sync_data()?;
        }
        writer.log_end = cursor;

        {
            let mut state = self
                .state
                .write()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            for (obj, entry) in &pending_entries {
                state.entries.insert(obj.hash, *entry);
                if let Some(seq) = extract_ledger_seq(obj) {
                    state.seq_index.insert(seq, obj.hash);
                }
            }
            state.dirty_index = true;
        }

        {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            for (obj, _) in pending_entries {
                cache.insert(obj.hash, obj.clone());
            }
        }

        Ok(())
    }

    fn contains(&self, hash: &[u8; 32]) -> Result<bool, NodeStoreError> {
        let guard = self
            .state
            .read()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        Ok(guard.entries.contains_key(hash))
    }

    fn sync(&self) -> Result<(), NodeStoreError> {
        let mut writer = self
            .writer
            .lock()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        writer.file.flush()?;
        writer.file.sync_data()?;
        let log_end = writer.log_end;

        let idx_path = self.dir.join(IDX_FILENAME);
        let (entries_snapshot, seq_snapshot, should_write) = {
            let state = self
                .state
                .read()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            let needs = state.dirty_index || state.indexed_log_end != log_end;
            if !needs {
                return Ok(());
            }
            (state.entries.clone(), state.seq_index.clone(), needs)
        };

        if should_write {
            write_index_atomic(&idx_path, log_end, &entries_snapshot, &seq_snapshot)?;
            let mut state = self
                .state
                .write()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            state.indexed_log_end = log_end;
            state.dirty_index = false;
        }

        Ok(())
    }

    fn fetch_ledger_hash_by_seq(&self, seq: u32) -> Result<Option<[u8; 32]>, NodeStoreError> {
        let guard = self
            .state
            .read()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        Ok(guard.seq_index.get(&seq).copied())
    }

    fn record_ledger_seq(&self, seq: u32, hash: [u8; 32]) -> Result<(), NodeStoreError> {
        let _writer = self
            .writer
            .lock()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        let mut guard = self
            .state
            .write()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        guard.seq_index.insert(seq, hash);
        guard.dirty_index = true;
        Ok(())
    }
}

struct VerifiedRecordMeta {
    encoded_blob_len: usize,
}

fn write_log_header(w: &mut impl Write) -> io::Result<()> {
    w.write_all(&LOG_MAGIC)?;
    w.write_all(&FORMAT_VERSION.to_be_bytes())?;
    w.write_all(&0u32.to_be_bytes())?;
    Ok(())
}

fn validate_log_header(file: &mut File, file_len: u64) -> Result<(), NodeStoreError> {
    if file_len < LOG_HEADER_LEN {
        return Err(NodeStoreError::DataCorrupt(format!(
            "nodes.log shorter than 16-byte header ({file_len} bytes)"
        )));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut header = [0u8; LOG_HEADER_LEN as usize];
    file.read_exact(&mut header)?;
    if header[0..8] != LOG_MAGIC {
        return Err(NodeStoreError::DataCorrupt(
            "nodes.log has invalid magic header".to_owned(),
        ));
    }
    let version = u32::from_be_bytes(header[8..12].try_into().expect("4 bytes"));
    if version != FORMAT_VERSION {
        return Err(NodeStoreError::DataCorrupt(format!(
            "unsupported nodes.log version: {version}"
        )));
    }
    Ok(())
}

fn write_index_atomic(
    idx_path: &Path,
    indexed_log_end: u64,
    entries: &HashMap<[u8; 32], IndexEntry>,
    seq_index: &HashMap<u32, [u8; 32]>,
) -> Result<(), NodeStoreError> {
    let tmp_path = idx_path.with_extension("idx.tmp");
    write_index_file(&tmp_path, indexed_log_end, entries, seq_index)?;
    fs::rename(&tmp_path, idx_path)?;
    if let Some(parent) = idx_path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn write_index_file(
    path: &Path,
    indexed_log_end: u64,
    entries: &HashMap<[u8; 32], IndexEntry>,
    seq_index: &HashMap<u32, [u8; 32]>,
) -> Result<(), NodeStoreError> {
    let entry_count = entries.len() as u64;
    let seq_count = seq_index.len() as u64;
    let total_len =
        IDX_HEADER_LEN + entries.len() * IDX_ENTRY_LEN + seq_index.len() * IDX_SEQ_ENTRY_LEN + 4;
    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(&IDX_MAGIC);
    buf.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    buf.extend_from_slice(&indexed_log_end.to_be_bytes());
    buf.extend_from_slice(&entry_count.to_be_bytes());
    buf.extend_from_slice(&seq_count.to_be_bytes());

    for (key, entry) in entries {
        buf.extend_from_slice(key);
        buf.extend_from_slice(&entry.offset.to_be_bytes());
        buf.extend_from_slice(&entry.blob_len.to_be_bytes());
    }

    for (&seq, hash) in seq_index {
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(hash);
    }

    let checksum = crc32(&buf);
    buf.extend_from_slice(&checksum.to_be_bytes());

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    file.write_all(&buf)?;
    file.flush()?;
    file.sync_data()?;
    Ok(())
}

#[allow(clippy::type_complexity)]
fn try_load_index(
    idx_path: &Path,
    log_len: u64,
) -> Option<(u64, HashMap<[u8; 32], IndexEntry>, HashMap<u32, [u8; 32]>)> {
    let bytes = fs::read(idx_path).ok()?;
    if bytes.len() < IDX_HEADER_LEN + 4 {
        return None;
    }
    if bytes[0..8] != IDX_MAGIC {
        return None;
    }
    let version = u32::from_be_bytes(bytes[8..12].try_into().ok()?);
    if version != FORMAT_VERSION {
        return None;
    }
    let indexed_log_end = u64::from_be_bytes(bytes[12..20].try_into().ok()?);
    if indexed_log_end < LOG_HEADER_LEN || indexed_log_end > log_len {
        return None;
    }
    let entry_count = usize::try_from(u64::from_be_bytes(bytes[20..28].try_into().ok()?)).ok()?;
    let seq_count = usize::try_from(u64::from_be_bytes(bytes[28..36].try_into().ok()?)).ok()?;

    let expected_len = IDX_HEADER_LEN
        .checked_add(entry_count.checked_mul(IDX_ENTRY_LEN)?)?
        .checked_add(seq_count.checked_mul(IDX_SEQ_ENTRY_LEN)?)?
        .checked_add(4)?;
    if bytes.len() != expected_len {
        return None;
    }

    let payload_end = bytes.len() - 4;
    let expected_crc = u32::from_be_bytes(bytes[payload_end..].try_into().ok()?);
    if crc32(&bytes[..payload_end]) != expected_crc {
        return None;
    }

    let mut entries = HashMap::with_capacity(entry_count);
    let mut cursor = IDX_HEADER_LEN;
    for _ in 0..entry_count {
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes[cursor..cursor + 32]);
        let offset = u64::from_be_bytes(bytes[cursor + 32..cursor + 40].try_into().ok()?);
        let blob_len = u32::from_be_bytes(bytes[cursor + 40..cursor + 44].try_into().ok()?);
        if offset < LOG_HEADER_LEN || blob_len < MIN_BLOB_LEN {
            return None;
        }
        let record_end = offset.checked_add(RECORD_OVERHEAD as u64 + u64::from(blob_len))?;
        if record_end > indexed_log_end {
            return None;
        }
        entries.insert(key, IndexEntry { offset, blob_len });
        cursor += IDX_ENTRY_LEN;
    }

    let mut seq_index = HashMap::with_capacity(seq_count);
    for _ in 0..seq_count {
        let seq = u32::from_be_bytes(bytes[cursor..cursor + 4].try_into().ok()?);
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes[cursor + 4..cursor + 36]);
        seq_index.insert(seq, hash);
        cursor += IDX_SEQ_ENTRY_LEN;
    }

    Some((indexed_log_end, entries, seq_index))
}

fn replay_log_range(
    log_file: &mut File,
    start_offset: u64,
    log_len: u64,
    entries: &mut HashMap<[u8; 32], IndexEntry>,
    seq_index: &mut HashMap<u32, [u8; 32]>,
) -> Result<(u64, bool), NodeStoreError> {
    log_file.seek(SeekFrom::Start(start_offset))?;
    let mut reader = BufReader::new(log_file);
    let mut offset = start_offset;
    let mut truncated = false;

    while offset < log_len {
        let remaining = log_len - offset;
        if remaining < (RECORD_OVERHEAD as u64 + u64::from(MIN_BLOB_LEN)) {
            truncated = true;
            break;
        }

        let mut hdr = [0u8; 36];
        if reader.read_exact(&mut hdr).is_err() {
            truncated = true;
            break;
        }

        let mut key = [0u8; 32];
        key.copy_from_slice(&hdr[0..32]);
        let blob_len = u32::from_be_bytes(hdr[32..36].try_into().expect("4 bytes"));
        let blob_len_usize = blob_len as usize;

        if blob_len < MIN_BLOB_LEN || blob_len_usize > MAX_RECORD_BLOB_LEN {
            truncated = true;
            break;
        }

        let total_record_len = RECORD_OVERHEAD as u64 + u64::from(blob_len);
        if total_record_len > remaining {
            truncated = true;
            break;
        }

        let mut blob_and_crc = vec![0u8; blob_len_usize + 4];
        if reader.read_exact(&mut blob_and_crc).is_err() {
            truncated = true;
            break;
        }

        let expected_crc =
            u32::from_be_bytes(blob_and_crc[blob_len_usize..].try_into().expect("4 bytes"));
        let computed_crc = crc32_chunks(&[&hdr, &blob_and_crc[..blob_len_usize]]);
        if computed_crc != expected_crc {
            truncated = true;
            break;
        }

        let Ok(obj) = NodeObject::decode_blob(key, &blob_and_crc[..blob_len_usize]) else {
            truncated = true;
            break;
        };

        entries
            .entry(key)
            .or_insert(IndexEntry { offset, blob_len });
        if let Some(seq) = extract_ledger_seq(&obj) {
            seq_index.insert(seq, key);
        }

        offset += total_record_len;
    }

    Ok((offset, truncated))
}

fn read_and_verify_sequential_record(
    reader: &mut impl Read,
    offset: u64,
    log_end: u64,
) -> Result<VerifiedRecordMeta, NodeStoreError> {
    let remaining = log_end - offset;
    if remaining < (RECORD_OVERHEAD as u64 + u64::from(MIN_BLOB_LEN)) {
        return Err(NodeStoreError::DataCorrupt(format!(
            "truncated record header at offset {offset}"
        )));
    }

    let mut hdr = [0u8; 36];
    reader.read_exact(&mut hdr).map_err(|e| {
        NodeStoreError::DataCorrupt(format!("failed reading record header at {offset}: {e}"))
    })?;

    let mut key = [0u8; 32];
    key.copy_from_slice(&hdr[0..32]);
    let blob_len = u32::from_be_bytes(hdr[32..36].try_into().expect("4 bytes"));
    let blob_len_usize = blob_len as usize;

    if blob_len < MIN_BLOB_LEN || blob_len_usize > MAX_RECORD_BLOB_LEN {
        return Err(NodeStoreError::DataCorrupt(format!(
            "invalid blob length {blob_len} at offset {offset}"
        )));
    }
    let total_record_len = RECORD_OVERHEAD as u64 + u64::from(blob_len);
    if total_record_len > remaining {
        return Err(NodeStoreError::DataCorrupt(format!(
            "record at offset {offset} extends past EOF ({total_record_len} > {remaining})"
        )));
    }

    let mut blob_and_crc = vec![0u8; blob_len_usize + 4];
    reader.read_exact(&mut blob_and_crc).map_err(|e| {
        NodeStoreError::DataCorrupt(format!("truncated record body at {offset}: {e}"))
    })?;

    let expected_crc =
        u32::from_be_bytes(blob_and_crc[blob_len_usize..].try_into().expect("4 bytes"));
    let computed_crc = crc32_chunks(&[&hdr, &blob_and_crc[..blob_len_usize]]);
    if computed_crc != expected_crc {
        return Err(NodeStoreError::DataCorrupt(format!(
            "CRC-32 mismatch at offset {offset}: expected {expected_crc:#010X}, got {computed_crc:#010X}"
        )));
    }

    NodeObject::decode_blob(key, &blob_and_crc[..blob_len_usize]).map_err(|e| {
        NodeStoreError::DataCorrupt(format!("invalid NodeObject blob at offset {offset}: {e}"))
    })?;

    Ok(VerifiedRecordMeta {
        encoded_blob_len: blob_len_usize,
    })
}

fn read_record_from_file(
    file: &File,
    hash: &[u8; 32],
    entry: IndexEntry,
) -> Result<NodeObject, NodeStoreError> {
    let blob_len_usize = entry.blob_len as usize;
    if entry.blob_len < MIN_BLOB_LEN || blob_len_usize > MAX_RECORD_BLOB_LEN {
        return Err(NodeStoreError::DataCorrupt(format!(
            "invalid indexed blob length {} at offset {}",
            entry.blob_len, entry.offset
        )));
    }

    let mut buf = vec![0u8; RECORD_OVERHEAD + blob_len_usize];
    read_exact_at(file, &mut buf, entry.offset)?;
    verify_record_buffer(hash, entry.blob_len, &buf)?;

    NodeObject::decode_blob(*hash, &buf[36..36 + blob_len_usize]).map_err(|e| {
        NodeStoreError::DataCorrupt(format!(
            "corrupt NodeObject blob at offset {}: {e}",
            entry.offset
        ))
    })
}

fn verify_record_buffer(
    expected_hash: &[u8; 32],
    expected_blob_len: u32,
    buf: &[u8],
) -> Result<(), NodeStoreError> {
    let blob_len_usize = expected_blob_len as usize;
    if buf.len() != RECORD_OVERHEAD + blob_len_usize {
        return Err(NodeStoreError::DataCorrupt(
            "record buffer length mismatch".to_owned(),
        ));
    }
    if &buf[0..32] != expected_hash {
        return Err(NodeStoreError::DataCorrupt(format!(
            "record key mismatch: expected {}, found {}",
            hex::encode_upper(expected_hash),
            hex::encode_upper(&buf[0..32])
        )));
    }
    let actual_blob_len = u32::from_be_bytes(buf[32..36].try_into().expect("4 bytes"));
    if actual_blob_len != expected_blob_len {
        return Err(NodeStoreError::DataCorrupt(format!(
            "record blob_len mismatch: expected {expected_blob_len}, found {actual_blob_len}"
        )));
    }
    let expected_crc = u32::from_be_bytes(buf[36 + blob_len_usize..].try_into().expect("4 bytes"));
    let actual_crc = crc32(&buf[..36 + blob_len_usize]);
    if actual_crc != expected_crc {
        return Err(NodeStoreError::DataCorrupt(format!(
            "record CRC-32 mismatch: expected {expected_crc:#010X}, got {actual_crc:#010X}"
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> Result<(), NodeStoreError> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        match file.read_at(buf, offset) {
            Ok(0) => {
                return Err(NodeStoreError::DataCorrupt(format!(
                    "unexpected EOF reading record at offset {offset}"
                )));
            }
            Ok(n) => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(NodeStoreError::Io(e)),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> Result<(), NodeStoreError> {
    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(offset))?;
    cloned.read_exact(buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            NodeStoreError::DataCorrupt(format!("unexpected EOF reading record at offset {offset}"))
        } else {
            NodeStoreError::Io(e)
        }
    })
}
