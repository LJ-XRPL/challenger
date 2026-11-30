//! Lightweight, crash-safe append-only store (`txs.log`) for ledger headers
//! (`HotLedger`) and transaction trees (`HotTransactionNode`).
//!
//! Account state (`SHAMapKind::State`) lives exclusively in Bonneville `FlatState`.
//! Because `txs.log` never stores millions of account state nodes, it stays tiny
//! on disk and in RAM and opens in milliseconds without a multi-gigabyte `nodes.idx`.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use xrpl_nodestore::crc32::crc32 as crc32_ieee;
use xrpl_nodestore::{NodeObject, NodeObjectType, NodeStore, NodeStoreError};

const TX_LOG_FILENAME: &str = "txs.log";
const TX_LOG_MAGIC: [u8; 8] = *b"XRPLTXS1";
const TX_LOG_VERSION: u32 = 1;
const TX_LOG_HEADER_LEN: u64 = 16;

const REC_OBJECT: u8 = 1;
const REC_SEQ: u8 = 2;
const MAX_RECORD_LEN: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
struct ObjectLoc {
    data_offset: u64,
    data_len: u32,
    object_type: NodeObjectType,
}

struct TxStoreInner {
    log_end: u64,
    index: HashMap<[u8; 32], ObjectLoc>,
    seq_index: BTreeMap<u32, [u8; 32]>,
}

/// Lightweight append-only [`NodeStore`] for ledger headers and transaction trees.
///
/// Uses an `RwLock` over the in-memory offset index and positional `pread`/`pwrite`
/// (`FileExt::read_exact_at` / `write_all_at`) so concurrent RPC readers never
/// serialize against each other or against disk I/O.
pub struct TxLedgerStore {
    dir: PathBuf,
    file: File,
    inner: RwLock<TxStoreInner>,
}

impl std::fmt::Debug for TxLedgerStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxLedgerStore")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

impl TxLedgerStore {
    /// Opens or creates `txs.log` inside `dir`, truncating any torn tail cleanly.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, NodeStoreError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let path = dir.join(TX_LOG_FILENAME);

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
                    "txs.log shorter than {TX_LOG_HEADER_LEN}-byte header ({file_len} bytes)"
                )));
            }
            let mut hdr = [0u8; TX_LOG_HEADER_LEN as usize];
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut hdr)?;
            if hdr[..8] != TX_LOG_MAGIC {
                return Err(NodeStoreError::DataCorrupt(
                    "txs.log has invalid magic header".to_owned(),
                ));
            }
            let version = u32::from_be_bytes(hdr[8..12].try_into().expect("4-byte version"));
            if version != TX_LOG_VERSION {
                return Err(NodeStoreError::DataCorrupt(format!(
                    "unsupported txs.log version {version}"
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

        Ok(Self {
            dir,
            file,
            inner: RwLock::new(TxStoreInner {
                log_end,
                index,
                seq_index,
            }),
        })
    }

    /// Directory holding `txs.log`.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Number of unique objects indexed in `txs.log`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.read().map_or(0, |g| g.index.len())
    }

    /// Size of `txs.log` on disk in bytes.
    #[must_use]
    pub fn log_bytes(&self) -> u64 {
        self.inner.read().map_or(0, |g| g.log_end)
    }

    /// Removes `txs.log` inside `dir` if present (used on `--start`).
    pub fn remove_files(dir: &Path) -> std::io::Result<()> {
        let p = dir.join(TX_LOG_FILENAME);
        if p.exists() {
            fs::remove_file(p)?;
        }
        Ok(())
    }

    fn append_object(
        file: &File,
        inner: &mut TxStoreInner,
        obj: &NodeObject,
    ) -> Result<(), NodeStoreError> {
        if inner.index.contains_key(&obj.hash) {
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

        let start = inner.log_end;
        file.write_all_at(&buf, start)?;
        inner.log_end = start + buf.len() as u64;
        inner.index.insert(
            obj.hash,
            ObjectLoc {
                data_offset: start + 38,
                data_len,
                object_type: obj.object_type,
            },
        );
        Ok(())
    }
}

impl NodeStore for TxLedgerStore {
    fn fetch(&self, hash: &[u8; 32]) -> Result<Option<NodeObject>, NodeStoreError> {
        let loc = {
            let inner = self
                .inner
                .read()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            let Some(&loc) = inner.index.get(hash) else {
                return Ok(None);
            };
            loc
        };
        let mut data = vec![0u8; loc.data_len as usize];
        self.file.read_exact_at(&mut data, loc.data_offset)?;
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
        Self::append_object(&self.file, &mut inner, &object)
    }

    fn store_batch(&self, objects: &[NodeObject]) -> Result<(), NodeStoreError> {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        for obj in objects {
            Self::append_object(&self.file, &mut inner, obj)?;
        }
        Ok(())
    }

    fn contains(&self, hash: &[u8; 32]) -> Result<bool, NodeStoreError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        Ok(inner.index.contains_key(hash))
    }

    fn record_ledger_seq(&self, seq: u32, hash: [u8; 32]) -> Result<(), NodeStoreError> {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        if inner.seq_index.get(&seq) == Some(&hash) {
            return Ok(());
        }
        let mut buf = [0u8; 41];
        buf[0] = REC_SEQ;
        buf[1..5].copy_from_slice(&seq.to_be_bytes());
        buf[5..37].copy_from_slice(&hash);
        let crc = crc32_ieee(&buf[0..37]);
        buf[37..41].copy_from_slice(&crc.to_be_bytes());

        let start = inner.log_end;
        self.file.write_all_at(&buf, start)?;
        inner.log_end = start + 41;
        inner.seq_index.insert(seq, hash);
        Ok(())
    }

    fn fetch_ledger_hash_by_seq(&self, seq: u32) -> Result<Option<[u8; 32]>, NodeStoreError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        Ok(inner.seq_index.get(&seq).copied())
    }

    fn sync(&self) -> Result<(), NodeStoreError> {
        self.file.sync_data()?;
        Ok(())
    }
}
