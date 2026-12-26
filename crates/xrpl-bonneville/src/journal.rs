//! Ledger journal: one entry per validated ledger.
//!
//! ```text
//! journal.log
//!   header (16 B): "XFSJNL01" | reserved[8]
//!   entry        : "XFJE" | body_len u32 | body | crc32c(body) u32
//!   body         : kind u8 | flags u8 | seq u32 | prev_seq u32 | root[32] | prev_root[32]
//!                  | objects u64 | inner_nodes u64
//!                  | start_seg u32 | start_off u64 | end_seg u32 | end_off u64
//!                  | header_len u32 | header_raw
//!                  | n_undo u32 | n_undo x ( key[32] | prev_loc u64 )
//! ```
//!
//! `start..end` is where the ledger's records sit in the object log, so the log
//! doubles as the redo log. The undo list holds, for every key the ledger
//! changed, where the previous version of that key lives (`0` = the key did not
//! exist). Because the log is append-only those are pointers, not copies.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::FlatStateError;
use crate::log::Loc;
use crate::util::{le_u32, Dec, Enc};
use crate::{Hash, Key};

const JOURNAL_MAGIC: &[u8; 8] = b"XFSJNL01";
pub(crate) const JOURNAL_HEADER_LEN: u64 = 16;
const ENTRY_MAGIC: &[u8; 4] = b"XFJE";
/// Sanity bound on one entry (a ledger changing ~50M keys would exceed it).
const MAX_ENTRY_BODY: usize = 1 << 31;

pub(crate) const JOURNAL_FILE: &str = "journal.log";
const JOURNAL_TMP: &str = "journal.tmp";

/// The state loaded by `bulk_load` (no undo list; its records span whole segments).
pub(crate) const KIND_BASE: u8 = 1;
/// One applied ledger.
pub(crate) const KIND_LEDGER: u8 = 2;
/// Marker written before a bulk load starts; without a following base entry the load never finished.
pub(crate) const KIND_BULK_START: u8 = 3;

/// The undo list was dropped (its targets may have been compacted away).
pub(crate) const FLAG_UNDO_DROPPED: u8 = 0x01;
/// The log range is stale (compaction moved the ledger's records).
pub(crate) const FLAG_RANGE_DROPPED: u8 = 0x02;

/// One journal entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub kind: u8,
    pub flags: u8,
    pub seq: u32,
    pub prev_seq: u32,
    pub root: Hash,
    pub prev_root: Hash,
    pub objects: u64,
    pub inner_nodes: u64,
    pub start: (u32, u64),
    pub end: (u32, u64),
    pub header: Vec<u8>,
    pub undo: Vec<(Key, Loc)>,
}

impl Entry {
    fn encode(&self) -> Result<Vec<u8>, FlatStateError> {
        let header_len = u32::try_from(self.header.len()).map_err(|_| {
            FlatStateError::Limit(format!(
                "journal entry header too large ({} bytes)",
                self.header.len()
            ))
        })?;
        let undo_count = u32::try_from(self.undo.len()).map_err(|_| {
            FlatStateError::Limit(format!(
                "journal entry undo list too large ({} items)",
                self.undo.len()
            ))
        })?;
        let body_len = 122usize
            .checked_add(self.header.len())
            .and_then(|n| {
                self.undo
                    .len()
                    .checked_mul(40)
                    .and_then(|u| n.checked_add(u))
            })
            .ok_or_else(|| {
                FlatStateError::Limit(format!(
                    "journal entry body exceeds maximum size ({MAX_ENTRY_BODY} bytes)"
                ))
            })?;
        if body_len > MAX_ENTRY_BODY {
            return Err(FlatStateError::Limit(format!(
                "journal entry body of {body_len} bytes exceeds maximum ({MAX_ENTRY_BODY} bytes)"
            )));
        }
        let mut e = Enc(Vec::with_capacity(body_len));
        e.u8(self.kind);
        e.u8(self.flags);
        e.u32(self.seq);
        e.u32(self.prev_seq);
        e.bytes(&self.root);
        e.bytes(&self.prev_root);
        e.u64(self.objects);
        e.u64(self.inner_nodes);
        e.u32(self.start.0);
        e.u64(self.start.1);
        e.u32(self.end.0);
        e.u64(self.end.1);
        e.u32(header_len);
        e.bytes(&self.header);
        e.u32(undo_count);
        for (key, loc) in &self.undo {
            e.bytes(key);
            e.u64(loc.0);
        }
        Ok(e.0)
    }

    fn decode(body: &[u8]) -> Option<Self> {
        let mut d = Dec::new(body);
        let kind = d.u8()?;
        let flags = d.u8()?;
        let seq = d.u32()?;
        let prev_seq = d.u32()?;
        let root = d.key()?;
        let prev_root = d.key()?;
        let objects = d.u64()?;
        let inner_nodes = d.u64()?;
        let start = (d.u32()?, d.u64()?);
        let end = (d.u32()?, d.u64()?);
        let header = d.var_bytes()?.to_vec();
        let n = d.u32()? as usize;
        let mut undo = Vec::with_capacity(n.min(1 << 20));
        for _ in 0..n {
            undo.push((d.key()?, Loc(d.u64()?)));
        }
        if !d.is_empty() || !matches!(kind, KIND_BASE | KIND_LEDGER | KIND_BULK_START) {
            return None;
        }
        Some(Self {
            kind,
            flags,
            seq,
            prev_seq,
            root,
            prev_root,
            objects,
            inner_nodes,
            start,
            end,
            header,
            undo,
        })
    }

    fn frame(&self) -> Result<Vec<u8>, FlatStateError> {
        let body = self.encode()?;
        if body.len() > MAX_ENTRY_BODY {
            return Err(FlatStateError::Limit(format!(
                "journal entry body of {} bytes exceeds maximum ({MAX_ENTRY_BODY} bytes)",
                body.len()
            )));
        }
        let body_len_u32 = u32::try_from(body.len()).map_err(|_| {
            FlatStateError::Limit(format!(
                "journal entry body of {} bytes exceeds u32::MAX",
                body.len()
            ))
        })?;
        let total_len = body.len().checked_add(12).ok_or_else(|| {
            FlatStateError::Limit("journal entry frame length overflow".to_owned())
        })?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(ENTRY_MAGIC);
        out.extend_from_slice(&body_len_u32.to_le_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(&crc32c::crc32c(&body).to_le_bytes());
        Ok(out)
    }
}

/// Parses every valid entry at the front of `bytes` (the journal body after its
/// header). Returns the entries and the number of bytes they occupy; parsing
/// stops silently at the first torn or corrupt entry.
fn parse_entries(bytes: &[u8]) -> (Vec<Entry>, usize) {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while bytes.len() - pos >= 12 {
        if &bytes[pos..pos + 4] != ENTRY_MAGIC {
            break;
        }
        let len = le_u32(&bytes[pos + 4..pos + 8]) as usize;
        if len > MAX_ENTRY_BODY || bytes.len() - pos - 12 < len {
            break;
        }
        let body = &bytes[pos + 8..pos + 8 + len];
        if crc32c::crc32c(body) != le_u32(&bytes[pos + 8 + len..pos + 12 + len]) {
            break;
        }
        let Some(entry) = Entry::decode(body) else {
            break;
        };
        entries.push(entry);
        pos += 12 + len;
    }
    (entries, pos)
}

/// The append-only journal file.
pub(crate) struct Journal {
    dir: PathBuf,
    file: File,
    /// Append position; bytes past it are not part of the journal.
    pub(crate) len: u64,
    dirty: AtomicBool,
}

impl Journal {
    fn header() -> [u8; JOURNAL_HEADER_LEN as usize] {
        let mut h = [0u8; JOURNAL_HEADER_LEN as usize];
        h[..8].copy_from_slice(JOURNAL_MAGIC);
        h
    }

    /// Creates (or replaces) an empty journal in `dir`.
    pub(crate) fn create(dir: &Path) -> Result<Self, FlatStateError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(dir.join(JOURNAL_FILE))?;
        file.write_all_at(&Self::header(), 0)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            file,
            len: JOURNAL_HEADER_LEN,
            dirty: AtomicBool::new(true),
        })
    }

    /// Opens the journal in `dir` and returns every valid entry in file order.
    ///
    /// Returns `Ok(None)` when the file is missing or its header is unreadable.
    /// A torn tail is not an error: the entries before it are returned and the
    /// append position is set right after the last valid one.
    pub(crate) fn open(dir: &Path) -> Result<Option<(Self, Vec<Entry>)>, FlatStateError> {
        let path = dir.join(JOURNAL_FILE);
        let mut file = match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        if bytes.len() < JOURNAL_HEADER_LEN as usize || &bytes[..8] != JOURNAL_MAGIC {
            return Ok(None);
        }
        let (entries, used) = parse_entries(&bytes[JOURNAL_HEADER_LEN as usize..]);
        Ok(Some((
            Self {
                dir: dir.to_path_buf(),
                file,
                len: JOURNAL_HEADER_LEN + used as u64,
                dirty: AtomicBool::new(false),
            },
            entries,
        )))
    }

    /// Appends one entry at the current position.
    pub(crate) fn append(&mut self, entry: &Entry) -> Result<(), FlatStateError> {
        let frame = entry.frame()?;
        self.dirty.store(true, Ordering::Release);
        self.file.write_all_at(&frame, self.len)?;
        self.len += frame.len() as u64;
        Ok(())
    }

    /// Re-reads every valid entry from disk.
    pub(crate) fn read_all(&self) -> Result<Vec<Entry>, FlatStateError> {
        let body_len = (self.len - JOURNAL_HEADER_LEN) as usize;
        let mut bytes = vec![0u8; body_len];
        self.file.read_exact_at(&mut bytes, JOURNAL_HEADER_LEN)?;
        let (entries, used) = parse_entries(&bytes);
        if used != body_len {
            return Err(FlatStateError::corrupt(
                "journal changed underneath the store",
            ));
        }
        Ok(entries)
    }

    /// Cuts the file at the current append position (drops a torn tail).
    pub(crate) fn truncate_to_len(&mut self) -> Result<(), FlatStateError> {
        if self.file.metadata()?.len() != self.len {
            self.file.set_len(self.len)?;
            self.dirty.store(true, Ordering::Release);
        }
        Ok(())
    }

    /// Atomically replaces the journal with exactly `entries`.
    pub(crate) fn rewrite(
        &mut self,
        entries: &[Entry],
        durable: bool,
    ) -> Result<(), FlatStateError> {
        self.rewrite_with_dir_sync(entries, durable, sync_dir)
    }

    fn rewrite_with_dir_sync<F>(
        &mut self,
        entries: &[Entry],
        durable: bool,
        dir_sync: F,
    ) -> Result<(), FlatStateError>
    where
        F: FnOnce(&Path) -> io::Result<()>,
    {
        let tmp = self.dir.join(JOURNAL_TMP);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        let mut buf = Self::header().to_vec();
        for e in entries {
            buf.extend_from_slice(&e.frame()?);
        }
        file.write_all_at(&buf, 0)?;
        if durable {
            file.sync_all()?;
        }
        std::fs::rename(&tmp, self.dir.join(JOURNAL_FILE))?;
        // Install the newly renamed handle immediately after `rename` succeeds so
        // `self.file` never stays pinned to the unlinked old journal inode if
        // `dir_sync` subsequently fails. Leave `dirty = true` until `dir_sync` succeeds.
        self.file = file;
        self.len = buf.len() as u64;
        self.dirty.store(true, Ordering::Release);
        if durable {
            dir_sync(&self.dir)?;
            self.dirty.store(false, Ordering::Release);
        }
        Ok(())
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        if self.dirty.swap(false, Ordering::AcqRel) {
            if let Err(e) = self.file.sync_data() {
                self.dirty.store(true, Ordering::Release);
                return Err(e);
            }
        }
        Ok(())
    }
}

/// `fsync`s a directory so renames and creations inside it are durable.
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(seq: u32) -> Entry {
        Entry {
            kind: KIND_LEDGER,
            flags: 0,
            seq,
            prev_seq: seq - 1,
            root: [seq as u8; 32],
            prev_root: [(seq - 1) as u8; 32],
            objects: 10,
            inner_nodes: 3,
            start: (1, 32),
            end: (1, 512),
            header: vec![7u8; 118],
            undo: vec![([1u8; 32], Loc::NONE), ([2u8; 32], Loc::new(1, 32, 48))],
        }
    }

    #[test]
    fn entries_roundtrip_and_torn_tail() {
        let a = sample(5);
        let b = sample(6);
        let a_frame = a.frame().unwrap();
        let mut bytes = a_frame.clone();
        bytes.extend_from_slice(&b.frame().unwrap());
        let (got, used) = parse_entries(&bytes);
        assert_eq!(got, vec![a.clone(), b]);
        assert_eq!(used, bytes.len());
        for cut in 0..bytes.len() {
            let (got, used) = parse_entries(&bytes[..cut]);
            assert!(got.len() <= 1);
            assert!(used <= cut);
            if cut >= a_frame.len() {
                assert_eq!(got.len(), 1);
            } else {
                assert!(got.is_empty());
            }
        }
        let mut flipped = bytes.clone();
        flipped[20] ^= 0x40;
        assert!(parse_entries(&flipped).0.is_empty());
    }

    #[test]
    fn rewrite_failed_dir_sync_still_switches_to_new_inode() {
        let dir =
            std::env::temp_dir().join(format!("bonneville-journal-h1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut j = Journal::create(&dir).unwrap();
        j.append(&sample(1)).unwrap();

        let err = j
            .rewrite_with_dir_sync(&[sample(2)], true, |_| {
                Err(io::Error::new(
                    io::ErrorKind::Other,
                    "injected sync_dir failure",
                ))
            })
            .unwrap_err();
        assert!(matches!(err, FlatStateError::Io(_)));
        assert!(j.dirty.load(Ordering::Acquire));

        // Subsequent appends MUST go to the newly renamed journal file, not the unlinked old inode.
        j.append(&sample(3)).unwrap();
        drop(j);

        let (_j2, entries) = Journal::open(&dir).unwrap().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].seq, 2);
        assert_eq!(entries[1].seq, 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_or_truncated_journal_and_write_failure_return_err() {
        let dir =
            std::env::temp_dir().join(format!("bonneville-journal-corrupt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let jpath = dir.join(JOURNAL_FILE);

        // 1. Truncated header (< JOURNAL_HEADER_LEN) returns Ok(None) cleanly.
        std::fs::write(&jpath, b"XFSJ").unwrap();
        assert!(matches!(Journal::open(&dir), Ok(None)));

        // 2. Corrupt header magic returns Ok(None) cleanly.
        let mut bad_magic = [0u8; JOURNAL_HEADER_LEN as usize];
        bad_magic[..8].copy_from_slice(b"BADMAGIC");
        std::fs::write(&jpath, bad_magic).unwrap();
        assert!(matches!(Journal::open(&dir), Ok(None)));

        // 3. Corrupting an entry body on disk causes read_all() to return Err(Corrupt) cleanly.
        let mut j = Journal::create(&dir).unwrap();
        j.append(&sample(1)).unwrap();
        let mut raw = std::fs::read(&jpath).unwrap();
        raw[JOURNAL_HEADER_LEN as usize + 12] ^= 0xFF;
        std::fs::write(&jpath, &raw).unwrap();
        assert!(matches!(j.read_all(), Err(FlatStateError::Corrupt(_))));

        // 4. Write/create failure on a non-existent directory returns Err(Io) cleanly.
        let missing = dir.join("does-not-exist").join("nested");
        assert!(matches!(
            Journal::create(&missing),
            Err(FlatStateError::Io(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
