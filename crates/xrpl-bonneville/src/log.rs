//! Append-only object log: segment files, record encoding, locations.
//!
//! ```text
//! segment file  objects-NNNNNN.log
//!   header (32 B): "XFSLOG01" | id u32 | clean_seq u32 | reserved[12] | crc32c u32
//!   record       : flags u8 | key[32] | seq u32 | len u32 | blob[len] | crc32c u32 | pad to 4 B
//! ```
//!
//! All integers are little-endian. The CRC covers `flags..blob`. `flags` bit 0
//! marks a tombstone (`len == 0`). Records are never modified in place.
//!
//! `clean_seq` is the newest ledger sequence `X` for which the segment is known
//! to hold no record that was superseded at a ledger `<= X` (see `compact.rs`).

use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use hashbrown::HashMap;

#[derive(Default, Clone, Copy)]
struct LocBuildHasher;

#[derive(Default)]
struct LocHasher(u64);

impl Hasher for LocHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from(b);
        }
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
}

impl BuildHasher for LocBuildHasher {
    type Hasher = LocHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        LocHasher(0)
    }
}

use crate::error::FlatStateError;
use crate::util::le_u32;
use crate::Key;

pub(crate) const SEG_MAGIC: &[u8; 8] = b"XFSLOG01";
pub(crate) const SEG_HEADER_LEN: u64 = 32;
/// `flags | key | seq | len`.
pub(crate) const REC_HEADER_LEN: usize = 41;
/// Header plus trailing CRC.
pub(crate) const REC_OVERHEAD: usize = 45;
pub(crate) const FLAG_TOMBSTONE: u8 = 0x01;
/// Largest blob the log accepts (far above any ledger object; a sanity bound for parsing).
pub(crate) const MAX_BLOB_LEN: usize = 1 << 28;
/// Offsets are stored divided by four in 30 bits.
pub(crate) const MAX_SEGMENT_BYTES: u64 = 1 << 32;
/// Segment ids are stored in 20 bits; id 0 is reserved for "no location".
pub(crate) const MAX_SEGMENT_ID: u32 = (1 << 20) - 1;

/// Packed location of one log record: `segment (20 bits) | offset/4 (30 bits) | padded_len/4 (14 bits)`.
///
/// The length lets a read fetch the whole record with a single positioned read.
/// Records of 65,532 bytes or more store the sentinel and are read in two steps.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub(crate) struct Loc(pub u64);

impl Loc {
    pub(crate) const NONE: Loc = Loc(0);
    const LEN_BITS: u32 = 14;
    const OFF_BITS: u32 = 30;
    const LEN_BIG: u64 = (1 << Self::LEN_BITS) - 1;

    #[inline]
    pub(crate) fn new(seg: u32, off: u64, padded_len: usize) -> Self {
        debug_assert!(seg != 0 && seg <= MAX_SEGMENT_ID);
        debug_assert!(off.is_multiple_of(4) && off < MAX_SEGMENT_BYTES);
        debug_assert!(padded_len.is_multiple_of(4) && padded_len >= REC_OVERHEAD);
        let l4 = ((padded_len / 4) as u64).min(Self::LEN_BIG);
        Loc((u64::from(seg) << (Self::LEN_BITS + Self::OFF_BITS))
            | ((off / 4) << Self::LEN_BITS)
            | l4)
    }

    #[inline]
    pub(crate) fn seg(self) -> u32 {
        (self.0 >> (Self::LEN_BITS + Self::OFF_BITS)) as u32
    }

    #[inline]
    pub(crate) fn off(self) -> u64 {
        ((self.0 >> Self::LEN_BITS) & ((1 << Self::OFF_BITS) - 1)) * 4
    }

    /// Padded record length if it fits the 14-bit field.
    #[inline]
    pub(crate) fn len_hint(self) -> Option<usize> {
        let l4 = self.0 & Self::LEN_BIG;
        if l4 == Self::LEN_BIG {
            None
        } else {
            Some(l4 as usize * 4)
        }
    }

    #[inline]
    pub(crate) fn is_none(self) -> bool {
        self.0 == 0
    }
}

/// On-disk size of a record carrying `blob_len` bytes (padded to 4 bytes).
#[inline]
pub(crate) fn padded_len(blob_len: usize) -> usize {
    (REC_OVERHEAD + blob_len + 3) & !3
}

/// Appends one encoded record to `out`; returns its padded length.
pub(crate) fn encode_record(
    out: &mut Vec<u8>,
    flags: u8,
    key: &Key,
    seq: u32,
    blob: &[u8],
) -> usize {
    let start = out.len();
    out.push(flags);
    out.extend_from_slice(key);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    out.extend_from_slice(blob);
    let crc = crc32c::crc32c(&out[start..]);
    out.extend_from_slice(&crc.to_le_bytes());
    let padded = padded_len(blob.len());
    out.resize(start + padded, 0);
    padded
}

/// A record parsed in place.
#[derive(Debug)]
pub(crate) struct RecordRef<'a> {
    pub flags: u8,
    pub key: Key,
    pub seq: u32,
    pub blob: &'a [u8],
    pub padded_len: usize,
}

impl RecordRef<'_> {
    pub(crate) fn is_tombstone(&self) -> bool {
        self.flags & FLAG_TOMBSTONE != 0
    }
}

/// Result of trying to parse a record at the start of a buffer.
#[derive(Debug)]
pub(crate) enum Parsed<'a> {
    /// A complete record with a valid CRC.
    Record(RecordRef<'a>),
    /// The buffer ends before the record does; at least this many bytes are needed.
    NeedMore(usize),
    /// Not a valid record (bad flags, absurd length, CRC mismatch).
    Bad(&'static str),
}

/// Parses and CRC-checks the record at the start of `buf`.
pub(crate) fn parse_record(buf: &[u8]) -> Parsed<'_> {
    if buf.len() < REC_HEADER_LEN {
        return Parsed::NeedMore(REC_HEADER_LEN);
    }
    let flags = buf[0];
    if flags & !FLAG_TOMBSTONE != 0 {
        return Parsed::Bad("unknown record flags");
    }
    let len = le_u32(&buf[37..41]) as usize;
    if len > MAX_BLOB_LEN {
        return Parsed::Bad("record length out of range");
    }
    if (flags & FLAG_TOMBSTONE != 0) != (len == 0) {
        return Parsed::Bad("record flags disagree with length");
    }
    let padded = padded_len(len);
    if buf.len() < padded {
        return Parsed::NeedMore(padded);
    }
    let body = REC_HEADER_LEN + len;
    if crc32c::crc32c(&buf[..body]) != le_u32(&buf[body..body + 4]) {
        return Parsed::Bad("record CRC mismatch");
    }
    Parsed::Record(RecordRef {
        flags,
        key: buf[1..33].try_into().expect("32-byte key"),
        seq: le_u32(&buf[33..37]),
        blob: &buf[REC_HEADER_LEN..body],
        padded_len: padded,
    })
}

/// An owned record read from the log.
pub(crate) struct OwnedRecord {
    buf: Vec<u8>,
    pub flags: u8,
    pub key: Key,
    pub seq: u32,
    blob_len: usize,
}

impl OwnedRecord {
    pub(crate) fn blob(&self) -> &[u8] {
        &self.buf[REC_HEADER_LEN..REC_HEADER_LEN + self.blob_len]
    }

    pub(crate) fn is_tombstone(&self) -> bool {
        self.flags & FLAG_TOMBSTONE != 0
    }

    /// Padded on-disk size.
    pub(crate) fn padded_len(&self) -> usize {
        padded_len(self.blob_len)
    }

    /// Consumes the record, returning just the blob (one `memmove`, no reallocation).
    pub(crate) fn into_blob(mut self) -> Vec<u8> {
        self.buf
            .copy_within(REC_HEADER_LEN..REC_HEADER_LEN + self.blob_len, 0);
        self.buf.truncate(self.blob_len);
        self.buf
    }
}

/// Shared handle to an open segment file.
///
/// Active [`crate::StateSnapshot`] instances hold `Arc<SegmentHandle>` references.
/// Compaction marks superseded segments for reclamation only after the replacement
/// checkpoint is durable; the underlying file is unlinked strictly when the final
/// `Arc<SegmentHandle>` drops.
pub(crate) struct SegmentHandle {
    pub id: u32,
    pub file: File,
    path: PathBuf,
    unlink_on_drop: AtomicBool,
}

impl SegmentHandle {
    pub(crate) fn new(id: u32, file: File, path: PathBuf) -> Self {
        Self {
            id,
            file,
            path,
            unlink_on_drop: AtomicBool::new(false),
        }
    }

    /// Marks this segment file to be unlinked when the last `Arc<SegmentHandle>` drops.
    pub(crate) fn mark_unlink_on_drop(&self) {
        self.unlink_on_drop.store(true, Ordering::Release);
    }
}

impl Drop for SegmentHandle {
    fn drop(&mut self) {
        if self.unlink_on_drop.load(Ordering::Acquire) {
            let _ = crate::util::remove_if_exists(&self.path);
        }
    }
}

fn read_exact_from_file(
    seg_id: u32,
    file: &File,
    seg_len: u64,
    buf: &mut [u8],
    off: u64,
) -> Result<(), FlatStateError> {
    if off + buf.len() as u64 > seg_len {
        return Err(FlatStateError::corrupt(format!(
            "read of {} bytes at offset {off} runs past the end of segment {seg_id} ({seg_len} bytes)",
            buf.len(),
        )));
    }
    file.read_exact_at(buf, off)?;
    Ok(())
}

pub(crate) fn read_record_from_file(
    seg_id: u32,
    file: &File,
    seg_len: u64,
    loc: Loc,
) -> Result<OwnedRecord, FlatStateError> {
    let off = loc.off();
    let total = match loc.len_hint() {
        Some(n) => n,
        None => {
            let mut hdr = [0u8; REC_HEADER_LEN];
            read_exact_from_file(seg_id, file, seg_len, &mut hdr, off)?;
            let len = le_u32(&hdr[37..41]) as usize;
            if len > MAX_BLOB_LEN {
                return Err(FlatStateError::corrupt("record length out of range"));
            }
            padded_len(len)
        }
    };
    let mut buf = vec![0u8; total];
    read_exact_from_file(seg_id, file, seg_len, &mut buf, off)?;
    match parse_record(&buf) {
        Parsed::Record(r) if r.padded_len == total => {
            let (flags, key, seq, blob_len) = (r.flags, r.key, r.seq, r.blob.len());
            Ok(OwnedRecord {
                buf,
                flags,
                key,
                seq,
                blob_len,
            })
        }
        Parsed::Record(_) | Parsed::NeedMore(_) => Err(FlatStateError::corrupt(format!(
            "record at segment {seg_id} offset {off} has an unexpected length",
        ))),
        Parsed::Bad(why) => Err(FlatStateError::corrupt(format!(
            "record at segment {seg_id} offset {off}: {why}",
        ))),
    }
}

/// Number of lock shards in [`RecordCache`] (power of two).
const RECORD_CACHE_SHARDS: usize = 64;
/// Maximum cached records per shard (`64 * 2048 = 131,072` hot records total).
const RECORD_CACHE_SHARD_CAP: usize = 2048;
/// Maximum blob size admitted into [`RecordCache`] to keep RAM strictly bounded.
const RECORD_CACHE_MAX_BLOB_BYTES: usize = 64 * 1024;

/// Immutable cached log record keyed by its immutable [`Loc`].
pub(crate) struct CachedRecord {
    pub flags: u8,
    pub key: Key,
    pub blob: Arc<[u8]>,
}

impl CachedRecord {
    #[inline]
    pub(crate) fn is_tombstone(&self) -> bool {
        self.flags & FLAG_TOMBSTONE != 0
    }
}

struct CacheShard {
    map: HashMap<Loc, Arc<CachedRecord>, LocBuildHasher>,
    ring: Vec<Loc>,
    cursor: usize,
    cap: usize,
}

impl CacheShard {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::with_hasher(LocBuildHasher),
            ring: Vec::new(),
            cursor: 0,
            cap: cap.max(1),
        }
    }

    fn insert(&mut self, loc: Loc, rec: Arc<CachedRecord>) {
        if self.map.contains_key(&loc) {
            return;
        }
        if self.ring.len() < self.cap {
            self.ring.push(loc);
            self.map.insert(loc, rec);
        } else {
            let victim = self.ring[self.cursor];
            self.map.remove(&victim);
            self.ring[self.cursor] = loc;
            self.cursor = (self.cursor + 1) % self.cap;
            self.map.insert(loc, rec);
        }
    }
}

/// Sharded, bounded read-through cache for immutable log records keyed by [`Loc`].
///
/// Because Bonneville log records at a given [`Loc`] are never mutated in place, cached
/// entries never require invalidation; reads on cache hit take only a shared shard read
/// lock with zero syscalls and zero CRC recomputation.
pub(crate) struct RecordCache {
    shards: [RwLock<CacheShard>; RECORD_CACHE_SHARDS],
    shard_cap: usize,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl RecordCache {
    pub(crate) fn with_capacity(total_cap: usize) -> Self {
        let shard_cap = (total_cap / RECORD_CACHE_SHARDS).max(64);
        Self {
            shards: std::array::from_fn(|_| RwLock::new(CacheShard::new(shard_cap))),
            shard_cap,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    #[inline]
    fn shard_idx(loc: Loc) -> usize {
        (loc.0.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 58) as usize
    }

    #[inline]
    pub(crate) fn get(&self, loc: Loc) -> Option<Arc<CachedRecord>> {
        let hit = self.shards[Self::shard_idx(loc)]
            .read()
            .ok()
            .and_then(|shard| shard.map.get(&loc).cloned());
        if hit.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    pub(crate) fn put(&self, loc: Loc, rec: Arc<CachedRecord>) {
        if rec.blob.len() > RECORD_CACHE_MAX_BLOB_BYTES {
            return;
        }
        if let Ok(mut shard) = self.shards[Self::shard_idx(loc)].write() {
            shard.insert(loc, rec);
        }
    }

    pub(crate) fn stats(&self) -> (u64, u64, usize, usize) {
        let hits = self.hits.load(Ordering::Relaxed);
        let misses = self.misses.load(Ordering::Relaxed);
        let len: usize = self
            .shards
            .iter()
            .map(|s| s.read().map(|g| g.map.len()).unwrap_or(0))
            .sum();
        (hits, misses, len, RECORD_CACHE_SHARDS * self.shard_cap)
    }
}

/// Immutable point-in-time table of open segment handles and their committed lengths.
pub(crate) struct SegmentTable {
    first_id: u32,
    segs: Vec<Option<(Arc<SegmentHandle>, u64)>>,
    cache: Arc<RecordCache>,
}

impl SegmentTable {
    #[inline]
    pub(crate) fn get_cached(&self, loc: Loc) -> Option<Arc<CachedRecord>> {
        self.cache.get(loc)
    }

    pub(crate) fn read_cached_or_disk(
        &self,
        loc: Loc,
    ) -> Result<Arc<CachedRecord>, FlatStateError> {
        if let Some(rec) = self.cache.get(loc) {
            return Ok(rec);
        }
        let owned = self.read_from_disk(loc)?;
        let rec = Arc::new(CachedRecord {
            flags: owned.flags,
            key: owned.key,
            blob: Arc::from(owned.blob()),
        });
        self.cache.put(loc, Arc::clone(&rec));
        Ok(rec)
    }

    fn read_from_disk(&self, loc: Loc) -> Result<OwnedRecord, FlatStateError> {
        let idx = loc.seg().checked_sub(self.first_id).map(|i| i as usize);
        let (handle, len) = idx
            .and_then(|i| self.segs.get(i))
            .and_then(|s| s.as_ref())
            .ok_or_else(|| {
                FlatStateError::corrupt(format!("location points at missing segment {}", loc.seg()))
            })?;
        read_record_from_file(handle.id, &handle.file, *len, loc)
    }

    pub(crate) fn read(&self, loc: Loc) -> Result<OwnedRecord, FlatStateError> {
        self.read_from_disk(loc)
    }

    /// Coalesced zero-copy batch reader for a slice of `(orig_idx, key, loc)` tuples sorted
    /// by `loc` ascending. Serves RAM-cached records immediately and coalesces nearby uncached
    /// records in the same segment (gap <= 32 KiB, window <= 256 KiB) into a single sequential
    /// `read_exact_at` syscall with full CRC32C verification.
    pub(crate) fn visit_coalesced_locs<F>(
        &self,
        sorted_locs: &[(usize, Key, u64)],
        mut on_blob: F,
    ) -> Result<(), FlatStateError>
    where
        F: FnMut(usize, Key, &[u8]) -> Result<(), FlatStateError>,
    {
        const MAX_GAP: u64 = 32 * 1024;
        const MAX_WINDOW: u64 = 256 * 1024;

        let mut buf: Vec<u8> = Vec::new();
        let mut i = 0usize;
        while i < sorted_locs.len() {
            let (orig_idx, key, loc_raw) = sorted_locs[i];
            let loc = Loc(loc_raw);
            if let Some(rec) = self.cache.get(loc) {
                if rec.key == key {
                    if rec.is_tombstone() {
                        return Err(FlatStateError::corrupt("tree leaf points at a tombstone"));
                    }
                    on_blob(orig_idx, key, &rec.blob)?;
                }
                i += 1;
                continue;
            }
            let Some(first_len) = loc.len_hint() else {
                let rec = self.read_cached_or_disk(loc)?;
                if rec.key == key {
                    if rec.is_tombstone() {
                        return Err(FlatStateError::corrupt("tree leaf points at a tombstone"));
                    }
                    on_blob(orig_idx, key, &rec.blob)?;
                }
                i += 1;
                continue;
            };
            let seg_id = loc.seg();
            let Some((handle, seg_len)) = seg_id
                .checked_sub(self.first_id)
                .and_then(|idx| self.segs.get(idx as usize))
                .and_then(|s| s.as_ref())
            else {
                return Err(FlatStateError::corrupt(format!(
                    "location points at missing segment {seg_id}"
                )));
            };
            let win_start = loc.off();
            let Some(mut win_end) = win_start.checked_add(first_len as u64) else {
                return Err(FlatStateError::corrupt("record offset overflow"));
            };
            if win_end > *seg_len {
                let rec = self.read_cached_or_disk(loc)?;
                if rec.key == key {
                    if rec.is_tombstone() {
                        return Err(FlatStateError::corrupt("tree leaf points at a tombstone"));
                    }
                    on_blob(orig_idx, key, &rec.blob)?;
                }
                i += 1;
                continue;
            }

            // Extend window across consecutive uncached items in the same segment.
            let mut j = i + 1;
            while j < sorted_locs.len() {
                let next_loc = Loc(sorted_locs[j].2);
                if next_loc.seg() != seg_id {
                    break;
                }
                if self.cache.get(next_loc).is_some() {
                    break;
                }
                let Some(next_len) = next_loc.len_hint() else {
                    break;
                };
                let next_off = next_loc.off();
                let Some(next_end) = next_off.checked_add(next_len as u64) else {
                    break;
                };
                if next_off < win_start || next_end > *seg_len {
                    break;
                }
                let gap = next_off.saturating_sub(win_end);
                if gap > MAX_GAP || next_end - win_start > MAX_WINDOW {
                    break;
                }
                if next_end > win_end {
                    win_end = next_end;
                }
                j += 1;
            }

            let span = (win_end - win_start) as usize;
            buf.resize(span, 0);
            handle.file.read_exact_at(&mut buf, win_start)?;

            for &(item_idx, item_key, item_loc_raw) in &sorted_locs[i..j] {
                let item_loc = Loc(item_loc_raw);
                let rel = (item_loc.off() - win_start) as usize;
                let hint = item_loc.len_hint().unwrap_or(0);
                let slice = &buf[rel..(rel + hint).min(buf.len())];
                match parse_record(slice) {
                    Parsed::Record(rec) => {
                        if rec.padded_len != hint {
                            return Err(FlatStateError::corrupt(
                                "record length disagrees with location hint",
                            ));
                        }
                        if rec.key == item_key {
                            if rec.is_tombstone() {
                                return Err(FlatStateError::corrupt(
                                    "tree leaf points at a tombstone",
                                ));
                            }
                            on_blob(item_idx, item_key, rec.blob)?;
                        }
                    }
                    Parsed::NeedMore(_) => {
                        let rec = self.read_cached_or_disk(item_loc)?;
                        if rec.key == item_key {
                            if rec.is_tombstone() {
                                return Err(FlatStateError::corrupt(
                                    "tree leaf points at a tombstone",
                                ));
                            }
                            on_blob(item_idx, item_key, &rec.blob)?;
                        }
                    }
                    Parsed::Bad(reason) => {
                        return Err(FlatStateError::corrupt(format!(
                            "segment {} off {}: {reason}",
                            seg_id,
                            item_loc.off()
                        )));
                    }
                }
            }
            i = j;
        }
        Ok(())
    }
}

/// One open segment file plus its bookkeeping.
pub(crate) struct Segment {
    pub id: u32,
    pub handle: Arc<SegmentHandle>,
    /// Committed length; bytes past it are not part of the store.
    pub len: u64,
    pub clean_seq: u32,
    /// Bytes of data records still referenced by a retained tree version.
    pub live_bytes: u64,
    /// Bytes of tombstone records.
    pub tomb_bytes: u64,
    dirty: AtomicBool,
}

impl Segment {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_prepared(
        id: u32,
        file: File,
        path: PathBuf,
        len: u64,
        clean_seq: u32,
        live_bytes: u64,
        tomb_bytes: u64,
        dirty: bool,
    ) -> Self {
        Self {
            id,
            handle: Arc::new(SegmentHandle::new(id, file, path)),
            len,
            clean_seq,
            live_bytes,
            tomb_bytes,
            dirty: AtomicBool::new(dirty),
        }
    }

    #[inline]
    pub(crate) fn file(&self) -> &File {
        &self.handle.file
    }

    fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
    }
}

pub(crate) fn encode_segment_header(id: u32, clean_seq: u32) -> [u8; SEG_HEADER_LEN as usize] {
    let mut h = [0u8; SEG_HEADER_LEN as usize];
    h[..8].copy_from_slice(SEG_MAGIC);
    h[8..12].copy_from_slice(&id.to_le_bytes());
    h[12..16].copy_from_slice(&clean_seq.to_le_bytes());
    let crc = crc32c::crc32c(&h[..28]);
    h[28..32].copy_from_slice(&crc.to_le_bytes());
    h
}

/// Reads and validates a segment header; returns `(id, clean_seq)`.
pub(crate) fn read_segment_header(file: &File) -> Result<(u32, u32), FlatStateError> {
    let mut h = [0u8; SEG_HEADER_LEN as usize];
    file.read_exact_at(&mut h, 0)
        .map_err(|e| FlatStateError::corrupt(format!("segment header unreadable: {e}")))?;
    if &h[..8] != SEG_MAGIC || crc32c::crc32c(&h[..28]) != le_u32(&h[28..32]) {
        return Err(FlatStateError::corrupt("bad segment header"));
    }
    Ok((le_u32(&h[8..12]), le_u32(&h[12..16])))
}

pub(crate) fn segment_path(dir: &Path, id: u32) -> PathBuf {
    dir.join(format!("objects-{id:06}.log"))
}

/// Parses `objects-NNNNNN.log` into its id, rejecting out-of-range ids (`0` or `> MAX_SEGMENT_ID`).
pub(crate) fn parse_segment_name(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("objects-")?.strip_suffix(".log")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id: u32 = digits.parse().ok()?;
    if id == 0 || id > MAX_SEGMENT_ID {
        return None;
    }
    Some(id)
}

/// Lists `(id, path, file_len)` of every segment file in `dir`, ascending by id.
pub(crate) fn list_segment_files(dir: &Path) -> io::Result<Vec<(u32, PathBuf, u64)>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(id) = parse_segment_name(name) {
            out.push((id, entry.path(), entry.metadata()?.len()));
        }
    }
    out.sort_unstable_by_key(|e| e.0);
    Ok(out)
}

fn is_rollback_tmp_name(name: &str) -> bool {
    name.strip_suffix(".rollback.tmp")
        .is_some_and(|base| parse_segment_name(base).is_some())
}

/// Removes orphaned `objects-*.log.rollback.tmp` files left behind by an interrupted rollback.
pub(crate) fn remove_rollback_tmps(dir: &Path) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            tracing::warn!(
                dir = %dir.display(),
                %err,
                "failed to read directory while cleaning rollback tmp files"
            );
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                tracing::warn!(
                    dir = %dir.display(),
                    %err,
                    "failed to read directory entry while cleaning rollback tmp files"
                );
                continue;
            }
        };
        if entry.file_name().to_str().is_some_and(is_rollback_tmp_name) {
            let path = entry.path();
            if let Err(err) = crate::util::remove_if_exists(&path) {
                tracing::warn!(
                    path = %path.display(),
                    %err,
                    "failed to remove orphaned rollback tmp file"
                );
            }
        }
    }
}

/// The set of segment files making up the object log.
pub(crate) struct Log {
    dir: PathBuf,
    first_id: u32,
    segs: Vec<Option<Segment>>,
    /// Segment currently receiving appends (`0` = none; one is created on demand).
    pub(crate) active: u32,
    pub(crate) next_id: u32,
    pub(crate) segment_bytes: u64,
    /// A segment file was created since the directory was last synced.
    dir_dirty: AtomicBool,
    /// Shared hot-record cache reused across snapshots of the same timeline.
    record_cache: Arc<RecordCache>,
    record_cache_capacity: usize,
}

impl Log {
    pub(crate) fn new(dir: &Path, segment_bytes: u64, record_cache_capacity: usize) -> Self {
        let cap = if record_cache_capacity == 0 {
            RECORD_CACHE_SHARDS * RECORD_CACHE_SHARD_CAP
        } else {
            record_cache_capacity
        };
        Self {
            dir: dir.to_path_buf(),
            first_id: 1,
            segs: Vec::new(),
            active: 0,
            next_id: 1,
            segment_bytes: segment_bytes.clamp(4096, MAX_SEGMENT_BYTES - 4096),
            dir_dirty: AtomicBool::new(false),
            record_cache: Arc::new(RecordCache::with_capacity(cap)),
            record_cache_capacity: cap,
        }
    }

    #[inline]
    pub(crate) fn seg(&self, id: u32) -> Option<&Segment> {
        let i = id.checked_sub(self.first_id)? as usize;
        self.segs.get(i)?.as_ref()
    }

    pub(crate) fn seg_mut(&mut self, id: u32) -> Option<&mut Segment> {
        let i = id.checked_sub(self.first_id)? as usize;
        self.segs.get_mut(i)?.as_mut()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Segment> {
        self.segs.iter().flatten()
    }

    pub(crate) fn ids(&self) -> Vec<u32> {
        self.iter().map(|s| s.id).collect()
    }

    fn register(&mut self, seg: Segment) {
        let id = seg.id;
        if self.segs.is_empty() {
            self.first_id = id;
        } else if id < self.first_id {
            let shift = (self.first_id - id) as usize;
            let mut fresh: Vec<Option<Segment>> = Vec::with_capacity(self.segs.len() + shift);
            fresh.resize_with(shift, || None);
            fresh.append(&mut self.segs);
            self.segs = fresh;
            self.first_id = id;
        }
        let i = (id - self.first_id) as usize;
        if i >= self.segs.len() {
            self.segs.resize_with(i + 1, || None);
        }
        self.segs[i] = Some(seg);
        self.next_id = self.next_id.max(id + 1);
    }

    /// Reserves `count` contiguous segment IDs for off-lock background compaction output.
    pub(crate) fn reserve_segment_ids(&mut self, count: u32) -> Result<u32, FlatStateError> {
        let start = self.next_id;
        let end = start.checked_add(count).ok_or_else(|| {
            FlatStateError::Limit(format!(
                "segment id space exhausted ({MAX_SEGMENT_ID} segments)"
            ))
        })?;
        if end > MAX_SEGMENT_ID {
            return Err(FlatStateError::Limit(format!(
                "segment id space exhausted ({MAX_SEGMENT_ID} segments)"
            )));
        }
        self.next_id = end;
        Ok(start)
    }

    /// Attaches a segment file created off-lock (e.g. by background compaction).
    pub(crate) fn attach_segment(&mut self, seg: Segment) {
        self.dir_dirty.store(true, Ordering::Release);
        self.register(seg);
    }

    /// Creates a fresh segment file and returns its id.
    pub(crate) fn create_segment(&mut self, clean_seq: u32) -> Result<u32, FlatStateError> {
        let id = self.next_id;
        if id > MAX_SEGMENT_ID {
            return Err(FlatStateError::Limit(format!(
                "segment id space exhausted ({MAX_SEGMENT_ID} segments)"
            )));
        }
        let path = segment_path(&self.dir, id);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        file.write_all_at(&encode_segment_header(id, clean_seq), 0)?;
        self.dir_dirty.store(true, Ordering::Release);
        let seg = Segment {
            id,
            handle: Arc::new(SegmentHandle::new(id, file, path)),
            len: SEG_HEADER_LEN,
            clean_seq,
            live_bytes: 0,
            tomb_bytes: 0,
            dirty: AtomicBool::new(true),
        };
        self.register(seg);
        Ok(id)
    }

    /// Opens an existing segment file and registers it with committed length `len`.
    pub(crate) fn open_segment(
        &mut self,
        id: u32,
        len: Option<u64>,
        live_bytes: u64,
        tomb_bytes: u64,
    ) -> Result<(), FlatStateError> {
        if id == 0 || id > MAX_SEGMENT_ID {
            return Err(FlatStateError::corrupt(format!(
                "segment id {id} out of range (1..={MAX_SEGMENT_ID})"
            )));
        }
        let path = segment_path(&self.dir, id);
        let file = OpenOptions::new().read(true).write(true).open(&path)?;
        let (hid, clean_seq) = read_segment_header(&file)?;
        if hid != id {
            return Err(FlatStateError::corrupt(format!(
                "segment file {} carries id {hid}",
                path.display()
            )));
        }
        let file_len = file.metadata()?.len();
        let len = len.unwrap_or(file_len);
        if len > file_len || len < SEG_HEADER_LEN {
            return Err(FlatStateError::corrupt(format!(
                "segment {id} is {file_len} bytes, expected at least {len}"
            )));
        }
        self.register(Segment {
            id,
            handle: Arc::new(SegmentHandle::new(id, file, path)),
            len,
            clean_seq,
            live_bytes,
            tomb_bytes,
            dirty: AtomicBool::new(false),
        });
        Ok(())
    }

    /// Picks where a contiguous batch of `batch_len` bytes will go, rolling to a
    /// new segment when the active one is full. Nothing is written yet.
    pub(crate) fn reserve(
        &mut self,
        batch_len: u64,
        clean_seq: u32,
    ) -> Result<(u32, u64), FlatStateError> {
        if batch_len > MAX_SEGMENT_BYTES - SEG_HEADER_LEN - 4096 {
            return Err(FlatStateError::Limit(format!(
                "a single batch of {batch_len} bytes does not fit one segment"
            )));
        }
        if batch_len == 0 {
            // Nothing to write: never create or roll a segment for an empty batch.
            // (0, 0) means "no segment"; segment ids start at 1.
            return Ok(self.seg(self.active).map_or((0, 0), |s| (s.id, s.len)));
        }
        let roll = match self.seg(self.active) {
            None => true,
            Some(seg) => {
                let end = seg.len + batch_len;
                end >= MAX_SEGMENT_BYTES || (end > self.segment_bytes && seg.len > SEG_HEADER_LEN)
            }
        };
        if roll {
            self.active = self.create_segment(clean_seq)?;
        }
        let seg = self.seg(self.active).ok_or_else(|| {
            FlatStateError::corrupt(format!("active segment {} missing", self.active))
        })?;
        Ok((seg.id, seg.len))
    }

    /// Writes `buf` at `off` of segment `id` (does not move the committed length).
    pub(crate) fn write_at(&self, id: u32, off: u64, buf: &[u8]) -> Result<(), FlatStateError> {
        let seg = self
            .seg(id)
            .ok_or_else(|| FlatStateError::corrupt(format!("segment {id} missing")))?;
        seg.mark_dirty();
        seg.file().write_all_at(buf, off)?;
        Ok(())
    }

    /// Hot-record cache statistics `(hits, misses, len, capacity)`.
    pub(crate) fn cache_stats(&self) -> (u64, u64, usize, usize) {
        self.record_cache.stats()
    }

    /// Replaces the hot-record cache with a fresh instance so future snapshots
    /// never share cache entries with pre-rollback immutable snapshots.
    pub(crate) fn replace_cache(&mut self) {
        self.record_cache = Arc::new(RecordCache::with_capacity(self.record_cache_capacity));
    }

    /// Stages a copy-on-write truncated copy of segment `id` containing `[0, new_len)`
    /// without mutating the live segment file (preserving immutable `StateSnapshot` readers).
    ///
    /// To keep speculative fork rollbacks `O(rolled-back bytes)` rather than scanning a full
    /// multi-hundred-MB segment, surviving `tomb_bytes` is computed by scanning only the
    /// discarded tail `[new_len, seg.len)` and subtracting from `seg.tomb_bytes` (falling back
    /// to a full prefix scan if the tail is malformed). Retained records remain CRC32C-verified
    /// on every read and during crash recovery.
    ///
    /// Returns `(tmp_path, staged_file, surviving_tomb_bytes)`.
    pub(crate) fn stage_truncated_segment(
        &self,
        id: u32,
        new_len: u64,
        durable: bool,
    ) -> Result<(PathBuf, File, u64), FlatStateError> {
        let seg = self
            .seg(id)
            .ok_or_else(|| FlatStateError::invalid(format!("segment {id} missing")))?;
        if new_len < SEG_HEADER_LEN || new_len > seg.len {
            return Err(FlatStateError::invalid(format!(
                "invalid rollback length {new_len} for segment {id} (len {})",
                seg.len
            )));
        }
        // Compute surviving `tomb_bytes` by scanning only the rolled-back tail `[new_len, seg.len)`
        // (O(rolled-back bytes) instead of scanning the entire multi-MB segment), falling back to
        // a full prefix scan only if the tail scan does not terminate cleanly.
        let mut tomb_bytes = 0u64;
        if new_len > SEG_HEADER_LEN {
            let mut tail_tomb = 0u64;
            let tail_clean = if new_len < seg.len {
                matches!(
                    scan_records(seg.file(), new_len, seg.len, |_off, r| {
                        if r.is_tombstone() {
                            tail_tomb += r.padded_len as u64;
                        }
                        Ok(())
                    })?,
                    ScanEnd::Clean
                )
            } else {
                true
            };
            if tail_clean && tail_tomb <= seg.tomb_bytes {
                tomb_bytes = seg.tomb_bytes - tail_tomb;
            } else {
                match scan_records(seg.file(), SEG_HEADER_LEN, new_len, |_off, r| {
                    if r.is_tombstone() {
                        tomb_bytes += r.padded_len as u64;
                    }
                    Ok(())
                })? {
                    ScanEnd::Clean => {}
                    ScanEnd::Stopped(at) => {
                        return Err(FlatStateError::corrupt(format!(
                            "segment {id} corrupt before rollback boundary at offset {at}"
                        )));
                    }
                }
            }
        }
        let tmp_path = self.dir.join(format!("objects-{id:06}.log.rollback.tmp"));
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        let copy_res = (|| -> io::Result<()> {
            use std::io::Read as _;
            // Open an independent read-only fd at offset 0 so `io::copy` can use Linux's
            // in-kernel `copy_file_range` without disturbing concurrent `pread` readers.
            let src = File::open(&seg.handle.path)?;
            let copied = io::copy(&mut src.take(new_len), &mut file)?;
            if copied != new_len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("short rollback copy: copied {copied} of {new_len} bytes"),
                ));
            }
            if durable {
                file.sync_all()?;
            }
            Ok(())
        })();
        if let Err(e) = copy_res {
            let _ = crate::util::remove_if_exists(&tmp_path);
            return Err(FlatStateError::Io(e));
        }
        Ok((tmp_path, file, tomb_bytes))
    }

    /// Atomically replaces segment `id` on disk and in the live segment table with a
    /// previously staged copy-on-write file. Outstanding snapshots keep reading the old inode.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn install_staged_segment(
        &mut self,
        id: u32,
        tmp_path: &Path,
        file: File,
        new_len: u64,
        live_bytes: u64,
        tomb_bytes: u64,
        durable: bool,
    ) -> Result<(), FlatStateError> {
        let clean_seq = self
            .seg(id)
            .ok_or_else(|| FlatStateError::invalid(format!("segment {id} missing")))?
            .clean_seq;
        let dest = segment_path(&self.dir, id);
        std::fs::rename(tmp_path, &dest)?;
        // Register immediately after rename succeeds so `self.segs` never stays pinned
        // to the unlinked old inode if `sync_dir` subsequently fails.
        let new_seg = Segment::new_prepared(
            id, file, dest, new_len, clean_seq, live_bytes, tomb_bytes, false,
        );
        self.register(new_seg);
        if durable {
            crate::journal::sync_dir(&self.dir)?;
        }
        Ok(())
    }

    /// Unlinks segment `id` from disk and unconditionally forgets it from the live table
    /// so a discarded fork segment can never remain active after a committed rollback.
    /// Existing `StateSnapshot` handles retain their open file descriptor until dropped.
    pub(crate) fn unlink_and_forget_segment(&mut self, id: u32) -> io::Result<()> {
        let res = crate::util::remove_if_exists(&segment_path(&self.dir, id));
        self.forget_segment(id);
        res
    }

    /// Write-through insertion into the hot-record cache for a freshly
    /// committed live object record. Skips oversized blobs.
    #[inline]
    pub(crate) fn cache_put_live(&self, loc: Loc, key: Key, blob: &[u8]) {
        if blob.len() > RECORD_CACHE_MAX_BLOB_BYTES {
            return;
        }
        self.record_cache.put(
            loc,
            Arc::new(CachedRecord {
                flags: 0,
                key,
                blob: Arc::from(blob),
            }),
        );
    }

    /// Captures an immutable snapshot of all open segment handles and their committed lengths.
    pub(crate) fn snapshot(&self) -> Arc<SegmentTable> {
        Arc::new(SegmentTable {
            first_id: self.first_id,
            segs: self
                .segs
                .iter()
                .map(|slot| slot.as_ref().map(|s| (Arc::clone(&s.handle), s.len)))
                .collect(),
            cache: Arc::clone(&self.record_cache),
        })
    }

    /// Reads and validates the record at `loc`.
    pub(crate) fn read(&self, loc: Loc) -> Result<OwnedRecord, FlatStateError> {
        let seg = self.seg(loc.seg()).ok_or_else(|| {
            FlatStateError::corrupt(format!("location points at missing segment {}", loc.seg()))
        })?;
        read_record_from_file(seg.id, seg.file(), seg.len, loc)
    }

    /// Reads only the 32-byte key of the record at `loc`, checking the RAM
    /// `RecordCache` first and falling back to a zero-alloc 32-byte header `pread`.
    pub(crate) fn read_key(&self, loc: Loc) -> Result<Key, FlatStateError> {
        if let Some(rec) = self.record_cache.get(loc) {
            return Ok(rec.key);
        }
        let seg = self.seg(loc.seg()).ok_or_else(|| {
            FlatStateError::corrupt(format!("location points at missing segment {}", loc.seg()))
        })?;
        let mut key = [0u8; 32];
        read_exact_from_file(seg.id, seg.file(), seg.len, &mut key, loc.off() + 1)?;
        Ok(key)
    }

    /// `fdatasync`s every segment written since the last sync, and the
    /// directory if a segment file was created since then.
    pub(crate) fn sync_dirty(&self) -> io::Result<()> {
        for seg in self.iter() {
            if seg.dirty.swap(false, Ordering::AcqRel) {
                if let Err(e) = seg.file().sync_data() {
                    seg.mark_dirty();
                    return Err(e);
                }
            }
        }
        if self.dir_dirty.swap(false, Ordering::AcqRel) {
            if let Err(e) = File::open(&self.dir).and_then(|d| d.sync_all()) {
                self.dir_dirty.store(true, Ordering::Release);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Drops segment `id` from the table and returns its shared handle; its file is left alone.
    pub(crate) fn forget_segment(&mut self, id: u32) -> Option<Arc<SegmentHandle>> {
        let mut removed = None;
        if let Some(i) = id.checked_sub(self.first_id) {
            if let Some(slot) = self.segs.get_mut(i as usize) {
                removed = slot.take().map(|s| s.handle);
            }
        }
        if self.active == id {
            self.active = 0;
        }
        // Drop leading holes so the table does not grow without bound.
        let holes = self.segs.iter().take_while(|s| s.is_none()).count();
        if holes > 0 {
            self.segs.drain(..holes);
            self.first_id += holes as u32;
        }
        removed
    }

    /// Forgets segment `id` and deletes its file.
    pub(crate) fn remove_segment(&mut self, id: u32) -> io::Result<()> {
        self.forget_segment(id);
        crate::util::remove_if_exists(&segment_path(&self.dir, id))
    }

    /// Sum of committed segment lengths.
    pub(crate) fn total_bytes(&self) -> u64 {
        self.iter().map(|s| s.len).sum()
    }

    pub(crate) fn live_bytes(&self) -> u64 {
        self.iter().map(|s| s.live_bytes).sum()
    }

    pub(crate) fn tomb_bytes(&self) -> u64 {
        self.iter().map(|s| s.tomb_bytes).sum()
    }

    /// Current append position `(segment id, offset)`; `(0, 0)` before the first write.
    pub(crate) fn position(&self) -> (u32, u64) {
        match self.seg(self.active) {
            Some(s) => (s.id, s.len),
            None => (0, 0),
        }
    }

    /// Drops every segment from the table without touching the files.
    pub(crate) fn forget_all(&mut self) {
        self.segs.clear();
        self.active = 0;
        self.first_id = 1;
    }
}

/// How a sequential scan of a segment ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanEnd {
    /// Every byte up to the requested end parsed as valid records.
    Clean,
    /// Parsing stopped early at this offset (torn or corrupt record).
    Stopped(u64),
}

/// Sequentially parses records of `file` in `[start, end)`, calling `f(offset, record)`.
pub(crate) fn scan_records(
    file: &File,
    start: u64,
    end: u64,
    mut f: impl FnMut(u64, &RecordRef<'_>) -> Result<(), FlatStateError>,
) -> Result<ScanEnd, FlatStateError> {
    const CHUNK: usize = 4 << 20;
    let mut buf: Vec<u8> = Vec::with_capacity(CHUNK);
    let mut buf_off = start; // file offset of buf[0]
    let mut pos = 0usize; // parse position inside buf
    loop {
        let at = buf_off + pos as u64;
        if at >= end {
            return Ok(ScanEnd::Clean);
        }
        match parse_record(&buf[pos..]) {
            Parsed::Record(r) => {
                f(at, &r)?;
                pos += r.padded_len;
            }
            Parsed::Bad(_) => return Ok(ScanEnd::Stopped(at)),
            Parsed::NeedMore(need) => {
                if at + need as u64 > end {
                    return Ok(ScanEnd::Stopped(at));
                }
                // Refill: keep the unparsed tail, read at least `need` bytes.
                buf.drain(..pos);
                buf_off = at;
                pos = 0;
                let have = buf.len();
                let want = need.max(CHUNK).min((end - buf_off) as usize);
                buf.resize(want, 0);
                file.read_exact_at(&mut buf[have..], buf_off + have as u64)?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loc_packing() {
        let l = Loc::new(7, 1024, 48);
        assert_eq!(l.seg(), 7);
        assert_eq!(l.off(), 1024);
        assert_eq!(l.len_hint(), Some(48));
        assert!(!l.is_none());
        let big = Loc::new(MAX_SEGMENT_ID, MAX_SEGMENT_BYTES - 4, 1 << 20);
        assert_eq!(big.seg(), MAX_SEGMENT_ID);
        assert_eq!(big.off(), MAX_SEGMENT_BYTES - 4);
        assert_eq!(big.len_hint(), None);
        assert_eq!(Loc::new(1, 32, 65_528).len_hint(), Some(65_528));
        assert_eq!(Loc::new(1, 32, 65_532).len_hint(), None);
        assert!(Loc::NONE.is_none());
        assert_ne!(
            l.0 as u32, 0,
            "free marker word must be non-zero for real locations"
        );
    }

    #[test]
    fn record_roundtrip_and_corruption() {
        let key = [0xABu8; 32];
        let mut buf = Vec::new();
        let n1 = encode_record(&mut buf, 0, &key, 42, b"hello world!!");
        assert_eq!(n1 % 4, 0);
        let n2 = encode_record(&mut buf, FLAG_TOMBSTONE, &key, 43, b"");
        assert_eq!(n2, 48);
        match parse_record(&buf) {
            Parsed::Record(r) => {
                assert_eq!(r.key, key);
                assert_eq!(r.seq, 42);
                assert_eq!(r.blob, b"hello world!!");
                assert_eq!(r.padded_len, n1);
                assert!(!r.is_tombstone());
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_record(&buf[n1..]) {
            Parsed::Record(r) => {
                assert!(r.is_tombstone());
                assert_eq!(r.seq, 43);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(parse_record(&buf[..20]), Parsed::NeedMore(_)));
        assert!(matches!(parse_record(&buf[..n1 - 4]), Parsed::NeedMore(_)));
        let mut bad = buf.clone();
        bad[45] ^= 1;
        assert!(matches!(parse_record(&bad), Parsed::Bad(_)));
        assert!(matches!(parse_record(&[0u8; 64]), Parsed::Bad(_)));
    }

    #[test]
    fn segment_names() {
        assert_eq!(parse_segment_name("objects-000001.log"), Some(1));
        assert_eq!(parse_segment_name("objects-000012.log"), Some(12));
        assert_eq!(
            parse_segment_name(&format!("objects-{MAX_SEGMENT_ID:06}.log")),
            Some(MAX_SEGMENT_ID)
        );
        assert_eq!(parse_segment_name("objects-000000.log"), None);
        assert_eq!(parse_segment_name("objects-1234567.log"), None);
        assert_eq!(parse_segment_name("objects-.log"), None);
        assert_eq!(parse_segment_name("journal.log"), None);
    }
}
