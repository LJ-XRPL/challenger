//! Restart: load the newest checkpoint, replay the journal on top of it, and
//! verify every replayed root. Without a usable checkpoint the tree is rebuilt
//! by scanning the object log and checked against the journal's root.
//!
//! The rule throughout: come back at the last ledger whose records and journal
//! entry are both fully on disk, with a root that matches, or return an error.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;

use rayon::prelude::*;
use xrpl_shamap::{compute_leaf_hash, SHAMapKind};

use crate::arena::NIL;
use crate::checkpoint::{self, Loaded, CHECKPOINT_FILE, CHECKPOINT_TMP};
use crate::error::FlatStateError;
use crate::hashindex::HashIndex;
use crate::journal::{
    sync_dir, Entry, Journal, FLAG_RANGE_DROPPED, FLAG_UNDO_DROPPED, KIND_BASE, KIND_BULK_START,
    KIND_LEDGER,
};
use crate::log::{
    padded_len, parse_record, read_segment_header, scan_records, Loc, Parsed, ScanEnd,
    MAX_BLOB_LEN, REC_HEADER_LEN, SEG_HEADER_LEN,
};
use crate::store::{lock_dir, parse_header, store_exists, FlatState, Version};
use crate::tree::{BulkBuilder, LeafOp, UpdateOut};
use crate::util::{le_u32, remove_if_exists};
use crate::{FlatStateConfig, Hash, HashIndexMode, Key};

/// Number of post-checkpoint journal entries pre-read and hashed in parallel per batch.
const REPLAY_BATCH: usize = 64;
/// Minimum records in one ledger before leaf hashing fans out onto the rayon pool.
const PAR_HASH_MIN_RECORDS: usize = 64;

type SegFiles = [(u32, PathBuf, u64)];

/// One record of a ledger's log range, parsed for replay.
struct RangeRecord {
    key: Key,
    /// Leaf hash for a data record, `None` for a tombstone.
    hash: Option<Hash>,
    loc: Loc,
    padded: usize,
}

/// One record seen while scanning the whole log.
struct ScanRecord {
    key: Key,
    seq: u32,
    tombstone: bool,
    padded: u32,
    hash: Hash,
    loc: Loc,
}

struct SegmentScan {
    id: u32,
    records: Vec<ScanRecord>,
    /// Offset after the last record that parsed.
    valid_end: u64,
    /// Offset of the first record newer than the target ledger.
    first_future: Option<u64>,
    /// A record at or below the target ledger was found after a newer one.
    mixed: bool,
}

/// `true` if the file starts with a valid header followed by one valid record.
fn has_valid_record(path: &PathBuf, file_len: u64) -> Result<bool, FlatStateError> {
    let file = File::open(path)?;
    if read_segment_header(&file).is_err() {
        return Ok(false);
    }
    let mut hdr = [0u8; REC_HEADER_LEN];
    if file_len < SEG_HEADER_LEN + REC_HEADER_LEN as u64 {
        return Ok(false);
    }
    file.read_exact_at(&mut hdr, SEG_HEADER_LEN)?;
    let len = le_u32(&hdr[37..41]) as usize;
    if len > MAX_BLOB_LEN {
        return Ok(false);
    }
    let total = padded_len(len);
    if SEG_HEADER_LEN + total as u64 > file_len {
        return Ok(false);
    }
    let mut buf = vec![0u8; total];
    file.read_exact_at(&mut buf, SEG_HEADER_LEN)?;
    Ok(matches!(parse_record(&buf), Parsed::Record(_)))
}

fn any_segment_has_records(seg_files: &SegFiles) -> Result<bool, FlatStateError> {
    for (_, path, len) in seg_files {
        if has_valid_record(path, *len)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Every segment the checkpoint describes must exist and be at least as long as recorded.
fn checkpoint_segments_present(ck: &Loaded, seg_files: &SegFiles) -> bool {
    ck.segments.iter().all(|s| {
        seg_files
            .iter()
            .any(|(id, _, len)| *id == s.id && *len >= s.len)
    })
}

impl FlatState {
    /// Opens an existing store (the restart path).
    ///
    /// Loads the newest checkpoint, replays the journal entries after it from
    /// the object log, and checks every replayed root against the root stored
    /// in the journal and, when the stored ledger header is a raw `rippled`
    /// header, against its `account_hash`. Ledgers at the tail whose records or
    /// journal entry did not fully reach disk are discarded (see
    /// [`FlatState::recovery_report`]). If no checkpoint is usable the tree is
    /// rebuilt by scanning the log. Any inconsistency that cannot be explained
    /// by a torn tail is an error; a wrong root is never served.
    pub fn open(cfg: FlatStateConfig) -> Result<Self, FlatStateError> {
        let dir = cfg.dir.clone();
        if !store_exists(&dir)? {
            return Err(FlatStateError::NotFound(dir));
        }
        // Before anything is touched: recovery cleans up and truncates files.
        let lock = lock_dir(&dir)?;
        let _ = std::fs::remove_file(dir.join(CHECKPOINT_TMP));
        let _ = std::fs::remove_file(dir.join("journal.tmp"));
        checkpoint::remove_state_checkpoint_tmps(&dir);
        crate::compact::remove_compact_tmps(&dir);
        crate::log::remove_rollback_tmps(&dir);
        let seg_files = crate::log::list_segment_files(&dir)?;
        let loaded =
            checkpoint::load(&dir)?.filter(|ck| checkpoint_segments_present(ck, &seg_files));
        let (journal, entries) = match Journal::open(&dir)? {
            Some(opened) => opened,
            None => {
                if loaded.is_none() && any_segment_has_records(&seg_files)? {
                    return Err(FlatStateError::corrupt(
                        "journal is missing or unreadable and there is no usable checkpoint",
                    ));
                }
                (Journal::create(&dir)?, Vec::new())
            }
        };
        let mut st = Self::empty(cfg, journal, lock);
        match loaded {
            Some(ck) => st.recover_from_checkpoint(ck, entries)?,
            None => st.recover_from_log(entries, &seg_files)?,
        }
        st.finish_recovery(&seg_files)?;
        if st.recovery.rebuilt_from_log {
            // Make the next restart cheap again.
            st.checkpoint()?;
        }
        Ok(st)
    }

    fn recover_from_checkpoint(
        &mut self,
        ck: Loaded,
        entries: Vec<Entry>,
    ) -> Result<(), FlatStateError> {
        self.arena = ck.arena;
        self.versions = ck.versions;
        self.checkpoint_bytes = ck.file_bytes;
        for s in &ck.segments {
            self.log
                .open_segment(s.id, Some(s.len), s.live_bytes, s.tomb_bytes)?;
        }
        self.log.active = if self.log.seg(ck.active).is_some() {
            ck.active
        } else {
            0
        };
        self.log.next_id = self.log.next_id.max(ck.next_id);
        let ckpt_seq = self.latest_seq();
        self.commit_epoch = self.versions.len() as u64;
        self.checkpoint_seq = Some(ckpt_seq);
        self.checkpoint_epoch = Some(self.commit_epoch);
        self.recovery.checkpoint_seq = Some(ckpt_seq);
        for v in &self.versions {
            let node_hash = if v.root == NIL {
                [0u8; 32]
            } else if self.arena.inner(v.root).hash() != self.arena.compute_inner_hash(v.root) {
                return Err(FlatStateError::corrupt(format!(
                    "checkpoint root node of ledger {} does not hash to its stored hash",
                    v.seq
                )));
            } else {
                self.arena.inner(v.root).hash()
            };
            let header_root = parse_header(&v.header).map(|(_, h)| h);
            if node_hash != v.root_hash || header_root.is_some_and(|h| h != node_hash) {
                return Err(FlatStateError::RootMismatch {
                    seq: v.seq,
                    expected: header_root.unwrap_or(v.root_hash),
                    actual: node_hash,
                });
            }
        }

        if self.cfg.hash_index != HashIndexMode::Recent {
            for v in &mut self.versions {
                v.created_inner = Vec::new();
                v.created_leaf = Vec::new();
            }
        }
        // The configured retention may be smaller than when the checkpoint was written.
        // Drop oldest versions without touching the by-hash index or arena snapshot yet;
        // we build the index once after all post-checkpoint ledgers have been replayed.
        while self.versions.len() > self.cfg.retention as usize {
            self.drop_oldest_unindexed();
        }

        let ckpt_root = self.root_hash();
        let ckpt_header = self
            .latest()
            .ok_or_else(|| FlatStateError::corrupt("checkpoint holds no version"))?
            .header
            .clone();
        let ckpt_idx = entries
            .iter()
            .rposition(|e| {
                e.kind != KIND_BULK_START
                    && e.seq == ckpt_seq
                    && e.root == ckpt_root
                    && e.header == ckpt_header
                    && (e.flags & FLAG_RANGE_DROPPED != 0
                        || (e.start == (0, 0) && e.end == (0, 0))
                        || self.log.seg(e.start.0).is_some_and(|s| e.end.1 <= s.len))
            })
            .or_else(|| {
                entries.iter().rposition(|e| {
                    e.kind != KIND_BULK_START
                        && e.seq == ckpt_seq
                        && e.root == ckpt_root
                        && e.header == ckpt_header
                })
            });
        let mut kept: Vec<Entry> = Vec::new();
        let mut later: Vec<Entry> = Vec::new();
        for (idx, e) in entries.into_iter().enumerate() {
            if e.kind == KIND_BULK_START {
                continue;
            }
            let is_kept = match ckpt_idx {
                Some(ci) => idx <= ci,
                None => {
                    later.is_empty()
                        && (e.seq < ckpt_seq || (e.seq == ckpt_seq && e.prev_root != ckpt_root))
                }
            };
            if is_kept {
                kept.push(e);
            } else {
                later.push(e);
            }
        }
        // If the journal lost the checkpoint's own ledger (it was cut short), the
        // checkpoint still holds that ledger in full: restart the journal from it.
        let mut rewrite = false;
        if kept.last().map(|e| (e.seq, e.root, e.header.as_slice()))
            != Some((ckpt_seq, ckpt_root, ckpt_header.as_slice()))
        {
            let n = self.versions.len();
            let (prev_seq, prev_root) = if n >= 2 {
                (self.versions[n - 2].seq, self.versions[n - 2].root_hash)
            } else {
                (0, [0u8; 32])
            };
            let v = self
                .latest()
                .ok_or_else(|| FlatStateError::corrupt("checkpoint holds no version"))?;
            kept = vec![Entry {
                kind: KIND_LEDGER,
                flags: FLAG_UNDO_DROPPED | FLAG_RANGE_DROPPED,
                seq: v.seq,
                prev_seq,
                root: v.root_hash,
                prev_root,
                objects: v.objects,
                inner_nodes: v.inner_nodes,
                start: (0, 0),
                end: (0, 0),
                header: v.header.clone(),
                undo: Vec::new(),
            }];
            rewrite = true;
        }
        // Entries at or below the checkpoint are history. A crash between a
        // compaction's checkpoint and its journal rewrite leaves them describing
        // the old segment layout: log ranges and undo pointers into segments the
        // checkpoint no longer lists. Mark those unusable, so that a later log
        // rebuild neither mistakes such a ledger for a torn tail nor follows a
        // pointer into a file that is about to be deleted.
        for e in &mut kept {
            if e.flags & FLAG_RANGE_DROPPED == 0
                && e.start != e.end
                && !self.log.seg(e.start.0).is_some_and(|s| e.end.1 <= s.len)
            {
                e.flags |= FLAG_RANGE_DROPPED;
                rewrite = true;
            }
            let dangling = e.undo.iter().any(|(_, loc)| {
                !loc.is_none() && !self.log.seg(loc.seg()).is_some_and(|s| loc.off() < s.len)
            });
            if dangling {
                e.undo = Vec::new();
                e.flags |= FLAG_UNDO_DROPPED;
                rewrite = true;
            }
        }
        let total_later = later.len() as u32;
        let mut replayed = 0u32;
        let mut later_iter = later.into_iter();
        let mut stopped = false;
        while !stopped {
            let batch: Vec<Entry> = later_iter.by_ref().take(REPLAY_BATCH).collect();
            if batch.is_empty() {
                break;
            }
            // Pre-read, CRC-verify and SHA-512Half hash records for already-open
            // segments across the batch in parallel before applying sequentially.
            let pre_reads: Vec<Option<Result<Option<Vec<RangeRecord>>, FlatStateError>>> =
                if batch.len() > 1 {
                    batch
                        .par_iter()
                        .map(|e| self.preread_ledger_range(e))
                        .collect()
                } else {
                    (0..batch.len()).map(|_| None).collect()
                };
            for (mut e, pre) in batch.into_iter().zip(pre_reads) {
                if e.kind != KIND_LEDGER
                    || e.prev_seq != self.latest_seq()
                    || e.prev_root != self.root_hash()
                {
                    return Err(FlatStateError::corrupt(format!(
                        "journal entry {} does not follow ledger {}",
                        e.seq,
                        self.latest_seq()
                    )));
                }
                if !self.replay_entry(&mut e, pre, &mut rewrite)? {
                    stopped = true;
                    break;
                }
                kept.push(e);
                replayed += 1;
            }
        }
        // Build the by-hash index once on the final recovered arena (avoiding
        // per-ledger HashTable updates and 50k+ Arc::clone arena snapshots
        // during replay).
        self.rebuild_hash_index_after_recovery();
        self.recovery.replayed_ledgers = replayed;
        self.recovery.discarded_ledgers = total_later - replayed;
        self.since_checkpoint = replayed;
        if replayed < total_later || rewrite {
            self.journal.rewrite(&kept, self.durable())?;
        } else {
            self.journal.truncate_to_len()?;
        }
        Ok(())
    }

    fn drop_oldest_unindexed(&mut self) {
        let Some(old) = self.versions.pop_front() else {
            return;
        };
        if self.cfg.hash_index == HashIndexMode::Recent {
            let shared_root = match self.versions.front() {
                Some(next) if next.root == old.root => old.root,
                _ => NIL,
            };
            if shared_root != NIL {
                if let Some(next) = self.versions.front_mut() {
                    for &n in &old.created_inner {
                        if n == shared_root {
                            next.created_inner.push(n);
                        }
                    }
                }
            }
        }
        let (garbage_inner, garbage_leaf) = match self.versions.front_mut() {
            Some(next) => (
                std::mem::take(&mut next.garbage_inner),
                std::mem::take(&mut next.garbage_leaf),
            ),
            None => (Vec::new(), Vec::new()),
        };
        for n in garbage_inner {
            self.arena.free_inner(n);
        }
        for l in garbage_leaf {
            let loc = self.arena.leaf_loc(l);
            let size = match loc.len_hint() {
                Some(n) => n,
                None => self.log.read(loc).map(|r| r.padded_len()).unwrap_or(0),
            };
            if let Some(seg) = self.log.seg_mut(loc.seg()) {
                seg.live_bytes = seg.live_bytes.saturating_sub(size as u64);
            }
            self.arena.free_leaf(l);
        }
    }

    fn publish_update_unindexed(
        &mut self,
        seq: u32,
        out: UpdateOut,
        root_hash: Hash,
        objects: u64,
        inner_nodes: u64,
        header: Vec<u8>,
    ) {
        let (created_inner, created_leaf) = if self.cfg.hash_index == HashIndexMode::Recent {
            (out.created_inner, out.created_leaf)
        } else {
            (Vec::new(), Vec::new())
        };
        self.versions.push_back(Version {
            seq,
            root: out.root,
            root_hash,
            objects,
            inner_nodes,
            header,
            garbage_inner: out.garbage_inner,
            garbage_leaf: out.garbage_leaf,
            created_inner,
            created_leaf,
        });
        self.commit_epoch = self.commit_epoch.wrapping_add(1);
        while self.versions.len() > self.cfg.retention as usize {
            self.drop_oldest_unindexed();
        }
    }

    fn rebuild_hash_index_after_recovery(&mut self) {
        match self.cfg.hash_index {
            HashIndexMode::Full => {
                let index = HashIndex::rebuild_full(&self.arena);
                let mut guard = self.lookup.write().unwrap_or_else(|e| e.into_inner());
                guard.index = index;
            }
            HashIndexMode::Recent => {
                let Self {
                    arena,
                    lookup,
                    versions,
                    ..
                } = self;
                let mut guard = lookup.write().unwrap_or_else(|e| e.into_inner());
                let (inner_cnt, leaf_cnt) = versions.iter().fold((0usize, 0usize), |(i, l), v| {
                    (i + v.created_inner.len(), l + v.created_leaf.len())
                });
                guard.index.reserve(arena, inner_cnt, leaf_cnt);
                for v in versions.iter() {
                    for &n in &v.created_inner {
                        guard.index.insert_inner(arena, n);
                    }
                    for &l in &v.created_leaf {
                        guard.index.insert_leaf(arena, l);
                    }
                }
            }
            HashIndexMode::Off => {}
        }
    }

    /// Best-effort parallel pre-read of `e`'s log range when its segment is already open.
    /// Returns `None` if `e` should be read on demand in `replay_entry` instead.
    fn preread_ledger_range(
        &self,
        e: &Entry,
    ) -> Option<Result<Option<Vec<RangeRecord>>, FlatStateError>> {
        if e.kind != KIND_LEDGER
            || e.flags & FLAG_RANGE_DROPPED != 0
            || e.start == e.end
            || e.start.0 != e.end.0
            || e.end.1 < e.start.1
            || self.log.seg(e.start.0).is_none()
        {
            return None;
        }
        Some(self.read_ledger_range(e))
    }

    /// Parses the records of ledger entry `e` from the log. `Ok(None)` means the
    /// range is not fully on disk (torn tail).
    fn read_ledger_range(&self, e: &Entry) -> Result<Option<Vec<RangeRecord>>, FlatStateError> {
        let (seg_id, start) = e.start;
        let (end_seg, end) = e.end;
        if seg_id != end_seg || end < start || e.flags & FLAG_RANGE_DROPPED != 0 {
            return Err(FlatStateError::corrupt(format!(
                "journal entry {} has an unusable log range",
                e.seq
            )));
        }
        if start == end {
            // A ledger without records: its journal entry alone commits it, and it
            // depends on no segment (the one it names may be gone by now).
            return Ok(Some(Vec::new()));
        }
        let Some(seg) = self.log.seg(seg_id) else {
            return Ok(None);
        };
        if seg.file().metadata()?.len() < end {
            return Ok(None);
        }
        let mut bytes = vec![0u8; (end - start) as usize];
        seg.file().read_exact_at(&mut bytes, start)?;
        struct RawRec<'a> {
            key: Key,
            blob: Option<&'a [u8]>,
            loc: Loc,
            padded: usize,
        }
        let mut raw = Vec::new();
        let mut pos = 0usize;
        while pos < bytes.len() {
            match parse_record(&bytes[pos..]) {
                Parsed::Record(r) if r.seq == e.seq => {
                    raw.push(RawRec {
                        key: r.key,
                        blob: (!r.is_tombstone()).then_some(r.blob),
                        loc: Loc::new(seg_id, start + pos as u64, r.padded_len),
                        padded: r.padded_len,
                    });
                    pos += r.padded_len;
                }
                _ => return Ok(None),
            }
        }
        let records = if raw.len() >= PAR_HASH_MIN_RECORDS {
            raw.par_iter()
                .map(|r| RangeRecord {
                    key: r.key,
                    hash: r
                        .blob
                        .map(|b| compute_leaf_hash(SHAMapKind::State, &r.key, b)),
                    loc: r.loc,
                    padded: r.padded,
                })
                .collect()
        } else {
            raw.iter()
                .map(|r| RangeRecord {
                    key: r.key,
                    hash: r
                        .blob
                        .map(|b| compute_leaf_hash(SHAMapKind::State, &r.key, b)),
                    loc: r.loc,
                    padded: r.padded,
                })
                .collect()
        };
        Ok(Some(records))
    }

    /// Verifies that every record in ledger entry `e`'s log range is present on
    /// disk with valid CRC32C and matching `seq`, without computing leaf hashes.
    fn verify_ledger_range(&self, e: &Entry) -> Result<bool, FlatStateError> {
        let (seg_id, start) = e.start;
        let (end_seg, end) = e.end;
        if seg_id != end_seg || end < start || e.flags & FLAG_RANGE_DROPPED != 0 {
            return Err(FlatStateError::corrupt(format!(
                "journal entry {} has an unusable log range",
                e.seq
            )));
        }
        if start == end {
            return Ok(true);
        }
        let Some(seg) = self.log.seg(seg_id) else {
            return Ok(false);
        };
        if seg.file().metadata()?.len() < end {
            return Ok(false);
        }
        let mut bytes = vec![0u8; (end - start) as usize];
        seg.file().read_exact_at(&mut bytes, start)?;
        let mut pos = 0usize;
        while pos < bytes.len() {
            match parse_record(&bytes[pos..]) {
                Parsed::Record(r) if r.seq == e.seq => {
                    pos += r.padded_len;
                }
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Verifies that a journal undo location `undo_loc` differing from the tree's
    /// current `prev` location is a valid relocated copy of the exact same live
    /// record (for example, written by an interleaved `apply_ledger` after
    /// `prepare_compaction_commit` repointed leaves, followed by a crash before
    /// `finalize_compaction_commit` published the new checkpoint).
    fn verify_relocated_undo_loc(
        &self,
        undo_loc: Loc,
        expected_key: &Key,
        expected_hash: Hash,
        extra_segs: &mut std::collections::HashMap<u32, Option<(File, u64)>>,
    ) -> Result<bool, FlatStateError> {
        let seg_id = undo_loc.seg();
        if seg_id == 0 || undo_loc.off() < SEG_HEADER_LEN {
            return Ok(false);
        }
        let rec = if self.log.seg(seg_id).is_some() {
            match self.log.read(undo_loc) {
                Ok(r) => r,
                Err(FlatStateError::Corrupt(_)) => return Ok(false),
                Err(e) => return Err(e),
            }
        } else {
            if let std::collections::hash_map::Entry::Vacant(slot) = extra_segs.entry(seg_id) {
                let path = crate::log::segment_path(&self.cfg.dir, seg_id);
                let opened = match File::open(&path) {
                    Ok(file) => match read_segment_header(&file) {
                        Ok((hdr_id, _)) if hdr_id == seg_id => {
                            let file_len = file.metadata()?.len();
                            Some((file, file_len))
                        }
                        _ => None,
                    },
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e.into()),
                };
                slot.insert(opened);
            }
            let Some((file, file_len)) = extra_segs.get(&seg_id).and_then(Option::as_ref) else {
                return Ok(false);
            };
            match crate::log::read_record_from_file(seg_id, file, *file_len, undo_loc) {
                Ok(r) => r,
                Err(FlatStateError::Corrupt(_)) => return Ok(false),
                Err(e) => return Err(e),
            }
        };
        if rec.is_tombstone() || rec.key != *expected_key {
            return Ok(false);
        }
        Ok(compute_leaf_hash(SHAMapKind::State, &rec.key, rec.blob()) == expected_hash)
    }

    /// Re-applies journal entry `e` from the log. `Ok(false)` means its records
    /// are not fully on disk: the ledger was never durably committed.
    fn replay_entry(
        &mut self,
        e: &mut Entry,
        pre_read: Option<Result<Option<Vec<RangeRecord>>, FlatStateError>>,
        rewrite: &mut bool,
    ) -> Result<bool, FlatStateError> {
        let seg_id = e.start.0;
        // A ledger without records touches no segment at all.
        let has_records = e.start != e.end;
        let mut opened_here = false;
        if has_records && self.log.seg(seg_id).is_none() {
            match self.log.open_segment(seg_id, None, 0, 0) {
                Ok(()) => {}
                Err(FlatStateError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(false)
                }
                // The segment file was created but its header never reached disk.
                Err(FlatStateError::Corrupt(_)) => return Ok(false),
                Err(err) => return Err(err),
            }
            self.log
                .seg_mut(seg_id)
                .ok_or_else(|| {
                    FlatStateError::corrupt(format!("segment {seg_id} missing after open"))
                })?
                .len = SEG_HEADER_LEN;
            opened_here = true;
        }
        if has_records {
            let committed = self
                .log
                .seg(seg_id)
                .ok_or_else(|| FlatStateError::corrupt(format!("segment {seg_id} missing")))?
                .len;
            if e.start.1 != committed {
                return Err(FlatStateError::corrupt(format!(
                    "journal entry {} starts at offset {} but segment {seg_id} is committed to {committed}",
                    e.seq, e.start.1
                )));
            }
        }
        let records_opt = match pre_read {
            Some(res) => res?,
            None => self.read_ledger_range(e)?,
        };
        let Some(mut records) = records_opt else {
            if opened_here {
                self.log.remove_segment(seg_id)?;
            }
            return Ok(false);
        };
        if has_records {
            self.log
                .seg_mut(seg_id)
                .ok_or_else(|| FlatStateError::corrupt(format!("segment {seg_id} missing")))?
                .len = e.end.1;
        }

        records.sort_unstable_by_key(|r| r.key);
        if records.windows(2).any(|w| w[0].key == w[1].key) || records.len() != e.undo.len() {
            return Err(FlatStateError::corrupt(format!(
                "ledger {} log records do not match its journal entry",
                e.seq
            )));
        }
        let root = self.current_root();
        let keys: Vec<Key> = records.iter().map(|r| r.key).collect();
        let hits = self.resolve_hits(root, &keys)?;
        let mut ops = Vec::with_capacity(records.len());
        let mut undo_repairs: Vec<(usize, Loc)> = Vec::new();
        let mut extra_segs: std::collections::HashMap<u32, Option<(File, u64)>> =
            std::collections::HashMap::new();
        let (mut live_added, mut tomb_added) = (0u64, 0u64);
        for (idx, ((r, hit), (undo_key, undo_loc))) in
            records.iter().zip(&hits).zip(&e.undo).enumerate()
        {
            let prev = match hit {
                Some((_, k, loc)) if *k == r.key => *loc,
                _ => Loc::NONE,
            };
            if *undo_key != r.key || (r.hash.is_none() && prev.is_none()) {
                return Err(FlatStateError::corrupt(format!(
                    "ledger {} undo list disagrees with the tree",
                    e.seq
                )));
            }
            if *undo_loc != prev {
                let relocated_match = match hit {
                    Some((leaf, _, _)) if !prev.is_none() && !undo_loc.is_none() => self
                        .verify_relocated_undo_loc(
                            *undo_loc,
                            &r.key,
                            self.arena.leaf_hash(*leaf),
                            &mut extra_segs,
                        )?,
                    _ => false,
                };
                if !relocated_match {
                    return Err(FlatStateError::corrupt(format!(
                        "ledger {} undo list disagrees with the tree",
                        e.seq
                    )));
                }
                undo_repairs.push((idx, prev));
            }
            match r.hash {
                Some(_) => live_added += r.padded as u64,
                None => tomb_added += r.padded as u64,
            }
            ops.push(LeafOp {
                key: r.key,
                new: r.hash.map(|h| (h, r.loc)),
                hit: hit.map(|(l, k, _)| (l, k)),
            });
        }
        let (prev_objects, prev_inner) =
            self.latest().map_or((0, 0), |v| (v.objects, v.inner_nodes));
        let out = self.arena.apply(root, &ops);
        let root_hash = self.hash_of_root(out.root);
        let header_root = parse_header(&e.header).map(|(_, h)| h);
        if root_hash != e.root || header_root.is_some_and(|h| h != root_hash) {
            self.arena.rollback(&out);
            return Err(FlatStateError::RootMismatch {
                seq: e.seq,
                expected: e.root,
                actual: root_hash,
            });
        }
        let (objects, inner_nodes) = out.counts(prev_objects, prev_inner);
        if objects != e.objects || inner_nodes != e.inner_nodes {
            self.arena.rollback(&out);
            return Err(FlatStateError::corrupt(format!(
                "ledger {} replay produced {objects} objects / {inner_nodes} inner nodes, journal says {} / {}",
                e.seq, e.objects, e.inner_nodes
            )));
        }
        if !undo_repairs.is_empty() {
            for (idx, prev) in undo_repairs {
                e.undo[idx].1 = prev;
            }
            *rewrite = true;
        }
        if has_records {
            let seg = self
                .log
                .seg_mut(seg_id)
                .ok_or_else(|| FlatStateError::corrupt(format!("segment {seg_id} missing")))?;
            seg.live_bytes += live_added;
            seg.tomb_bytes += tomb_added;
            self.log.active = seg_id;
        }
        self.publish_update_unindexed(
            e.seq,
            out,
            root_hash,
            e.objects,
            e.inner_nodes,
            e.header.clone(),
        );
        Ok(true)
    }

    /// No usable checkpoint: rebuild the latest ledger's tree from the log.
    fn recover_from_log(
        &mut self,
        mut entries: Vec<Entry>,
        seg_files: &SegFiles,
    ) -> Result<(), FlatStateError> {
        // A bulk load that never finished leaves its start marker last in the journal.
        let unfinished_bulk = matches!(entries.last(), Some(e) if e.kind == KIND_BULK_START);
        entries.retain(|e| e.kind != KIND_BULK_START);
        if entries.is_empty() {
            if !unfinished_bulk && any_segment_has_records(seg_files)? {
                return Err(FlatStateError::corrupt(
                    "object log holds data but the journal has no committed ledger",
                ));
            }
            let _ = std::fs::remove_file(self.cfg.dir.join(CHECKPOINT_FILE));
            self.journal.rewrite(&[], self.durable())?;
            return Ok(());
        }
        let min_seg_id = if entries[0].kind == KIND_BASE {
            entries[0].start.0
        } else {
            0
        };
        for (id, _, _) in seg_files {
            if *id < min_seg_id {
                continue;
            }
            match self.log.open_segment(*id, None, 0, 0) {
                Ok(()) | Err(FlatStateError::Corrupt(_)) => {}
                Err(e) => return Err(e),
            }
        }
        // The first ledger ever applied (nothing before it) never fully reached
        // disk: no ledger was committed, so the store is empty again.
        let first = &entries[0];
        if first.kind == KIND_LEDGER
            && first.prev_seq == 0
            && first.flags & FLAG_RANGE_DROPPED == 0
            && !self.verify_ledger_range(first)?
        {
            self.recovery.discarded_ledgers = entries.len() as u32;
            for id in self.log.ids() {
                self.log.remove_segment(id)?;
            }
            let _ = std::fs::remove_file(self.cfg.dir.join(CHECKPOINT_FILE));
            self.journal.rewrite(&[], self.durable())?;
            return Ok(());
        }
        self.recovery.rebuilt_from_log = true;

        // Newest ledger whose journal chain and log range are intact.
        // Verify log ranges in parallel without SHA-512Half hashing, then walk
        // sequentially so error precedence and torn-tail truncation are exact.
        let range_checks: Vec<Option<Result<bool, FlatStateError>>> = if entries.len() > 2 {
            entries[1..]
                .par_iter()
                .map(|e| {
                    if e.flags & FLAG_RANGE_DROPPED == 0 {
                        Some(self.verify_ledger_range(e))
                    } else {
                        None
                    }
                })
                .collect()
        } else {
            entries[1..]
                .iter()
                .map(|e| {
                    if e.flags & FLAG_RANGE_DROPPED == 0 {
                        Some(self.verify_ledger_range(e))
                    } else {
                        None
                    }
                })
                .collect()
        };
        let mut target = 0usize;
        for (idx, check) in range_checks.into_iter().enumerate() {
            let i = idx + 1;
            let (p, e) = (&entries[i - 1], &entries[i]);
            if e.kind != KIND_LEDGER || e.prev_seq != p.seq || e.prev_root != p.root {
                return Err(FlatStateError::corrupt(format!(
                    "journal entry {} does not follow ledger {}",
                    e.seq, p.seq
                )));
            }
            if let Some(res) = check {
                if !res? {
                    break;
                }
            }
            target = i;
        }
        self.recovery.discarded_ledgers = (entries.len() - 1 - target) as u32;
        entries.truncate(target + 1);
        let tgt = entries[target].clone();

        // Scan every segment in parallel.
        let ids = self.log.ids();
        let scans: Vec<SegmentScan> = ids
            .par_iter()
            .map(|&id| self.scan_segment(id, tgt.seq))
            .collect::<Result<_, _>>()?;
        let mut all: Vec<ScanRecord> =
            Vec::with_capacity(scans.iter().map(|s| s.records.len()).sum());
        let mut cuts: Vec<(u32, u64)> = Vec::with_capacity(scans.len());
        for mut s in scans {
            if s.mixed {
                return Err(FlatStateError::corrupt(format!(
                    "segment {} interleaves committed and uncommitted records",
                    s.id
                )));
            }
            cuts.push((s.id, s.first_future.unwrap_or(s.valid_end)));
            all.append(&mut s.records);
        }
        // Newest version of each key first; among identical copies prefer the later location.
        all.par_sort_unstable_by(|a, b| {
            a.key
                .cmp(&b.key)
                .then(b.seq.cmp(&a.seq))
                .then(b.loc.cmp(&a.loc))
        });

        let mut builder = BulkBuilder::new();
        let mut live: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
        let mut tombs: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
        let mut last: Option<Key> = None;
        for r in &all {
            if r.tombstone {
                *tombs.entry(r.loc.seg()).or_default() += u64::from(r.padded);
            }
            if last == Some(r.key) {
                continue;
            }
            last = Some(r.key);
            if r.tombstone {
                continue;
            }
            let leaf = self.arena.alloc_leaf(&r.hash, r.loc);
            builder.push(&mut self.arena, r.key, leaf);
            *live.entry(r.loc.seg()).or_default() += u64::from(r.padded);
        }
        drop(all);
        let built = builder.finish(&mut self.arena)?;
        let root_hash = self.hash_of_root(built.root);
        let header_root = parse_header(&tgt.header).map(|(_, h)| h);
        if root_hash != tgt.root || header_root.is_some_and(|h| h != root_hash) {
            return Err(FlatStateError::RootMismatch {
                seq: tgt.seq,
                expected: tgt.root,
                actual: root_hash,
            });
        }

        // The root checks out: trim uncommitted tails and set per-segment accounting.
        for (id, cut) in cuts {
            if cut <= SEG_HEADER_LEN {
                self.log.remove_segment(id)?;
                continue;
            }
            let seg = self
                .log
                .seg_mut(id)
                .ok_or_else(|| FlatStateError::corrupt(format!("scanned segment {id} missing")))?;
            seg.len = cut;
            seg.live_bytes = live.get(&id).copied().unwrap_or(0);
            seg.tomb_bytes = tombs.get(&id).copied().unwrap_or(0);
        }
        self.log.active = 0;

        self.publish_base(tgt.seq, built, root_hash, tgt.header.clone());
        self.restore_history(&entries)?;
        self.journal.rewrite(&entries, self.durable())?;
        Ok(())
    }

    fn scan_segment(&self, id: u32, target_seq: u32) -> Result<SegmentScan, FlatStateError> {
        let seg = self
            .log
            .seg(id)
            .ok_or_else(|| FlatStateError::corrupt(format!("listed segment {id} missing")))?;
        let file_len = seg.file().metadata()?.len();
        let mut scan = SegmentScan {
            id,
            records: Vec::new(),
            valid_end: file_len,
            first_future: None,
            mixed: false,
        };
        let end = scan_records(seg.file(), SEG_HEADER_LEN, file_len, |off, r| {
            if r.seq > target_seq {
                scan.first_future.get_or_insert(off);
                return Ok(());
            }
            if scan.first_future.is_some() {
                scan.mixed = true;
            }
            let tombstone = r.is_tombstone();
            scan.records.push(ScanRecord {
                key: r.key,
                seq: r.seq,
                tombstone,
                padded: r.padded_len as u32,
                hash: if tombstone {
                    [0u8; 32]
                } else {
                    compute_leaf_hash(SHAMapKind::State, &r.key, r.blob)
                },
                loc: Loc::new(id, off, r.padded_len),
            });
            Ok(())
        })?;
        if let ScanEnd::Stopped(off) = end {
            scan.valid_end = off;
        }
        Ok(scan)
    }

    /// After a log rebuild only the newest ledger exists. Walk the journal's undo
    /// pointers backwards to bring older retained ledgers back, checking each
    /// reconstructed root against the journal. Stops quietly at the first entry
    /// that cannot be used.
    fn restore_history(&mut self, entries: &[Entry]) -> Result<(), FlatStateError> {
        for (idx, e) in entries.iter().enumerate().rev() {
            if self.versions.len() >= self.cfg.retention as usize
                || e.kind != KIND_LEDGER
                // Sequence 0 is the empty store before the first ledger, not a ledger.
                || e.prev_seq == 0
                || e.flags & FLAG_UNDO_DROPPED != 0
                || self.versions.front().map(|v| (v.seq, v.root_hash)) != Some((e.seq, e.root))
            {
                break;
            }
            if !self.restore_previous(e, &entries[..idx])? {
                break;
            }
            self.recovery.restored_ledgers += 1;
        }
        Ok(())
    }

    /// Derives the version before `e` from the oldest retained version (which
    /// must be `e.seq`) by undoing `e`'s changes. Returns `Ok(false)` when the
    /// undo pointers no longer lead to a tree with the expected root.
    fn restore_previous(&mut self, e: &Entry, entries: &[Entry]) -> Result<bool, FlatStateError> {
        let (root, objects, inner_nodes) = {
            let Some(v) = self.versions.front() else {
                return Ok(false);
            };
            (v.root, v.objects, v.inner_nodes)
        };
        let keys: Vec<Key> = e.undo.iter().map(|(k, _)| *k).collect();
        if keys.windows(2).any(|w| w[0] >= w[1]) {
            return Ok(false);
        }
        let hits = self.resolve_hits(root, &keys)?;
        let mut ops = Vec::with_capacity(keys.len());
        let mut sizes: Vec<(u32, u64)> = Vec::new();
        for ((key, prev), hit) in e.undo.iter().zip(&hits) {
            let new = if prev.is_none() {
                None
            } else {
                let Ok(rec) = self.log.read(*prev) else {
                    return Ok(false);
                };
                if rec.key != *key
                    || rec.is_tombstone()
                    || rec.seq > e.seq
                    || (rec.seq == e.seq && e.prev_seq != e.seq)
                {
                    return Ok(false);
                }
                sizes.push((prev.seg(), rec.padded_len() as u64));
                Some((compute_leaf_hash(SHAMapKind::State, key, rec.blob()), *prev))
            };
            ops.push(LeafOp {
                key: *key,
                new,
                hit: hit.map(|(l, k, _)| (l, k)),
            });
        }
        let out = self.arena.apply(root, &ops);
        if self.hash_of_root(out.root) != e.prev_root {
            self.arena.rollback(&out);
            return Ok(false);
        }
        for (seg, size) in sizes {
            if let Some(s) = self.log.seg_mut(seg) {
                s.live_bytes += size;
            }
        }
        // Nodes created here exist only in the older version: they are exactly what
        // must be freed when that version leaves the window again.
        let newer = self
            .versions
            .front_mut()
            .ok_or_else(|| FlatStateError::corrupt("no retained version during history restore"))?;
        newer.garbage_inner = out.created_inner.clone();
        newer.garbage_leaf = out.created_leaf.clone();
        let header = entries
            .iter()
            .rev()
            .find(|p| p.kind != KIND_BULK_START && p.seq == e.prev_seq && p.root == e.prev_root)
            .map(|p| p.header.clone())
            .unwrap_or_default();
        let (prev_objects, prev_inner) = out.counts(objects, inner_nodes);
        self.versions.push_front(Version {
            seq: e.prev_seq,
            root: out.root,
            root_hash: e.prev_root,
            objects: prev_objects,
            inner_nodes: prev_inner,
            header,
            garbage_inner: Vec::new(),
            garbage_leaf: Vec::new(),
            created_inner: Vec::new(),
            created_leaf: Vec::new(),
        });
        if self.cfg.hash_index == HashIndexMode::Full {
            let mut guard = self.lookup.write().unwrap_or_else(|e| e.into_inner());
            for &n in &out.created_inner {
                guard.index.insert_inner(&self.arena, n);
            }
            for &l in &out.created_leaf {
                guard.index.insert_leaf(&self.arena, l);
            }
        }
        Ok(true)
    }

    /// Cuts every segment back to its committed length and deletes segment
    /// files the recovered state does not reference.
    fn finish_recovery(&mut self, seg_files: &SegFiles) -> Result<(), FlatStateError> {
        for (id, path, file_len) in seg_files {
            match self.log.seg(*id) {
                Some(seg) => {
                    if *file_len > seg.len {
                        seg.file().set_len(seg.len)?;
                    }
                }
                None => remove_if_exists(path)?,
            }
        }
        if self.durable() {
            for seg in self.log.iter() {
                seg.file().sync_data()?;
            }
            self.journal.sync()?;
            sync_dir(&self.cfg.dir)?;
        }
        self.refresh_lookup_snapshot();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::SyncMode;

    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(prefix: &str) -> Self {
            let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "bonneville-recover-{prefix}-{}-{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn key_for(i: u32) -> Key {
        let mut k = [0u8; 32];
        // Spread keys across all 16 top-level nibbles and deeper branches.
        let h = i.wrapping_mul(2654435761);
        k[0..4].copy_from_slice(&h.to_be_bytes());
        k[4..8].copy_from_slice(&i.to_be_bytes());
        k[31] = (i & 0xff) as u8;
        k
    }

    fn val_for(seq: u32, i: u32) -> Vec<u8> {
        let mut v = vec![0u8; 48];
        v[0..4].copy_from_slice(&seq.to_le_bytes());
        v[4..8].copy_from_slice(&i.to_le_bytes());
        v
    }

    fn test_cfg(dir: PathBuf, mode: HashIndexMode, retention: u32) -> FlatStateConfig {
        let mut cfg = FlatStateConfig::new(dir);
        cfg.retention = retention;
        cfg.sync = SyncMode::Never;
        cfg.hash_index = mode;
        cfg.checkpoint_every = 0;
        cfg
    }

    fn collect_state(fs: &FlatState) -> BTreeMap<Key, Vec<u8>> {
        let mut out = BTreeMap::new();
        let snap = fs.snapshot().expect("non-empty snapshot");
        snap.visit_leaves(|k, v| {
            out.insert(k, v);
            Ok(())
        })
        .unwrap();
        out
    }

    #[test]
    fn clean_close_checkpoint_matches_full_log_recovery() {
        let dir = TestDir::new("clean-close");
        let cfg = test_cfg(dir.0.clone(), HashIndexMode::Full, 16);
        let mut fs = FlatState::create(cfg.clone()).unwrap();

        // Insert > 2,500 keys so multiple leaf and inner chunks are written and loaded in parallel.
        let mut expected = BTreeMap::new();
        let initial: Vec<(Key, Option<Vec<u8>>)> = (0..2600u32)
            .map(|i| {
                let k = key_for(i);
                let v = val_for(1, i);
                expected.insert(k, v.clone());
                (k, Some(v))
            })
            .collect();
        fs.apply_ledger(1, &[], &initial).unwrap();

        for seq in 2..=10u32 {
            let mut batch: Vec<(Key, Option<Vec<u8>>)> = Vec::new();
            for j in 0..80u32 {
                let id = seq * 100 + j;
                let k = key_for(id);
                if j % 5 == 0 && expected.contains_key(&k) {
                    expected.remove(&k);
                    batch.push((k, None));
                } else {
                    let v = val_for(seq, id);
                    expected.insert(k, v.clone());
                    batch.push((k, Some(v)));
                }
            }
            fs.apply_ledger(seq, &[], &batch).unwrap();
        }
        let expected_root = fs.root_hash();
        let expected_seq = fs.latest_seq();
        assert_eq!(expected_seq, 10);

        // Clean shutdown writes the fast-boot checkpoint.
        fs.close().unwrap();

        // Fast reopen from checkpoint replays 0 ledgers.
        let fast = FlatState::open(cfg.clone()).unwrap();
        let rr = fast.recovery_report().clone();
        assert!(!rr.rebuilt_from_log);
        assert_eq!(rr.checkpoint_seq, Some(10));
        assert_eq!(rr.replayed_ledgers, 0);
        assert_eq!(fast.latest_seq(), expected_seq);
        assert_eq!(fast.root_hash(), expected_root);
        assert_eq!(fast.retained_range(), Some((1, 10)));
        assert!(fast.node_by_hash(&expected_root).unwrap().is_some());
        assert_eq!(collect_state(&fast), expected);
        fast.verify_all().unwrap();
        drop(fast);

        // Removing checkpoint.bin forces full log rebuild; state must match identically.
        std::fs::remove_file(dir.0.join(CHECKPOINT_FILE)).unwrap();
        let rebuilt = FlatState::open(cfg).unwrap();
        assert!(rebuilt.recovery_report().rebuilt_from_log);
        assert_eq!(rebuilt.latest_seq(), expected_seq);
        assert_eq!(rebuilt.root_hash(), expected_root);
        assert_eq!(collect_state(&rebuilt), expected);
        rebuilt.verify_all().unwrap();
    }

    #[test]
    fn corrupted_checkpoint_falls_back_to_full_recovery() {
        let dir = TestDir::new("corrupt-ckpt");
        let cfg = test_cfg(dir.0.clone(), HashIndexMode::Full, 16);
        let mut fs = FlatState::create(cfg.clone()).unwrap();

        let mut expected = BTreeMap::new();
        for seq in 1..=6u32 {
            let mut batch = Vec::new();
            for j in 0..300u32 {
                let id = seq * 1000 + j;
                let k = key_for(id);
                let v = val_for(seq, id);
                expected.insert(k, v.clone());
                batch.push((k, Some(v)));
            }
            fs.apply_ledger(seq, &[], &batch).unwrap();
        }
        let expected_root = fs.root_hash();
        let expected_seq = fs.latest_seq();
        fs.close().unwrap();

        let ckpt_path = dir.0.join(CHECKPOINT_FILE);
        let orig = std::fs::read(&ckpt_path).unwrap();

        // 1. Corrupt header magic.
        let mut bad_magic = orig.clone();
        bad_magic[0] ^= 0xff;
        std::fs::write(&ckpt_path, &bad_magic).unwrap();
        let fs = FlatState::open(cfg.clone()).unwrap();
        assert!(fs.recovery_report().rebuilt_from_log);
        assert_eq!(
            (fs.latest_seq(), fs.root_hash()),
            (expected_seq, expected_root)
        );
        assert_eq!(collect_state(&fs), expected);
        drop(fs);

        // 2. Corrupt slab chunk payload (CRC32C mismatch).
        let mut bad_chunk = orig.clone();
        let mid = bad_chunk.len() / 2;
        bad_chunk[mid] ^= 0x55;
        std::fs::write(&ckpt_path, &bad_chunk).unwrap();
        let fs = FlatState::open(cfg.clone()).unwrap();
        assert!(fs.recovery_report().rebuilt_from_log);
        assert_eq!(
            (fs.latest_seq(), fs.root_hash()),
            (expected_seq, expected_root)
        );
        assert_eq!(collect_state(&fs), expected);
        drop(fs);

        // 3. Corrupt END marker.
        let mut bad_end = orig.clone();
        let last = bad_end.len() - 1;
        bad_end[last] ^= 0xff;
        std::fs::write(&ckpt_path, &bad_end).unwrap();
        let fs = FlatState::open(cfg.clone()).unwrap();
        assert!(fs.recovery_report().rebuilt_from_log);
        assert_eq!(
            (fs.latest_seq(), fs.root_hash()),
            (expected_seq, expected_root)
        );
        assert_eq!(collect_state(&fs), expected);
        drop(fs);

        // 4. Truncated checkpoint file.
        let mut f = OpenOptions::new().write(true).open(&ckpt_path).unwrap();
        f.set_len((orig.len() / 3) as u64).unwrap();
        f.seek(SeekFrom::End(0)).unwrap();
        f.flush().unwrap();
        drop(f);
        let fs = FlatState::open(cfg).unwrap();
        assert!(fs.recovery_report().rebuilt_from_log);
        assert_eq!(
            (fs.latest_seq(), fs.root_hash()),
            (expected_seq, expected_root)
        );
        assert_eq!(collect_state(&fs), expected);
    }

    #[test]
    fn stale_checkpoint_parallel_batch_replay_matches_full_recovery() {
        for mode in [HashIndexMode::Full, HashIndexMode::Recent] {
            let dir = TestDir::new("stale-batch");
            let cfg = test_cfg(dir.0.clone(), mode, 32);
            let mut fs = FlatState::create(cfg.clone()).unwrap();

            let mut expected = BTreeMap::new();
            let base: Vec<(Key, Option<Vec<u8>>)> = (0..100u32)
                .map(|i| {
                    let k = key_for(i);
                    let v = val_for(1, i);
                    expected.insert(k, v.clone());
                    (k, Some(v))
                })
                .collect();
            fs.apply_ledger(1, &[], &base).unwrap();
            // Write a checkpoint at seq 1, then advance 75 ledgers (> REPLAY_BATCH = 64).
            fs.checkpoint().unwrap();

            for seq in 2..=76u32 {
                let mut batch = Vec::new();
                for j in 0..8u32 {
                    let id = (seq * 7 + j) % 250;
                    let k = key_for(id);
                    if j == 0 && expected.contains_key(&k) {
                        expected.remove(&k);
                        batch.push((k, None));
                    } else {
                        let v = val_for(seq, id);
                        expected.insert(k, v.clone());
                        batch.push((k, Some(v)));
                    }
                }
                fs.apply_ledger(seq, &[], &batch).unwrap();
            }
            let expected_root = fs.root_hash();
            // Drop without checkpointing to exercise stale-checkpoint parallel batch replay.
            drop(fs);

            let replayed = FlatState::open(cfg.clone()).unwrap();
            let rr = replayed.recovery_report().clone();
            assert!(!rr.rebuilt_from_log);
            assert_eq!(rr.checkpoint_seq, Some(1));
            assert_eq!(rr.replayed_ledgers, 75);
            assert_eq!(replayed.latest_seq(), 76);
            assert_eq!(replayed.root_hash(), expected_root);
            assert_eq!(replayed.retained_range(), Some((45, 76)));
            assert!(replayed.node_by_hash(&expected_root).unwrap().is_some());
            assert_eq!(collect_state(&replayed), expected);
            replayed.verify_all().unwrap();
            drop(replayed);

            // Compare against full log recovery.
            std::fs::remove_file(dir.0.join(CHECKPOINT_FILE)).unwrap();
            let rebuilt = FlatState::open(cfg).unwrap();
            assert!(rebuilt.recovery_report().rebuilt_from_log);
            assert_eq!(rebuilt.latest_seq(), 76);
            assert_eq!(rebuilt.root_hash(), expected_root);
            assert_eq!(collect_state(&rebuilt), expected);
            rebuilt.verify_all().unwrap();
        }
    }

    #[test]
    fn crash_after_prepare_compaction_commit_and_interleaved_apply_recovers_cleanly() {
        let dir = TestDir::new("compact-prepare-crash");
        let mut cfg = test_cfg(dir.0.clone(), HashIndexMode::Full, 8);
        cfg.segment_bytes = 4096;
        cfg.sync = SyncMode::PerLedger;

        let mut fs = FlatState::create(cfg.clone()).unwrap();
        let mut expected = BTreeMap::new();
        for seq in 1..=5u32 {
            let mut batch = Vec::new();
            for j in 0..8u32 {
                let id = j;
                let k = key_for(id);
                let v = vec![seq as u8; 256];
                expected.insert(k, v.clone());
                batch.push((k, Some(v)));
            }
            fs.apply_ledger(seq, &[], &batch).unwrap();
        }
        // Checkpoint exists on disk before compaction starts.
        fs.checkpoint().unwrap();

        // Phase 0 + 1: begin_compaction -> execute -> prepare_compaction_commit
        let job = fs
            .begin_compaction(crate::CompactOptions {
                force_all: true,
                min_dead_ratio: 0.0,
                ..crate::CompactOptions::default()
            })
            .unwrap()
            .expect("compaction job");
        let output = job.execute().unwrap();
        let pending = fs.prepare_compaction_commit(output).unwrap();
        // Phase 2: write_checkpoint_tmp (not yet renamed to checkpoint.bin).
        pending.write_checkpoint_tmp().unwrap();

        // Interleaved apply_ledger overwrites a relocated key, deletes another relocated key,
        // and inserts a brand-new key.
        let k_overwrite = key_for(0);
        let k_delete = key_for(1);
        let k_insert = key_for(999);
        let v_new = vec![0xEE; 256];
        let v_ins = vec![0xDD; 128];
        expected.insert(k_overwrite, v_new.clone());
        expected.remove(&k_delete);
        expected.insert(k_insert, v_ins.clone());

        let expected_root = fs
            .apply_ledger(
                6,
                &[],
                &[
                    (k_overwrite, Some(v_new)),
                    (k_delete, None),
                    (k_insert, Some(v_ins)),
                ],
            )
            .unwrap();

        // Simulate crash BEFORE finalize_compaction_commit() publishes checkpoint.bin.
        drop(pending);
        drop(fs);

        // Reopen must recover cleanly from the old checkpoint + replayed ledger 6.
        let reopened = FlatState::open(cfg.clone()).unwrap();
        assert!(!reopened.recovery_report().rebuilt_from_log);
        assert_eq!(reopened.recovery_report().checkpoint_seq, Some(5));
        assert_eq!(reopened.recovery_report().replayed_ledgers, 1);
        assert_eq!(reopened.latest_seq(), 6);
        assert_eq!(reopened.root_hash(), expected_root);
        assert_eq!(collect_state(&reopened), expected);
        reopened.verify_all().unwrap();
        drop(reopened);

        // Repaired journal must also survive a subsequent full log rebuild + history restoration.
        std::fs::remove_file(dir.0.join(CHECKPOINT_FILE)).unwrap();
        let rebuilt = FlatState::open(cfg).unwrap();
        assert!(rebuilt.recovery_report().rebuilt_from_log);
        assert_eq!(rebuilt.latest_seq(), 6);
        assert_eq!(rebuilt.root_hash(), expected_root);
        assert_eq!(collect_state(&rebuilt), expected);
        rebuilt.verify_all().unwrap();
    }

    #[test]
    fn finalize_compaction_commit_after_interleaved_apply_reopens_cleanly() {
        let dir = TestDir::new("compact-finalize-interleaved");
        let mut cfg = test_cfg(dir.0.clone(), HashIndexMode::Full, 8);
        cfg.segment_bytes = 4096;
        cfg.sync = SyncMode::PerLedger;

        let mut fs = FlatState::create(cfg.clone()).unwrap();
        let mut expected = BTreeMap::new();
        for seq in 1..=5u32 {
            let mut batch = Vec::new();
            for j in 0..8u32 {
                let k = key_for(j);
                let v = vec![seq as u8; 256];
                expected.insert(k, v.clone());
                batch.push((k, Some(v)));
            }
            fs.apply_ledger(seq, &[], &batch).unwrap();
        }
        fs.checkpoint().unwrap();

        let job = fs
            .begin_compaction(crate::CompactOptions {
                force_all: true,
                min_dead_ratio: 0.0,
                ..crate::CompactOptions::default()
            })
            .unwrap()
            .expect("compaction job");
        let output = job.execute().unwrap();
        let pending = fs.prepare_compaction_commit(output).unwrap();
        pending.write_checkpoint_tmp().unwrap();

        let k_overwrite = key_for(0);
        let k_delete = key_for(1);
        let v_new = vec![0xAA; 256];
        expected.insert(k_overwrite, v_new.clone());
        expected.remove(&k_delete);
        let expected_root = fs
            .apply_ledger(6, &[], &[(k_overwrite, Some(v_new)), (k_delete, None)])
            .unwrap();

        fs.finalize_compaction_commit(pending).unwrap();
        drop(fs);

        let reopened = FlatState::open(cfg).unwrap();
        assert!(!reopened.recovery_report().rebuilt_from_log);
        assert_eq!(reopened.recovery_report().checkpoint_seq, Some(5));
        assert_eq!(reopened.recovery_report().replayed_ledgers, 1);
        assert_eq!(reopened.latest_seq(), 6);
        assert_eq!(reopened.root_hash(), expected_root);
        assert_eq!(collect_state(&reopened), expected);
        reopened.verify_all().unwrap();
    }
}
