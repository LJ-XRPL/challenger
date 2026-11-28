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
use crate::journal::{
    sync_dir, Entry, Journal, FLAG_RANGE_DROPPED, FLAG_UNDO_DROPPED, KIND_BULK_START, KIND_LEDGER,
};
use crate::log::{
    padded_len, parse_record, read_segment_header, scan_records, Loc, Parsed, ScanEnd,
    MAX_BLOB_LEN, REC_HEADER_LEN, SEG_HEADER_LEN,
};
use crate::store::{lock_dir, parse_header, store_exists, FlatState, Version};
use crate::tree::{BulkBuilder, LeafOp, UpdateOut};
use crate::util::le_u32;
use crate::{FlatStateConfig, Hash, HashIndexMode, Key};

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
        self.checkpoint_seq = Some(ckpt_seq);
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

        match self.cfg.hash_index {
            HashIndexMode::Full => self.index_everything(),
            HashIndexMode::Recent => {
                let Self {
                    arena,
                    index,
                    versions,
                    ..
                } = self;
                for v in versions.iter() {
                    for &n in &v.created_inner {
                        index.insert_inner(arena, n);
                    }
                    for &l in &v.created_leaf {
                        index.insert_leaf(arena, l);
                    }
                }
            }
            HashIndexMode::Off => {}
        }
        if self.cfg.hash_index != HashIndexMode::Recent {
            for v in &mut self.versions {
                v.created_inner = Vec::new();
                v.created_leaf = Vec::new();
            }
        }
        // The configured retention may be smaller than when the checkpoint was written.
        while self.versions.len() > self.cfg.retention as usize {
            self.drop_oldest();
        }

        let mut kept: Vec<Entry> = Vec::new();
        let mut later: Vec<Entry> = Vec::new();
        for e in entries {
            if e.kind == KIND_BULK_START {
                continue;
            }
            if e.seq <= ckpt_seq {
                kept.push(e);
            } else {
                later.push(e);
            }
        }
        // If the journal lost the checkpoint's own ledger (it was cut short), the
        // checkpoint still holds that ledger in full: restart the journal from it.
        let mut rewrite = false;
        if kept.last().map(|e| e.seq) != Some(ckpt_seq) {
            let n = self.versions.len();
            let (prev_seq, prev_root) = if n >= 2 {
                (self.versions[n - 2].seq, self.versions[n - 2].root_hash)
            } else {
                (0, [0u8; 32])
            };
            let v = self.latest().expect("checkpoint holds a version");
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
        for e in later {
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
            if !self.replay_entry(&e)? {
                break;
            }
            kept.push(e);
            replayed += 1;
        }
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
        if seg.file.metadata()?.len() < end {
            return Ok(None);
        }
        let mut bytes = vec![0u8; (end - start) as usize];
        seg.file.read_exact_at(&mut bytes, start)?;
        let mut records = Vec::new();
        let mut pos = 0usize;
        while pos < bytes.len() {
            match parse_record(&bytes[pos..]) {
                Parsed::Record(r) if r.seq == e.seq => {
                    let hash = (!r.is_tombstone())
                        .then(|| compute_leaf_hash(SHAMapKind::State, &r.key, r.blob));
                    records.push(RangeRecord {
                        key: r.key,
                        hash,
                        loc: Loc::new(seg_id, start + pos as u64, r.padded_len),
                        padded: r.padded_len,
                    });
                    pos += r.padded_len;
                }
                _ => return Ok(None),
            }
        }
        Ok(Some(records))
    }

    /// Re-applies journal entry `e` from the log. `Ok(false)` means its records
    /// are not fully on disk: the ledger was never durably committed.
    fn replay_entry(&mut self, e: &Entry) -> Result<bool, FlatStateError> {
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
            self.log.seg_mut(seg_id).expect("just opened").len = SEG_HEADER_LEN;
            opened_here = true;
        }
        if has_records {
            let committed = self.log.seg(seg_id).expect("registered").len;
            if e.start.1 != committed {
                return Err(FlatStateError::corrupt(format!(
                    "journal entry {} starts at offset {} but segment {seg_id} is committed to {committed}",
                    e.seq, e.start.1
                )));
            }
        }
        let Some(mut records) = self.read_ledger_range(e)? else {
            if opened_here {
                self.log.remove_segment(seg_id)?;
            }
            return Ok(false);
        };
        if has_records {
            self.log.seg_mut(seg_id).expect("registered").len = e.end.1;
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
        let (mut live_added, mut tomb_added) = (0u64, 0u64);
        for ((r, hit), (undo_key, undo_loc)) in records.iter().zip(&hits).zip(&e.undo) {
            let prev = match hit {
                Some((_, k, loc)) if *k == r.key => *loc,
                _ => Loc::NONE,
            };
            if *undo_key != r.key || *undo_loc != prev || (r.hash.is_none() && prev.is_none()) {
                return Err(FlatStateError::corrupt(format!(
                    "ledger {} undo list disagrees with the tree",
                    e.seq
                )));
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
        let objects = prev_objects + out.created_leaf.len() as u64 - out.garbage_leaf.len() as u64;
        let inner_nodes =
            prev_inner + out.created_inner.len() as u64 - out.garbage_inner.len() as u64;
        if objects != e.objects || inner_nodes != e.inner_nodes {
            self.arena.rollback(&out);
            return Err(FlatStateError::corrupt(format!(
                "ledger {} replay produced {objects} objects / {inner_nodes} inner nodes, journal says {} / {}",
                e.seq, e.objects, e.inner_nodes
            )));
        }
        if has_records {
            let seg = self.log.seg_mut(seg_id).expect("registered");
            seg.live_bytes += live_added;
            seg.tomb_bytes += tomb_added;
            self.log.active = seg_id;
        }
        let UpdateOut {
            root: new_root,
            created_inner,
            created_leaf,
            garbage_inner,
            garbage_leaf,
            ..
        } = out;
        self.publish(
            Version {
                seq: e.seq,
                root: new_root,
                root_hash,
                objects: e.objects,
                inner_nodes: e.inner_nodes,
                header: e.header.clone(),
                garbage_inner,
                garbage_leaf,
                created_inner: Vec::new(),
                created_leaf: Vec::new(),
            },
            created_inner,
            created_leaf,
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
        for (id, _, _) in seg_files {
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
            && self.read_ledger_range(first)?.is_none()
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
        let mut target = 0usize;
        for i in 1..entries.len() {
            let (p, e) = (&entries[i - 1], &entries[i]);
            if e.kind != KIND_LEDGER || e.prev_seq != p.seq || e.prev_root != p.root {
                return Err(FlatStateError::corrupt(format!(
                    "journal entry {} does not follow ledger {}",
                    e.seq, p.seq
                )));
            }
            if e.flags & FLAG_RANGE_DROPPED == 0 && self.read_ledger_range(e)?.is_none() {
                break;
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
        let built = builder.finish(&mut self.arena);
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
            let seg = self.log.seg_mut(id).expect("scanned segment");
            seg.len = cut;
            seg.live_bytes = live.get(&id).copied().unwrap_or(0);
            seg.tomb_bytes = tombs.get(&id).copied().unwrap_or(0);
        }
        self.log.active = 0;

        let version = Version {
            seq: tgt.seq,
            root: built.root,
            root_hash,
            objects: built.leaves,
            inner_nodes: built.inner,
            header: tgt.header.clone(),
            garbage_inner: Vec::new(),
            garbage_leaf: Vec::new(),
            created_inner: Vec::new(),
            created_leaf: Vec::new(),
        };
        match self.cfg.hash_index {
            HashIndexMode::Full => {
                self.index_everything();
                self.publish(version, Vec::new(), Vec::new());
            }
            HashIndexMode::Recent if built.root != NIL => {
                self.publish(version, vec![built.root], Vec::new());
            }
            _ => self.publish(version, Vec::new(), Vec::new()),
        }
        self.restore_history(&entries)?;
        self.journal.rewrite(&entries, self.durable())?;
        Ok(())
    }

    fn scan_segment(&self, id: u32, target_seq: u32) -> Result<SegmentScan, FlatStateError> {
        let seg = self.log.seg(id).expect("listed segment");
        let file_len = seg.file.metadata()?.len();
        let mut scan = SegmentScan {
            id,
            records: Vec::new(),
            valid_end: file_len,
            first_future: None,
            mixed: false,
        };
        let end = scan_records(&seg.file, SEG_HEADER_LEN, file_len, |off, r| {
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
        for e in entries.iter().rev() {
            if self.versions.len() >= self.cfg.retention as usize
                || e.kind != KIND_LEDGER
                // Sequence 0 is the empty store before the first ledger, not a ledger.
                || e.prev_seq == 0
                || e.flags & FLAG_UNDO_DROPPED != 0
                || self.versions.front().map(|v| v.seq) != Some(e.seq)
            {
                break;
            }
            if !self.restore_previous(e, entries)? {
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
            let v = self.versions.front().expect("oldest version");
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
                if rec.key != *key || rec.is_tombstone() || rec.seq >= e.seq {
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
        let newer = self.versions.front_mut().expect("oldest version");
        newer.garbage_inner = out.created_inner.clone();
        newer.garbage_leaf = out.created_leaf.clone();
        let header = entries
            .iter()
            .find(|p| p.seq == e.prev_seq)
            .map(|p| p.header.clone())
            .unwrap_or_default();
        self.versions.push_front(Version {
            seq: e.prev_seq,
            root: out.root,
            root_hash: e.prev_root,
            objects: objects + out.created_leaf.len() as u64 - out.garbage_leaf.len() as u64,
            inner_nodes: inner_nodes + out.created_inner.len() as u64
                - out.garbage_inner.len() as u64,
            header,
            garbage_inner: Vec::new(),
            garbage_leaf: Vec::new(),
            created_inner: Vec::new(),
            created_leaf: Vec::new(),
        });
        if self.cfg.hash_index == HashIndexMode::Full {
            for &n in &out.created_inner {
                self.index.insert_inner(&self.arena, n);
            }
            for &l in &out.created_leaf {
                self.index.insert_leaf(&self.arena, l);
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
                        seg.file.set_len(seg.len)?;
                    }
                }
                None => match std::fs::remove_file(path) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                    _ => {}
                },
            }
        }
        if self.durable() {
            for seg in self.log.iter() {
                seg.file.sync_data()?;
            }
            self.journal.sync()?;
            sync_dir(&self.cfg.dir)?;
        }
        Ok(())
    }
}
