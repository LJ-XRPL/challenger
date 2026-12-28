//! Segment compaction.
//!
//! A record is *dead* once no retained ledger version references it, i.e. it
//! was superseded or deleted at a ledger at or before the oldest retained one.
//! Compaction copies the live records of the chosen segments into fresh
//! segments, repoints the tree leaves, writes a checkpoint that no longer
//! lists the old segments, and only then deletes them. A crash at any point
//! leaves either the old layout or the new one, both complete.
//!
//! Tombstones need care: a log scan (the no-checkpoint recovery path) picks the
//! newest record per key, so a tombstone may only be dropped when no older
//! record of that key can still be on disk. Each segment carries `clean_seq`
//! (`X`): it holds no record superseded at a ledger `<= X`. A tombstone written
//! at ledger `s` is dropped only if `s <= X` for every segment that remains.
//! If tombstones pile up behind old, mostly-live segments, the pass widens to
//! all segments, which resets every `X` to the oldest retained ledger.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use xrpl_shamap::{compute_leaf_hash, SHAMapKind};

use crate::arena::ArenaSnapshot;
use crate::checkpoint::{self, CHECKPOINT_FILE, CHECKPOINT_TMP};
use crate::error::FlatStateError;
use crate::log::{
    encode_record, encode_segment_header, padded_len, scan_records, segment_path, Loc, ScanEnd,
    Segment, SegmentHandle, SEG_HEADER_LEN,
};
use crate::store::FlatState;

/// Bytes buffered before compaction output is written.
const OUT_BUF: usize = 8 << 20;

pub(crate) fn compact_tmp_path(dir: &Path, id: u32) -> PathBuf {
    dir.join(format!("compact-{id:06}.tmp"))
}

pub(crate) fn is_compact_tmp_name(name: &str) -> bool {
    name.strip_prefix("compact-")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

pub(crate) fn remove_compact_tmps(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_name().to_str().is_some_and(is_compact_tmp_name) {
            let _ = crate::util::remove_if_exists(&entry.path());
        }
    }
}

/// Tuning for [`FlatState::compact_with`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CompactOptions {
    /// Compact a segment when at least this fraction of its bytes is dead.
    pub min_dead_ratio: f64,
    /// Compact every segment regardless of how much of it is dead.
    pub force_all: bool,
    /// Minimum aggregate dead bytes across candidate segments required before triggering a
    /// compaction pass (and its accompanying full checkpoint write). Ignored when `force_all`
    /// is `true` or tombstone pressure exceeds 10% of the log.
    pub min_reclaim_bytes: u64,
    /// Whether to seal and consider the currently active (still-growing) segment.
    /// Set `false` for periodic background compaction so small active segments are not
    /// sealed and compacted before filling up.
    pub include_active_segment: bool,
}

impl Default for CompactOptions {
    fn default() -> Self {
        Self {
            min_dead_ratio: 0.25,
            force_all: false,
            min_reclaim_bytes: 0,
            include_active_segment: true,
        }
    }
}

/// What a compaction pass did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompactStats {
    /// Segments considered.
    pub segments_examined: u32,
    /// Segments rewritten and deleted.
    pub segments_compacted: u32,
    /// Live records copied forward.
    pub records_moved: u64,
    /// Bytes of live records copied forward.
    pub bytes_moved: u64,
    /// Tombstones copied forward because an older record of the key may still be on disk.
    pub tombstones_kept: u64,
    /// Tombstones dropped.
    pub tombstones_dropped: u64,
    /// Log bytes before the pass.
    pub log_bytes_before: u64,
    /// Log bytes after the pass.
    pub log_bytes_after: u64,
    /// `log_bytes_before - log_bytes_after`.
    pub bytes_reclaimed: u64,
}

/// Output side of a compaction pass.
struct Output {
    clean_seq: u32,
    seg: u32,
    /// Next record offset in `seg`.
    off: u64,
    /// File offset of `buf[0]`.
    buf_start: u64,
    buf: Vec<u8>,
    /// Leaves to repoint once `buf` is on disk: `(leaf, new location, record size)`.
    pending: Vec<(u32, Loc, u64)>,
    pending_tomb_bytes: u64,
}

impl Output {
    fn flush(&mut self, st: &mut FlatState) -> Result<(), FlatStateError> {
        if self.seg == 0 {
            return Ok(());
        }
        st.log.write_at(self.seg, self.buf_start, &self.buf)?;
        self.buf_start += self.buf.len() as u64;
        self.buf.clear();
        let mut live_added = 0u64;
        for (leaf, new, size) in self.pending.drain(..) {
            let old = st.arena.leaf_loc(leaf);
            if let Some(src) = st.log.seg_mut(old.seg()) {
                src.live_bytes = src.live_bytes.saturating_sub(size);
            }
            st.arena.set_leaf_loc(leaf, new);
            live_added += size;
        }
        let seg = st.log.seg_mut(self.seg).ok_or_else(|| {
            FlatStateError::corrupt(format!("compaction output segment {} missing", self.seg))
        })?;
        seg.len = self.off;
        seg.live_bytes += live_added;
        seg.tomb_bytes += self.pending_tomb_bytes;
        self.pending_tomb_bytes = 0;
        Ok(())
    }

    /// Appends one record, rolling to a new output segment when needed.
    fn put(
        &mut self,
        st: &mut FlatState,
        flags: u8,
        key: &crate::Key,
        seq: u32,
        blob: &[u8],
    ) -> Result<Loc, FlatStateError> {
        let n = padded_len(blob.len());
        if self.seg == 0
            || (self.off + n as u64 > st.log.segment_bytes && self.off > SEG_HEADER_LEN)
        {
            self.flush(st)?;
            self.seg = st.log.create_segment(self.clean_seq)?;
            self.off = SEG_HEADER_LEN;
            self.buf_start = SEG_HEADER_LEN;
        }
        encode_record(&mut self.buf, flags, key, seq, blob);
        let loc = Loc::new(self.seg, self.off, n);
        self.off += n as u64;
        Ok(loc)
    }
}

/// Collects journal undo locations pointing into `source_set` that must be remapped.
/// Drops undo only on the first entry at `oldest`, keeping any replacement at `oldest`.
fn collect_wanted_undo(
    entries: &[crate::journal::Entry],
    oldest: u32,
    source_set: &HashSet<u32>,
    pending_remap: &HashMap<Loc, Loc>,
) -> HashSet<Loc> {
    let mut wanted = HashSet::new();
    let mut saw_oldest = false;
    for e in entries {
        if e.kind == crate::journal::KIND_BULK_START || e.seq < oldest {
            continue;
        }
        if e.seq == oldest && !saw_oldest {
            saw_oldest = true;
            continue;
        }
        wanted.extend(
            e.undo
                .iter()
                .filter(|(_, loc)| !loc.is_none())
                .map(|(_, loc)| pending_remap.get(loc).copied().unwrap_or(*loc))
                .filter(|loc| source_set.contains(&loc.seg())),
        );
    }
    wanted
}

impl FlatState {
    /// Reclaims disk space: rewrites segments that are at least 25% dead (see
    /// [`CompactOptions`]), then writes a checkpoint. Never removes a record
    /// that a retained ledger or a retained journal undo pointer still needs.
    pub fn compact(&mut self) -> Result<CompactStats, FlatStateError> {
        self.compact_with(CompactOptions::default())
    }

    /// [`FlatState::compact`] with explicit options.
    pub fn compact_with(&mut self, opts: CompactOptions) -> Result<CompactStats, FlatStateError> {
        let before = self.log.total_bytes();
        let mut stats = CompactStats {
            log_bytes_before: before,
            log_bytes_after: before,
            ..CompactStats::default()
        };
        let Some(oldest) = self.versions.front().map(|v| v.seq) else {
            return Ok(stats);
        };
        // Seal the active segment: appends after this pass start a fresh one.
        let sealed = std::mem::replace(&mut self.log.active, 0);

        let total = self.log.total_bytes();
        let tomb_pressure = self.log.tomb_bytes() > total / 10;
        let skip_active = !opts.include_active_segment && !opts.force_all && !tomb_pressure;
        let mut sources: Vec<u32> = Vec::new();
        let mut reclaimable_dead: u64 = 0;
        for seg in self.log.iter() {
            if skip_active && seg.id == sealed {
                continue;
            }
            stats.segments_examined += 1;
            let payload = seg.len - SEG_HEADER_LEN;
            let dead = payload.saturating_sub(seg.live_bytes + seg.tomb_bytes);
            if payload == 0
                || opts.force_all
                || tomb_pressure
                || dead as f64 >= opts.min_dead_ratio * payload as f64
            {
                sources.push(seg.id);
                reclaimable_dead = reclaimable_dead.saturating_add(dead);
            }
        }
        if sources.is_empty()
            || (!opts.force_all && !tomb_pressure && reclaimable_dead < opts.min_reclaim_bytes)
        {
            // Nothing worth rewriting: keep appending to the segment that was active.
            self.log.active = sealed;
            return Ok(stats);
        }
        if !sources.contains(&sealed) {
            self.log.active = sealed;
        }
        let source_set: HashSet<u32> = sources.iter().copied().collect();

        // Tombstones strictly below this ledger shadow nothing that stays on disk.
        let drop_tombstones_upto = self
            .log
            .iter()
            .filter(|s| !source_set.contains(&s.id))
            .map(|s| s.clean_seq)
            .min()
            .unwrap_or(u32::MAX)
            .min(oldest);

        // Every live leaf that points into a source segment, in log order.
        let mut live: Vec<(Loc, u32)> = Vec::new();
        {
            let arena = &self.arena;
            arena.for_each_leaf(|l| {
                let loc = arena.leaf_loc(l);
                if source_set.contains(&loc.seg()) {
                    live.push((loc, l));
                }
            });
        }
        live.sort_unstable();

        // Journal undo pointers into the sources must follow their records.
        let wanted = collect_wanted_undo(
            &self.journal.read_all()?,
            oldest,
            &source_set,
            &self.pending_undo_remap,
        );
        let mut remap: HashMap<Loc, Loc> = HashMap::with_capacity(wanted.len());

        let mut out = Output {
            clean_seq: oldest,
            seg: 0,
            off: 0,
            buf_start: 0,
            buf: Vec::with_capacity(OUT_BUF + (1 << 16)),
            pending: Vec::new(),
            pending_tomb_bytes: 0,
        };
        let mut cursor = 0usize;
        for &id in &sources {
            let (file, len) = {
                let seg = self.log.seg(id).ok_or_else(|| {
                    FlatStateError::corrupt(format!("compaction source segment {id} missing"))
                })?;
                (seg.file().try_clone()?, seg.len)
            };
            let end = scan_records(&file, SEG_HEADER_LEN, len, |off, r| {
                if r.is_tombstone() {
                    if r.seq < drop_tombstones_upto {
                        stats.tombstones_dropped += 1;
                    } else {
                        out.put(self, r.flags, &r.key, r.seq, r.blob)?;
                        out.pending_tomb_bytes += r.padded_len as u64;
                        stats.tombstones_kept += 1;
                    }
                } else if cursor < live.len()
                    && live[cursor].0.seg() == id
                    && live[cursor].0.off() == off
                {
                    let old = live[cursor].0;
                    let new = out.put(self, r.flags, &r.key, r.seq, r.blob)?;
                    while cursor < live.len() && live[cursor].0 == old {
                        out.pending.push((live[cursor].1, new, r.padded_len as u64));
                        cursor += 1;
                    }
                    if wanted.contains(&old) {
                        remap.insert(old, new);
                    }
                    stats.records_moved += 1;
                    stats.bytes_moved += r.padded_len as u64;
                }
                if out.buf.len() >= OUT_BUF {
                    out.flush(self)?;
                }
                Ok(())
            })?;
            let missed = cursor < live.len() && live[cursor].0.seg() == id;
            if end != ScanEnd::Clean || missed {
                // Whatever was copied so far is consistent; the damaged segment stays.
                out.flush(self)?;
                // Even a dead record can break journal replay from an older checkpoint.
                // Check the live records the scan missed before saving the current state.
                let live_tail_ok = live[cursor..]
                    .iter()
                    .take_while(|(loc, _)| loc.seg() == id)
                    .all(|&(loc, leaf)| {
                        self.log.read(loc).is_ok_and(|r| {
                            let hash = compute_leaf_hash(SHAMapKind::State, &r.key, r.blob());
                            !r.is_tombstone() && hash == self.arena.leaf_hash(leaf)
                        })
                    });
                if live_tail_ok {
                    self.checkpoint_with(Some(&remap), false, None)?;
                }
                self.refresh_lookup_snapshot();
                return Err(FlatStateError::corrupt(format!(
                    "segment {id} could not be read in full during compaction"
                )));
            }
        }
        out.flush(self)?;
        if self.durable() {
            self.log.sync_dirty()?;
        }

        // New layout first (checkpoint without the sources), then forget and arm deferred
        // unlink on the old segment handles so active StateSnapshot readers finish safely.
        self.checkpoint_with(Some(&remap), true, Some(&source_set))?;
        self.compaction_gen = self.compaction_gen.wrapping_add(1);
        let dir = self.cfg.dir.clone();
        for &id in &sources {
            if let Some(handle) = self.log.forget_segment(id) {
                handle.mark_unlink_on_drop();
                drop(handle);
            }
        }
        self.refresh_lookup_snapshot();
        if self.durable() {
            crate::journal::sync_dir(&dir)?;
        }
        stats.segments_compacted = sources.len() as u32;
        stats.log_bytes_after = self.log.total_bytes();
        stats.bytes_reclaimed = before.saturating_sub(stats.log_bytes_after);
        Ok(stats)
    }

    /// Begins a two-phase background-safe compaction pass.
    ///
    /// Seals the active segment and captures an immutable work plan ([`CompactionJob`])
    /// holding `Arc<SegmentHandle>` references to the source segments and pre-reserved
    /// output segment IDs. The returned job owns no reference to `FlatState` and can run
    /// [`CompactionJob::execute`] completely off-lock on a background thread while
    /// concurrent reads and subsequent `apply_ledger` commits proceed.
    pub fn begin_compaction(
        &mut self,
        opts: CompactOptions,
    ) -> Result<Option<CompactionJob>, FlatStateError> {
        if self.compaction_commit_in_flight.load(Ordering::Acquire) {
            return Err(FlatStateError::invalid(
                "compaction commit is already in flight",
            ));
        }
        let Some(oldest) = self.versions.front().map(|v| v.seq) else {
            return Ok(None);
        };
        let log_bytes_before = self.log.total_bytes();
        let sealed = std::mem::replace(&mut self.log.active, 0);

        let tomb_pressure = self.log.tomb_bytes() > log_bytes_before / 10;
        let skip_active = !opts.include_active_segment && !opts.force_all && !tomb_pressure;
        let mut sources: Vec<(u32, Arc<SegmentHandle>, u64)> = Vec::new();
        let mut segments_examined = 0u32;
        let mut reclaimable_dead: u64 = 0;
        for seg in self.log.iter() {
            if skip_active && seg.id == sealed {
                continue;
            }
            segments_examined += 1;
            let payload = seg.len - SEG_HEADER_LEN;
            let dead = payload.saturating_sub(seg.live_bytes + seg.tomb_bytes);
            if payload == 0
                || opts.force_all
                || tomb_pressure
                || dead as f64 >= opts.min_dead_ratio * payload as f64
            {
                sources.push((seg.id, Arc::clone(&seg.handle), seg.len));
                reclaimable_dead = reclaimable_dead.saturating_add(dead);
            }
        }
        if sources.is_empty()
            || (!opts.force_all && !tomb_pressure && reclaimable_dead < opts.min_reclaim_bytes)
        {
            self.log.active = sealed;
            return Ok(None);
        }
        if !sources.iter().any(|(id, _, _)| *id == sealed) {
            self.log.active = sealed;
        }
        let source_set: HashSet<u32> = sources.iter().map(|(id, _, _)| *id).collect();
        let drop_tombstones_upto = self
            .log
            .iter()
            .filter(|s| !source_set.contains(&s.id))
            .map(|s| s.clean_seq)
            .min()
            .unwrap_or(u32::MAX)
            .min(oldest);

        // Capture an O(chunks) CoW arena snapshot + compact leaf free bitmap so the
        // full-arena leaf scan and sort run completely off-lock in `CompactionJob::execute`.
        let arena = self.arena.snapshot();
        let leaf_free_bits = self.arena.leaves.free_bits_clone();

        // Reserve enough contiguous segment IDs so background output never collides with
        // concurrent `apply_ledger` segment rolls.
        let total_source_bytes: u64 = sources.iter().map(|(_, _, len)| *len).sum();
        let reserve_count = total_source_bytes
            .div_ceil(self.log.segment_bytes)
            .max(sources.len() as u64)
            .saturating_add(2)
            .min(u64::from(u32::MAX)) as u32;
        let first_out_id = self.log.reserve_segment_ids(reserve_count)?;

        Ok(Some(CompactionJob {
            generation: self.compaction_gen,
            dir: self.cfg.dir.clone(),
            segment_bytes: self.log.segment_bytes,
            durable: self.durable(),
            clean_seq: oldest,
            drop_tombstones_upto,
            first_out_id,
            max_out_ids: reserve_count,
            segments_examined,
            log_bytes_before,
            sources,
            arena,
            leaf_free_bits,
        }))
    }

    /// Phase 1 of background compaction commit (in-RAM, under `Mutex<FlatState>`).
    ///
    /// Verifies the compaction generation, attaches the new compacted segments,
    /// repoints still-live leaves via the copy-on-write arena, builds the journal
    /// undo remap table, and snapshots the CoW arena + checkpoint metadata so
    /// [`PendingCompactionCommit::write_checkpoint_tmp`] can write and `sync_data()`
    /// `checkpoint.tmp` completely off-lock.
    pub fn prepare_compaction_commit(
        &mut self,
        mut output: CompactionOutput,
    ) -> Result<PendingCompactionCommit, FlatStateError> {
        if output.generation != self.compaction_gen {
            return Err(FlatStateError::invalid(format!(
                "stale compaction generation {} (current {})",
                output.generation, self.compaction_gen
            )));
        }
        if self.compaction_commit_in_flight.load(Ordering::Acquire) {
            return Err(FlatStateError::invalid(
                "compaction commit is already in flight",
            ));
        }
        if self.versions.is_empty() {
            return Err(FlatStateError::invalid(
                "cannot commit compaction on an empty store",
            ));
        }

        // Perform all fallible I/O before mutating `self.log` or `self.arena` so a
        // failure leaves the live store completely untouched and `CompactionOutput::drop`
        // cleans up output files.
        let source_set: HashSet<u32> = output.source_ids.iter().copied().collect();
        let oldest = self.versions.front().map(|v| v.seq).unwrap_or(0);
        let durable = self.durable();
        let journal_entries = self.journal.read_all()?;
        if durable {
            // The checkpoint must never describe data that is not on disk yet.
            self.sync()?;
        }

        // Rename staged `compact-NNNNNN.tmp` files into `objects-NNNNNN.log` only
        // once validation and sync succeed. Updating `seg.path` in place ensures
        // `CompactionOutput::drop` cleans up even if a later rename or dir sync fails.
        for seg in &mut output.new_segments {
            let final_path = segment_path(&self.cfg.dir, seg.id);
            std::fs::rename(&seg.path, &final_path)?;
            seg.path = final_path;
        }
        if durable && !output.new_segments.is_empty() {
            crate::journal::sync_dir(&self.cfg.dir)?;
        }

        // Build undo_remap from the current journal (including ledgers committed while
        // compaction ran off-lock). Any subsequent `apply_ledger` during Phase 2 will
        // see the relocated leaf locations and never emit undo pointers into `sources`.
        let checkpoint_journal_len = journal_entries.len();
        let wanted_undo = collect_wanted_undo(
            &journal_entries,
            oldest,
            &source_set,
            &self.pending_undo_remap,
        );
        let mut undo_remap: HashMap<Loc, Loc> = HashMap::with_capacity(wanted_undo.len());
        if !wanted_undo.is_empty() {
            for &(_, old_loc, new_loc, _) in &output.leaf_relocations {
                if wanted_undo.contains(&old_loc) {
                    undo_remap.insert(old_loc, new_loc);
                }
            }
        }

        let before = self.log.total_bytes();
        for seg in output.new_segments.drain(..) {
            self.log.attach_segment(Segment::new_prepared(
                seg.id,
                seg.file,
                seg.path,
                seg.len,
                seg.clean_seq,
                seg.live_bytes,
                seg.tomb_bytes,
                false,
            ));
        }

        // Atomically repoint still-live leaves; leaves evicted while compaction ran are
        // skipped and their bytes deducted from the new segment's live accounting.
        for &(leaf, old_loc, new_loc, size) in &output.leaf_relocations {
            if self.arena.is_valid_leaf_ref(leaf) && self.arena.leaf_loc(leaf) == old_loc {
                if let Some(src) = self.log.seg_mut(old_loc.seg()) {
                    src.live_bytes = src.live_bytes.saturating_sub(size);
                }
                self.arena.set_leaf_loc(leaf, new_loc);
            } else if let Some(dst) = self.log.seg_mut(new_loc.seg()) {
                dst.live_bytes = dst.live_bytes.saturating_sub(size);
            }
        }

        // Compose undo relocations into `self.pending_undo_remap` so even if Phase 2/3
        // fails or is dropped, the next journal rewrite remaps all relocated undo pointers.
        if !undo_remap.is_empty() {
            for dst in self.pending_undo_remap.values_mut() {
                if let Some(&next) = undo_remap.get(dst) {
                    *dst = next;
                }
            }
            for (old_loc, new_loc) in undo_remap {
                self.pending_undo_remap.insert(old_loc, new_loc);
            }
        }
        self.pending_ranges_stale = true;

        let checkpoint_seq = self.latest_seq();
        let checkpoint_epoch = self.commit_epoch;
        let checkpoint_root = self.root_hash();
        let meta = checkpoint::encode_meta(self, Some(&source_set));
        let arena = self.arena.snapshot();
        let dirty_free_bits = self.arena.dirty_free_bits();
        let slab_metas = self.arena.checkpoint_slab_metas();
        let checkpoint_bytes = checkpoint::serialized_size(meta.len(), &arena);

        self.compaction_commit_in_flight
            .store(true, Ordering::Release);
        Ok(PendingCompactionCommit {
            generation: output.generation,
            dir: self.cfg.dir.clone(),
            durable,
            checkpoint_seq,
            checkpoint_epoch,
            checkpoint_root,
            checkpoint_journal_len,
            checkpoint_bytes,
            meta,
            arena,
            dirty_free_bits,
            slab_metas,
            source_ids: std::mem::take(&mut output.source_ids),
            stats: output.stats,
            log_bytes_before: before,
            finalized: false,
            in_flight: Arc::clone(&self.compaction_commit_in_flight),
        })
    }

    /// Phase 3 of background compaction commit (short, under `Mutex<FlatState>`).
    ///
    /// Atomically publishes `checkpoint.tmp` -> `checkpoint.bin`, rewrites the journal
    /// with remapped undo pointers while preserving any ledgers committed during Phase 2,
    /// bumps the compaction generation, and arms deferred unlink on the retired source
    /// segment handles.
    pub fn finalize_compaction_commit(
        &mut self,
        mut pending: PendingCompactionCommit,
    ) -> Result<CompactStats, FlatStateError> {
        let dir = self.cfg.dir.clone();
        if pending.generation != self.compaction_gen {
            return Err(FlatStateError::invalid(format!(
                "stale compaction generation {} (current {})",
                pending.generation, self.compaction_gen
            )));
        }

        let durable = self.durable();
        std::fs::rename(dir.join(CHECKPOINT_TMP), dir.join(CHECKPOINT_FILE))?;
        pending.finalized = true;
        self.checkpoint_seq = Some(pending.checkpoint_seq);
        self.checkpoint_epoch = Some(pending.checkpoint_epoch);
        self.checkpoint_bytes = pending.checkpoint_bytes;
        self.since_checkpoint = self
            .commit_epoch
            .saturating_sub(pending.checkpoint_epoch)
            .min(u64::from(u32::MAX)) as u32;
        self.compaction_gen = self.compaction_gen.wrapping_add(1);

        if durable {
            crate::journal::sync_dir(&dir)?;
        }
        self.prune_journal(
            None,
            true,
            pending.checkpoint_seq,
            pending.checkpoint_root,
            Some(pending.checkpoint_journal_len),
        )?;

        for id in &pending.source_ids {
            if let Some(handle) = self.log.forget_segment(*id) {
                handle.mark_unlink_on_drop();
                drop(handle);
            }
        }
        self.refresh_lookup_snapshot();
        if durable {
            crate::journal::sync_dir(&dir)?;
        }

        let mut stats = pending.stats;
        stats.segments_compacted = pending.source_ids.len() as u32;
        stats.log_bytes_before = pending.log_bytes_before;
        stats.log_bytes_after = self.log.total_bytes();
        stats.bytes_reclaimed = pending
            .log_bytes_before
            .saturating_sub(stats.log_bytes_after);
        Ok(stats)
    }

    /// Atomically commits a completed background [`CompactionOutput`] after verifying its
    /// compaction generation.
    ///
    /// Equivalent to calling [`FlatState::prepare_compaction_commit`],
    /// [`PendingCompactionCommit::write_checkpoint_tmp`], and
    /// [`FlatState::finalize_compaction_commit`] in sequence. Callers that hold a lock
    /// around `FlatState` can invoke those three phases directly to run checkpoint I/O
    /// completely off-lock.
    pub fn commit_compaction(
        &mut self,
        output: CompactionOutput,
    ) -> Result<CompactStats, FlatStateError> {
        let pending = self.prepare_compaction_commit(output)?;
        pending.write_checkpoint_tmp()?;
        self.finalize_compaction_commit(pending)
    }
}

/// Prepared background compaction commit returned by [`FlatState::prepare_compaction_commit`].
///
/// Holds an immutable copy-on-write snapshot of the arena and pre-encoded checkpoint
/// metadata so [`PendingCompactionCommit::write_checkpoint_tmp`] can write and `sync_data()`
/// `checkpoint.tmp` completely off-lock without blocking concurrent readers or writers.
pub struct PendingCompactionCommit {
    generation: u64,
    dir: PathBuf,
    durable: bool,
    checkpoint_seq: u32,
    checkpoint_epoch: u64,
    checkpoint_root: crate::Hash,
    checkpoint_journal_len: usize,
    checkpoint_bytes: u64,
    meta: Vec<u8>,
    arena: ArenaSnapshot,
    dirty_free_bits: [Option<Vec<u64>>; 17],
    slab_metas: [crate::arena::SlabMeta; 17],
    source_ids: Vec<u32>,
    stats: CompactStats,
    log_bytes_before: u64,
    finalized: bool,
    in_flight: Arc<AtomicBool>,
}

impl PendingCompactionCommit {
    /// Phase 2 of background compaction commit (runs off-lock).
    ///
    /// Writes and `sync_data()`s `checkpoint.tmp` from the snapshotted copy-on-write arena
    /// and checkpoint metadata.
    pub fn write_checkpoint_tmp(&self) -> Result<(), FlatStateError> {
        match checkpoint::write_tmp_from_snapshot_with_free_bits(
            &self.dir,
            &self.meta,
            &self.arena,
            Some(checkpoint::DirtyFreeLists {
                bits: &self.dirty_free_bits,
                metas: &self.slab_metas,
            }),
            self.durable,
        ) {
            Ok(written) => {
                debug_assert_eq!(written, self.checkpoint_bytes);
                Ok(())
            }
            Err(err) => {
                let _ = crate::util::remove_if_exists(&self.dir.join(CHECKPOINT_TMP));
                Err(err)
            }
        }
    }
}

impl Drop for PendingCompactionCommit {
    fn drop(&mut self) {
        if !self.finalized {
            let _ = crate::util::remove_if_exists(&self.dir.join(CHECKPOINT_TMP));
        }
        self.in_flight.store(false, Ordering::Release);
    }
}

const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<PendingCompactionCommit>();
};

/// Self-contained background compaction job produced by [`FlatState::begin_compaction`].
pub struct CompactionJob {
    generation: u64,
    dir: PathBuf,
    segment_bytes: u64,
    durable: bool,
    clean_seq: u32,
    drop_tombstones_upto: u32,
    first_out_id: u32,
    max_out_ids: u32,
    segments_examined: u32,
    log_bytes_before: u64,
    sources: Vec<(u32, Arc<SegmentHandle>, u64)>,
    arena: ArenaSnapshot,
    leaf_free_bits: Vec<u64>,
}

struct PreparedSegment {
    id: u32,
    path: PathBuf,
    file: File,
    len: u64,
    clean_seq: u32,
    live_bytes: u64,
    tomb_bytes: u64,
}

/// Completed off-lock compaction output ready for [`FlatState::commit_compaction`].
pub struct CompactionOutput {
    generation: u64,
    source_ids: Vec<u32>,
    new_segments: Vec<PreparedSegment>,
    leaf_relocations: Vec<(u32, Loc, Loc, u64)>,
    stats: CompactStats,
}

impl Drop for CompactionOutput {
    fn drop(&mut self) {
        for seg in &self.new_segments {
            let _ = crate::util::remove_if_exists(&seg.path);
        }
    }
}

impl CompactionJob {
    /// Executes segment rewriting off-lock on a background thread, emitting standard
    /// crash-format `objects-NNNNNN.log` segments.
    pub fn execute(self) -> Result<CompactionOutput, FlatStateError> {
        let Self {
            generation,
            dir,
            segment_bytes,
            durable,
            clean_seq,
            drop_tombstones_upto,
            first_out_id,
            max_out_ids,
            segments_examined,
            log_bytes_before,
            sources,
            arena,
            leaf_free_bits,
        } = self;

        // Scan the immutable CoW leaf slab snapshot and sort live locations completely
        // off-lock, then drop the snapshot immediately so shared chunk refcounts release
        // before segment rewriting begins.
        let source_set: HashSet<u32> = sources.iter().map(|(id, _, _)| *id).collect();
        let mut live: Vec<(Loc, u32)> = Vec::new();
        for l in 0..arena.leaves.len() {
            let is_free = leaf_free_bits
                .get((l >> 6) as usize)
                .is_some_and(|w| (w & (1u64 << (l & 63))) != 0);
            if !is_free {
                let loc = arena.leaf_loc(l);
                if source_set.contains(&loc.seg()) {
                    live.push((loc, l));
                }
            }
        }
        live.sort_unstable();
        drop(arena);
        drop(leaf_free_bits);
        drop(source_set);

        let mut stats = CompactStats {
            segments_examined,
            log_bytes_before,
            log_bytes_after: log_bytes_before,
            ..CompactStats::default()
        };
        let mut next_out_offset = 0u32;
        let mut new_segments: Vec<PreparedSegment> = Vec::new();
        let mut buf: Vec<u8> = Vec::with_capacity(OUT_BUF + (1 << 16));
        let mut buf_start = 0u64;
        let mut leaf_relocations: Vec<(u32, Loc, Loc, u64)> = Vec::with_capacity(live.len());

        let flush_active = |new_segments: &mut Vec<PreparedSegment>,
                            buf: &mut Vec<u8>,
                            buf_start: &mut u64|
         -> Result<(), FlatStateError> {
            if let Some(seg) = new_segments.last_mut() {
                if !buf.is_empty() {
                    seg.file.write_all_at(buf, *buf_start)?;
                    *buf_start += buf.len() as u64;
                    buf.clear();
                }
            }
            Ok(())
        };

        let mut cursor = 0usize;
        let result: Result<(), FlatStateError> = (|| {
            for (id, handle, len) in &sources {
                let end = scan_records(&handle.file, SEG_HEADER_LEN, *len, |off, r| {
                    let mut append = |flags: u8,
                                      key: &crate::Key,
                                      seq: u32,
                                      blob: &[u8],
                                      is_tomb: bool|
                     -> Result<Loc, FlatStateError> {
                        let n = padded_len(blob.len());
                        let need_roll = match new_segments.last() {
                            None => true,
                            Some(cur) => {
                                cur.len + n as u64 > segment_bytes && cur.len > SEG_HEADER_LEN
                            }
                        };
                        if need_roll {
                            flush_active(&mut new_segments, &mut buf, &mut buf_start)?;
                            if next_out_offset >= max_out_ids {
                                return Err(FlatStateError::Limit(
                                    "background compaction exceeded reserved segment IDs".into(),
                                ));
                            }
                            let seg_id = first_out_id + next_out_offset;
                            next_out_offset += 1;
                            let path = compact_tmp_path(&dir, seg_id);
                            let file = OpenOptions::new()
                                .read(true)
                                .write(true)
                                .create(true)
                                .truncate(true)
                                .open(&path)?;
                            new_segments.push(PreparedSegment {
                                id: seg_id,
                                path,
                                file,
                                len: SEG_HEADER_LEN,
                                clean_seq,
                                live_bytes: 0,
                                tomb_bytes: 0,
                            });
                            let seg = new_segments.last().expect("just pushed");
                            seg.file
                                .write_all_at(&encode_segment_header(seg_id, clean_seq), 0)?;
                            buf_start = SEG_HEADER_LEN;
                        }
                        let cur = new_segments.last_mut().ok_or_else(|| {
                            FlatStateError::corrupt("compaction output segment missing")
                        })?;
                        encode_record(&mut buf, flags, key, seq, blob);
                        let loc = Loc::new(cur.id, cur.len, n);
                        cur.len += n as u64;
                        if is_tomb {
                            cur.tomb_bytes += n as u64;
                        } else {
                            cur.live_bytes += n as u64;
                        }
                        if buf.len() >= OUT_BUF {
                            flush_active(&mut new_segments, &mut buf, &mut buf_start)?;
                        }
                        Ok(loc)
                    };

                    if r.is_tombstone() {
                        if r.seq < drop_tombstones_upto {
                            stats.tombstones_dropped += 1;
                        } else {
                            append(r.flags, &r.key, r.seq, r.blob, true)?;
                            stats.tombstones_kept += 1;
                        }
                    } else if cursor < live.len()
                        && live[cursor].0.seg() == *id
                        && live[cursor].0.off() == off
                    {
                        let old = live[cursor].0;
                        let new = append(r.flags, &r.key, r.seq, r.blob, false)?;
                        while cursor < live.len() && live[cursor].0 == old {
                            leaf_relocations.push((live[cursor].1, old, new, r.padded_len as u64));
                            cursor += 1;
                        }
                        stats.records_moved += 1;
                        stats.bytes_moved += r.padded_len as u64;
                    }
                    Ok(())
                })?;
                let missed = cursor < live.len() && live[cursor].0.seg() == *id;
                if end != ScanEnd::Clean || missed {
                    return Err(FlatStateError::corrupt(format!(
                        "segment {id} could not be read in full during background compaction"
                    )));
                }
            }
            flush_active(&mut new_segments, &mut buf, &mut buf_start)?;
            if durable {
                for seg in &new_segments {
                    seg.file.sync_data()?;
                }
                if !new_segments.is_empty() {
                    crate::journal::sync_dir(&dir)?;
                }
            }
            Ok(())
        })();

        if let Err(err) = result {
            for seg in new_segments {
                let _ = crate::util::remove_if_exists(&seg.path);
            }
            return Err(err);
        }

        Ok(CompactionOutput {
            generation,
            source_ids: sources.into_iter().map(|(id, _, _)| id).collect(),
            new_segments,
            leaf_relocations,
            stats,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    use super::*;
    use crate::{FlatStateConfig, Key, SyncMode};

    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(prefix: &str) -> Self {
            let n = TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "bonneville-compact-{prefix}-{}-{n}",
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

    fn key(id: u8) -> Key {
        let mut k = [0u8; 32];
        k[0] = id;
        k[31] = id.wrapping_mul(17);
        k
    }

    fn cfg(dir: &Path, retention: u32) -> FlatStateConfig {
        let mut c = FlatStateConfig::new(dir);
        c.sync = SyncMode::PerLedger;
        c.retention = retention;
        c.segment_bytes = 4096;
        c.checkpoint_every = 0;
        c
    }

    #[test]
    fn dropped_pending_compaction_preserves_undo_remap_across_recompaction() {
        let dir = TestDir::new("drop_pending_undo");
        let c = cfg(&dir.0, 4);
        let mut st = FlatState::create(c.clone()).unwrap();
        let shared = key(1);

        // Apply ledgers 1..=4 modifying a shared key across multiple segments.
        for seq in 1..=4u32 {
            let mut blob = vec![seq as u8; 3200];
            blob[0..4].copy_from_slice(&seq.to_le_bytes());
            st.apply_ledger(seq, &[], &[(shared, Some(blob))]).unwrap();
        }
        assert!(st.log.ids().len() >= 3);

        let job = st
            .begin_compaction(CompactOptions {
                force_all: true,
                ..CompactOptions::default()
            })
            .unwrap()
            .expect("compaction job");
        let output = job.execute().unwrap();
        let pending = st.prepare_compaction_commit(output).unwrap();
        // Drop without finalizing or closing FlatState.
        drop(pending);
        assert!(!dir.0.join(CHECKPOINT_TMP).exists());

        // Subsequent compaction rewrites all segments again; pending_undo_remap must compose.
        st.compact_with(CompactOptions {
            force_all: true,
            ..CompactOptions::default()
        })
        .unwrap();
        drop(st);

        std::fs::remove_file(dir.0.join(CHECKPOINT_FILE)).unwrap();
        let reopened = FlatState::open(c).unwrap();
        assert_eq!(reopened.recovery_report().restored_ledgers, 3);
        reopened.verify_all().unwrap();
    }

    #[test]
    fn dropped_compaction_output_does_not_resurrect_deleted_key() {
        let dir = TestDir::new("drop_out_delete");
        let c = cfg(&dir.0, 1);
        let mut st = FlatState::create(c.clone()).unwrap();
        let k1 = key(1);
        let k2 = key(2);

        st.apply_ledger(
            1,
            &[],
            &[(k1, Some(vec![0x11; 64])), (k2, Some(vec![0x22; 64]))],
        )
        .unwrap();

        let output = st
            .begin_compaction(CompactOptions {
                force_all: true,
                ..CompactOptions::default()
            })
            .unwrap()
            .expect("compaction job")
            .execute()
            .unwrap();
        drop(output);

        st.apply_ledger(2, &[], &[(k1, None)]).unwrap();
        st.apply_ledger(3, &[], &[(k2, Some(vec![0x33; 64]))])
            .unwrap();
        st.compact_with(CompactOptions {
            force_all: true,
            ..CompactOptions::default()
        })
        .unwrap();
        drop(st);

        std::fs::remove_file(dir.0.join(CHECKPOINT_FILE)).unwrap();
        let reopened = FlatState::open(c).unwrap();
        assert_eq!(reopened.get(&k1).unwrap(), None);
        assert_eq!(reopened.get(&k2).unwrap().as_deref(), Some(&[0x33; 64][..]));
        reopened.verify_all().unwrap();
    }

    #[test]
    fn dropped_compaction_output_with_reseed_bulk_load_reopens_to_reseeded_root() {
        let dir = TestDir::new("drop_out_reseed");
        let c = cfg(&dir.0, 2);
        let mut st = FlatState::create(c.clone()).unwrap();
        let k1 = key(1);
        let k2 = key(2);
        let k3 = key(3);

        st.apply_ledger(
            1,
            &[],
            &[(k1, Some(vec![0xAA; 64])), (k2, Some(vec![0xBB; 64]))],
        )
        .unwrap();

        let output = st
            .begin_compaction(CompactOptions {
                force_all: true,
                ..CompactOptions::default()
            })
            .unwrap()
            .expect("compaction job")
            .execute()
            .unwrap();
        drop(output);

        let reseeded_root = st
            .reseed_bulk_load(10, &[], std::iter::once((k3, vec![0xCC; 64])))
            .unwrap();
        drop(st);

        let _ = std::fs::remove_file(dir.0.join(CHECKPOINT_FILE));
        let reopened = FlatState::open(c).unwrap();
        assert_eq!(reopened.root_hash(), reseeded_root);
        assert_eq!(reopened.get(&k1).unwrap(), None);
        assert_eq!(reopened.get(&k3).unwrap().as_deref(), Some(&[0xCC; 64][..]));
        reopened.verify_all().unwrap();
    }

    #[test]
    fn begin_compaction_rejects_when_commit_in_flight() {
        let dir = TestDir::new("begin_in_flight");
        let c = cfg(&dir.0, 2);
        let mut st = FlatState::create(c).unwrap();
        st.apply_ledger(1, &[], &[(key(1), Some(vec![0x55; 128]))])
            .unwrap();

        let output = st
            .begin_compaction(CompactOptions {
                force_all: true,
                ..CompactOptions::default()
            })
            .unwrap()
            .expect("compaction job")
            .execute()
            .unwrap();
        let pending = st.prepare_compaction_commit(output).unwrap();

        let active_before = st.log.active;
        let next_id_before = st.log.next_id;
        let err = st
            .begin_compaction(CompactOptions {
                force_all: true,
                ..CompactOptions::default()
            })
            .err()
            .expect("second begin_compaction must fail while commit is in flight");
        assert!(matches!(err, FlatStateError::InvalidInput(_)));
        assert_eq!(st.log.active, active_before);
        assert_eq!(st.log.next_id, next_id_before);

        drop(pending);
    }

    #[test]
    fn failed_finalize_preserves_pending_ranges_stale_and_source_segments() {
        let dir = TestDir::new("failed_finalize_ranges_stale");
        let c = cfg(&dir.0, 4);
        let mut st = FlatState::create(c.clone()).unwrap();
        let k1 = key(1);

        for seq in 1..=3u32 {
            st.apply_ledger(seq, &[], &[(k1, Some(vec![seq as u8; 3200]))])
                .unwrap();
        }
        let output = st
            .begin_compaction(CompactOptions {
                force_all: true,
                ..CompactOptions::default()
            })
            .unwrap()
            .expect("compaction job")
            .execute()
            .unwrap();
        let source_ids = output.source_ids.clone();
        assert!(!source_ids.is_empty());

        let pending = st.prepare_compaction_commit(output).unwrap();
        assert!(st.pending_ranges_stale);
        pending.write_checkpoint_tmp().unwrap();

        // Force `prune_journal` -> `journal.rewrite` to fail by blocking `journal.tmp`.
        let blocker = dir.0.join("journal.tmp");
        std::fs::create_dir(&blocker).unwrap();
        let err = st
            .finalize_compaction_commit(pending)
            .expect_err("finalize must fail when journal rewrite fails");
        assert!(matches!(err, FlatStateError::Io(_)));
        assert!(st.pending_ranges_stale);
        for id in &source_ids {
            assert!(
                segment_path(&dir.0, *id).exists(),
                "source segment {id} must not be unlinked on failed finalization"
            );
        }

        // Remove blocker and run an ordinary checkpoint(); pending_ranges_stale must apply and clear.
        std::fs::remove_dir(&blocker).unwrap();
        st.checkpoint().unwrap();
        assert!(!st.pending_ranges_stale);
        let entries = st.journal.read_all().unwrap();
        assert!(!entries.is_empty());
        assert!(
            entries
                .iter()
                .all(|e| (e.flags & crate::journal::FLAG_RANGE_DROPPED) != 0),
            "ordinary checkpoint must apply pending_ranges_stale to journal entries"
        );
        drop(st);

        let reopened = FlatState::open(c).unwrap();
        reopened.verify_all().unwrap();
    }

    #[test]
    fn off_lock_free_list_checkpoint_matches_in_place_materialization_byte_for_byte() {
        let dir = TestDir::new("off_lock_freelist_parity");
        let mut c = cfg(&dir.0, 2);
        c.segment_bytes = 64 * 1024;
        let mut st = FlatState::create(c.clone()).unwrap();

        // Populate >1,200 leaves across multiple leaf chunks (1,024 leaves/chunk) with
        // inserts, updates, and deletes so both leaf and inner slabs have dirty out-of-band
        // free lists spanning multiple chunks.
        let mut seq = 1u32;
        let mut initial = Vec::new();
        for i in 0u32..1400 {
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&i.to_be_bytes());
            k[31] = (i & 0xff) as u8;
            initial.push((k, Some(vec![0xABu8; 96])));
        }
        st.apply_ledger(seq, &[], &initial).unwrap();
        seq += 1;

        for round in 0u32..8 {
            let mut diff = Vec::new();
            for i in (round * 140)..(round * 140 + 180) {
                let mut k = [0u8; 32];
                k[..4].copy_from_slice(&i.to_be_bytes());
                k[31] = (i & 0xff) as u8;
                if i % 3 == 0 {
                    diff.push((k, None));
                } else {
                    diff.push((k, Some(vec![(round as u8).wrapping_add(1); 112])));
                }
            }
            st.apply_ledger(seq, &[], &diff).unwrap();
            seq += 1;
        }

        // Hold a live snapshot to ensure CoW chunks are shared when capturing dirty_free_bits.
        let _live_snap = st.snapshot().unwrap();
        let meta_off_lock = crate::checkpoint::encode_meta(&st, None);
        let snap_off_lock = st.arena.snapshot();
        let dirty_bits = st.arena.dirty_free_bits();
        let slab_metas = st.arena.checkpoint_slab_metas();
        assert!(
            dirty_bits[0].is_some(),
            "test setup must produce dirty leaf free list across multiple chunks"
        );
        assert!(
            dirty_bits[1..].iter().any(Option::is_some),
            "test setup must produce dirty inner free list"
        );
        assert!(
            snap_off_lock.leaves.chunk_count() >= 2,
            "test setup must span at least 2 leaf chunks"
        );
        let off_lock_path = dir.0.join("ckpt_off_lock.tmp");
        crate::checkpoint::write_tmp_from_snapshot_with_free_bits(
            &dir.0,
            &meta_off_lock,
            &snap_off_lock,
            Some(crate::checkpoint::DirtyFreeLists {
                bits: &dirty_bits,
                metas: &slab_metas,
            }),
            false,
        )
        .unwrap();
        std::fs::rename(dir.0.join(CHECKPOINT_TMP), &off_lock_path).unwrap();
        let bytes_off_lock = std::fs::read(&off_lock_path).unwrap();

        // Now materialize in-place and write with the standard snapshot path.
        st.arena.materialize_free_lists();
        let meta_in_place = crate::checkpoint::encode_meta(&st, None);
        let snap_in_place = st.arena.snapshot();
        assert_eq!(meta_off_lock, meta_in_place);
        crate::checkpoint::write_tmp_from_snapshot(&dir.0, &meta_in_place, &snap_in_place, false)
            .unwrap();
        let bytes_in_place = std::fs::read(dir.0.join(CHECKPOINT_TMP)).unwrap();

        assert_eq!(
            bytes_off_lock, bytes_in_place,
            "off-lock free-list materialization must produce byte-for-byte identical checkpoint"
        );
    }
}
