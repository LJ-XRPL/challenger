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

use xrpl_shamap::{compute_leaf_hash, SHAMapKind};

use crate::error::FlatStateError;
use crate::log::{
    encode_record, padded_len, scan_records, segment_path, Loc, ScanEnd, SEG_HEADER_LEN,
};
use crate::store::FlatState;

/// Bytes buffered before compaction output is written.
const OUT_BUF: usize = 8 << 20;

/// Tuning for [`FlatState::compact_with`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CompactOptions {
    /// Compact a segment when at least this fraction of its bytes is dead.
    pub min_dead_ratio: f64,
    /// Compact every segment regardless of how much of it is dead.
    pub force_all: bool,
}

impl Default for CompactOptions {
    fn default() -> Self {
        Self {
            min_dead_ratio: 0.25,
            force_all: false,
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
        let seg = st.log.seg_mut(self.seg).expect("output segment");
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
        let mut sources: Vec<u32> = Vec::new();
        for seg in self.log.iter() {
            stats.segments_examined += 1;
            let payload = seg.len - SEG_HEADER_LEN;
            let dead = payload.saturating_sub(seg.live_bytes + seg.tomb_bytes);
            if payload == 0
                || opts.force_all
                || tomb_pressure
                || dead as f64 >= opts.min_dead_ratio * payload as f64
            {
                sources.push(seg.id);
            }
        }
        if sources.is_empty() {
            // Nothing to rewrite: keep appending to the segment that was active.
            self.log.active = sealed;
            return Ok(stats);
        }
        let source_set: HashSet<u32> = sources.iter().copied().collect();

        // Tombstones at or below this ledger shadow nothing that stays on disk.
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
        let mut wanted: HashSet<Loc> = HashSet::new();
        for e in self.journal.read_all()? {
            if e.seq > oldest {
                wanted.extend(
                    e.undo
                        .iter()
                        .map(|(_, loc)| *loc)
                        .filter(|loc| !loc.is_none() && source_set.contains(&loc.seg())),
                );
            }
        }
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
                let seg = self.log.seg(id).expect("source segment");
                (seg.file.try_clone()?, seg.len)
            };
            let end = scan_records(&file, SEG_HEADER_LEN, len, |off, r| {
                if r.is_tombstone() {
                    if r.seq <= drop_tombstones_upto {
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
                    self.checkpoint_with(Some(&remap), false)?;
                }
                return Err(FlatStateError::corrupt(format!(
                    "segment {id} could not be read in full during compaction"
                )));
            }
        }
        out.flush(self)?;
        if self.durable() {
            self.log.sync_dirty()?;
        }

        // New layout first (checkpoint without the sources), then delete the old files.
        let dir = self.cfg.dir.clone();
        for &id in &sources {
            self.log.forget_segment(id);
        }
        self.checkpoint_with(Some(&remap), true)?;
        for &id in &sources {
            match std::fs::remove_file(segment_path(&dir, id)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        if self.durable() {
            crate::journal::sync_dir(&dir)?;
        }
        stats.segments_compacted = sources.len() as u32;
        stats.log_bytes_after = self.log.total_bytes();
        stats.bytes_reclaimed = before.saturating_sub(stats.log_bytes_after);
        Ok(stats)
    }
}
