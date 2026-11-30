//! Tree checkpoint: a raw dump of the node arena plus version, segment and
//! free-list metadata, so a restart does not rescan the object log.
//!
//! ```text
//! checkpoint.bin
//!   "XFSCKPT1" | meta_len u64 | meta | crc32c(meta) u32
//!   for each slab (leaves, then inner classes 1..=16), for each chunk:
//!       used chunk bytes | crc32c u32
//!   "XFSCKEND"
//! ```
//!
//! Because nodes are immutable and shared between versions, dumping the arena
//! captures every retained ledger at once: the whole retention window comes
//! back after a restart. The file is written to a temporary name and renamed
//! into place, so a crash mid-write leaves the previous checkpoint intact.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use crate::arena::{Arena, SlabMeta};
use crate::error::FlatStateError;
use crate::journal::{sync_dir, FLAG_RANGE_DROPPED, FLAG_UNDO_DROPPED, KIND_BULK_START};
use crate::log::Loc;
use crate::store::{FlatState, Version};
use crate::util::{le_u32, le_u64, Dec, Enc};

pub(crate) const CHECKPOINT_FILE: &str = "checkpoint.bin";
pub(crate) const CHECKPOINT_TMP: &str = "checkpoint.tmp";
const MAGIC: &[u8; 8] = b"XFSCKPT1";
const END: &[u8; 8] = b"XFSCKEND";
const FORMAT: u32 = 1;
const MAX_META: u64 = 1 << 32;

/// Segment bookkeeping stored in a checkpoint.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SegMeta {
    pub id: u32,
    pub len: u64,
    pub live_bytes: u64,
    pub tomb_bytes: u64,
}

/// A checkpoint read back from disk.
pub(crate) struct Loaded {
    pub arena: Arena,
    pub versions: VecDeque<Version>,
    pub segments: Vec<SegMeta>,
    pub active: u32,
    pub next_id: u32,
    pub file_bytes: u64,
}

fn encode_meta(st: &FlatState, exclude_segs: Option<&HashSet<u32>>) -> Vec<u8> {
    let mut e = Enc::default();
    e.u32(FORMAT);
    e.u32(st.latest_seq());
    let mut slab = |m: SlabMeta| {
        e.u32(m.entry);
        e.u32(m.len);
        e.u32(m.free_head);
        e.u32(m.free_count);
    };
    slab(st.arena.leaves.meta());
    for s in &st.arena.inner {
        slab(s.meta());
    }
    let active = if exclude_segs.is_some_and(|ex| ex.contains(&st.log.active)) {
        0
    } else {
        st.log.active
    };
    e.u32(active);
    e.u32(st.log.next_id);
    let segs: Vec<_> = st
        .log
        .iter()
        .filter(|s| exclude_segs.is_none_or(|ex| !ex.contains(&s.id)))
        .collect();
    e.u32(segs.len() as u32);
    for s in segs {
        e.u32(s.id);
        e.u64(s.len);
        e.u64(s.live_bytes);
        e.u64(s.tomb_bytes);
    }
    e.u32(st.versions.len() as u32);
    for v in &st.versions {
        e.u32(v.seq);
        e.u32(v.root);
        e.bytes(&v.root_hash);
        e.u64(v.objects);
        e.u64(v.inner_nodes);
        e.var_bytes(&v.header);
        e.u32s(&v.garbage_inner);
        e.u32s(&v.garbage_leaf);
        e.u32s(&v.created_inner);
        e.u32s(&v.created_leaf);
    }
    e.0
}

struct Meta {
    slabs: Vec<SlabMeta>,
    active: u32,
    next_id: u32,
    segments: Vec<SegMeta>,
    versions: VecDeque<Version>,
}

fn decode_meta(bytes: &[u8]) -> Option<Meta> {
    let mut d = Dec::new(bytes);
    if d.u32()? != FORMAT {
        return None;
    }
    let latest = d.u32()?;
    let mut slabs = Vec::with_capacity(17);
    for _ in 0..17 {
        slabs.push(SlabMeta {
            entry: d.u32()?,
            len: d.u32()?,
            free_head: d.u32()?,
            free_count: d.u32()?,
        });
    }
    let active = d.u32()?;
    let next_id = d.u32()?;
    let n_segs = d.u32()? as usize;
    let mut segments = Vec::with_capacity(n_segs.min(1 << 20));
    for _ in 0..n_segs {
        segments.push(SegMeta {
            id: d.u32()?,
            len: d.u64()?,
            live_bytes: d.u64()?,
            tomb_bytes: d.u64()?,
        });
    }
    let n_versions = d.u32()? as usize;
    let mut versions = VecDeque::with_capacity(n_versions.min(1 << 20));
    for _ in 0..n_versions {
        versions.push_back(Version {
            seq: d.u32()?,
            root: d.u32()?,
            root_hash: d.key()?,
            objects: d.u64()?,
            inner_nodes: d.u64()?,
            header: d.var_bytes()?.to_vec(),
            garbage_inner: d.u32s()?,
            garbage_leaf: d.u32s()?,
            created_inner: d.u32s()?,
            created_leaf: d.u32s()?,
        });
    }
    if !d.is_empty() || versions.back().map(|v| v.seq) != Some(latest) {
        return None;
    }
    Some(Meta {
        slabs,
        active,
        next_id,
        segments,
        versions,
    })
}

/// Reads the checkpoint in `dir`. `Ok(None)` when it is missing or fails any
/// check (magic, CRC, truncated): the caller then rebuilds from the log.
pub(crate) fn load(dir: &Path) -> Result<Option<Loaded>, FlatStateError> {
    let path = dir.join(CHECKPOINT_FILE);
    let file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let file_bytes = file.metadata()?.len();
    // Small buffer: chunk-sized reads go straight into the arena.
    let mut r = BufReader::with_capacity(64 << 10, file);
    Ok(read_checkpoint(&mut r, file_bytes))
}

fn read_checkpoint(r: &mut impl Read, file_bytes: u64) -> Option<Loaded> {
    let mut head = [0u8; 16];
    r.read_exact(&mut head).ok()?;
    if &head[..8] != MAGIC {
        return None;
    }
    let meta_len = le_u64(&head[8..16]);
    if meta_len > MAX_META || meta_len > file_bytes {
        return None;
    }
    let mut meta_bytes = vec![0u8; meta_len as usize];
    r.read_exact(&mut meta_bytes).ok()?;
    let mut crc = [0u8; 4];
    r.read_exact(&mut crc).ok()?;
    if crc32c::crc32c(&meta_bytes) != le_u32(&crc) {
        return None;
    }
    let meta = decode_meta(&meta_bytes)?;

    let mut arena = Arena::new();
    {
        let mut slabs: Vec<&mut crate::arena::Slab> = Vec::with_capacity(17);
        slabs.push(&mut arena.leaves);
        slabs.extend(arena.inner.iter_mut());
        for (slab, m) in slabs.into_iter().zip(&meta.slabs) {
            if m.entry != slab.meta().entry || m.free_count > m.len {
                return None;
            }
            if m.free_head != crate::arena::NIL && m.free_head >= m.len {
                return None;
            }
            // Guard against absurd lengths before allocating.
            if u64::from(m.len) * u64::from(m.entry) > file_bytes {
                return None;
            }
            slab.restore(*m, |buf| {
                r.read_exact(buf).map_err(|_| ())?;
                let mut crc = [0u8; 4];
                r.read_exact(&mut crc).map_err(|_| ())?;
                if crc32c::crc32c(buf) == le_u32(&crc) {
                    Ok(())
                } else {
                    Err(())
                }
            })
            .ok()?;
        }
    }
    let mut end = [0u8; 8];
    r.read_exact(&mut end).ok()?;
    if &end != END {
        return None;
    }
    if !arena.validate_restored() {
        return None;
    }
    for v in &meta.versions {
        if v.root != crate::arena::NIL && !arena.is_valid_inner_ref(v.root) {
            return None;
        }
        if !v
            .garbage_inner
            .iter()
            .chain(v.created_inner.iter())
            .all(|&n| arena.is_valid_inner_ref(n))
        {
            return None;
        }
        if !v
            .garbage_leaf
            .iter()
            .chain(v.created_leaf.iter())
            .all(|&l| arena.is_valid_leaf_ref(l))
        {
            return None;
        }
    }
    Some(Loaded {
        arena,
        versions: meta.versions,
        segments: meta.segments,
        active: meta.active,
        next_id: meta.next_id,
        file_bytes,
    })
}

impl FlatState {
    /// Writes a checkpoint of the in-RAM tree (all retained versions) at the
    /// latest committed ledger, then prunes the journal to the retention
    /// window. Runs automatically every `checkpoint_every` ledgers, after
    /// `bulk_load` and after `compact`; call it before a planned shutdown to
    /// make the next [`FlatState::open`] replay nothing.
    pub fn checkpoint(&mut self) -> Result<(), FlatStateError> {
        self.checkpoint_with(None, false, None)
    }

    /// `remap`: old -> new locations of records moved by compaction (applied to
    /// journal undo pointers). `ranges_stale`: mark journal log ranges unusable.
    /// `exclude_segs`: segment IDs omitted from checkpoint metadata (retired after
    /// the checkpoint succeeds).
    pub(crate) fn checkpoint_with(
        &mut self,
        remap: Option<&HashMap<Loc, Loc>>,
        ranges_stale: bool,
        exclude_segs: Option<&HashSet<u32>>,
    ) -> Result<(), FlatStateError> {
        if self.versions.is_empty() {
            return Ok(());
        }
        let durable = self.durable();
        if durable {
            // The checkpoint must never describe data that is not on disk yet.
            self.sync()?;
        }
        let dir = self.cfg.dir.clone();
        let tmp = dir.join(CHECKPOINT_TMP);
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        // Small buffer: chunk-sized writes go straight to the file.
        let mut w = BufWriter::with_capacity(64 << 10, file);
        let meta = encode_meta(self, exclude_segs);
        w.write_all(MAGIC)?;
        w.write_all(&(meta.len() as u64).to_le_bytes())?;
        w.write_all(&meta)?;
        w.write_all(&crc32c::crc32c(&meta).to_le_bytes())?;
        let mut total = 16 + meta.len() as u64 + 4;
        let slabs = std::iter::once(&self.arena.leaves).chain(self.arena.inner.iter());
        for slab in slabs {
            for i in 0..slab.chunk_count() {
                let chunk = slab.used_chunk(i);
                w.write_all(chunk)?;
                w.write_all(&crc32c::crc32c(chunk).to_le_bytes())?;
                total += chunk.len() as u64 + 4;
            }
        }
        w.write_all(END)?;
        total += END.len() as u64;
        let file = w
            .into_inner()
            .map_err(|e| FlatStateError::Io(e.into_error()))?;
        if durable {
            file.sync_all()?;
        }
        drop(file);
        std::fs::rename(&tmp, dir.join(CHECKPOINT_FILE))?;
        if durable {
            sync_dir(&dir)?;
        }
        self.checkpoint_seq = Some(self.latest_seq());
        self.checkpoint_bytes = total;
        self.since_checkpoint = 0;
        self.prune_journal(remap, ranges_stale)
    }

    /// Rewrites the journal keeping only entries inside the retention window.
    ///
    /// The oldest retained entry loses its undo list: it points at the version
    /// before the window, whose records compaction is free to drop.
    fn prune_journal(
        &mut self,
        remap: Option<&HashMap<Loc, Loc>>,
        ranges_stale: bool,
    ) -> Result<(), FlatStateError> {
        let Some(oldest) = self.versions.front().map(|v| v.seq) else {
            return Ok(());
        };
        let mut entries = self.journal.read_all()?;
        entries.retain(|e| e.seq >= oldest && e.kind != KIND_BULK_START);
        let mut saw_oldest = false;
        for e in &mut entries {
            if e.seq == oldest && !saw_oldest {
                saw_oldest = true;
                if !e.undo.is_empty() {
                    e.undo = Vec::new();
                    e.flags |= FLAG_UNDO_DROPPED;
                }
            }
            if ranges_stale {
                e.flags |= FLAG_RANGE_DROPPED;
            }
            if let Some(remap) = remap {
                for (_, loc) in &mut e.undo {
                    if let Some(new) = remap.get(loc) {
                        *loc = *new;
                    }
                }
            }
        }
        self.journal.rewrite(&entries, self.durable())
    }
}
