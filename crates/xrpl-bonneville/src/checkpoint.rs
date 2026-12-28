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
use std::io::{BufWriter, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::atomic::Ordering;

use rayon::prelude::*;

use crate::arena::{Arena, ArenaSnapshot, Slab, SlabMeta, NIL};
use crate::error::FlatStateError;
use crate::journal::{sync_dir, FLAG_RANGE_DROPPED, FLAG_UNDO_DROPPED, KIND_BULK_START};
use crate::log::Loc;
use crate::store::{FlatState, Version};
use crate::util::{le_u32, le_u64, Dec, Enc};

pub(crate) const CHECKPOINT_FILE: &str = "checkpoint.bin";
pub(crate) const CHECKPOINT_TMP: &str = "checkpoint.tmp";

pub(crate) fn state_checkpoint_tmp_name(compaction_gen: u64) -> String {
    format!("checkpoint.state.{compaction_gen}.tmp")
}

pub(crate) fn is_state_checkpoint_tmp_name(name: &str) -> bool {
    name.strip_prefix("checkpoint.state.")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|gen_str| !gen_str.is_empty() && gen_str.bytes().all(|b| b.is_ascii_digit()))
}

pub(crate) fn remove_state_checkpoint_tmps(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_str()
            .is_some_and(is_state_checkpoint_tmp_name)
        {
            let _ = crate::util::remove_if_exists(&entry.path());
        }
    }
}
const MAGIC: &[u8; 8] = b"XFSCKPT1";
const END: &[u8; 8] = b"XFSCKEND";
const FORMAT: u32 = 1;
const MAX_META: u64 = 1 << 32;
/// Entries per chunk in `Arena::leaves` (`1 << LEAF_CHUNK_SHIFT`).
const LEAF_CHUNK_ENTRIES: usize = 1 << 10;
/// Entries per chunk in `Arena::inner` (`1 << INNER_CHUNK_SHIFT`).
const INNER_CHUNK_ENTRIES: usize = 1 << 8;
/// Bit shift of the inner slab class inside a 32-bit inner node reference.
const CLASS_SHIFT: u32 = 28;
/// Target byte size of one parallel `pread` + CRC32C batch when loading a checkpoint.
const LOAD_SUB_BATCH_BYTES: usize = 1 << 20;
/// Maximum number of parallel 1 MiB sub-batches kept in RAM at once while streaming into slabs.
const LOAD_SUPER_BATCH_SUBS: usize = 32;
/// Number of inner node indices checked per parallel validation task.
const VALIDATE_BLOCK: u32 = 4096;
/// Buffer size for writing `checkpoint.bin`.
const WRITE_BUF_BYTES: usize = 4 << 20;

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

pub(crate) fn encode_meta(st: &FlatState, exclude_segs: Option<&HashSet<u32>>) -> Vec<u8> {
    let mut e = Enc::default();
    e.u32(FORMAT);
    e.u32(st.latest_seq());
    let mut slab = |m: SlabMeta| {
        e.u32(m.entry);
        e.u32(m.len);
        e.u32(m.free_head);
        e.u32(m.free_count);
    };
    slab(st.arena.leaves.checkpoint_meta());
    for s in &st.arena.inner {
        slab(s.checkpoint_meta());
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
    Ok(read_checkpoint_file(&file, file_bytes))
}

#[derive(Clone, Copy)]
struct SubBatch {
    file_off: u64,
    start_chunk: usize,
    end_chunk: usize,
    total_bytes: usize,
}

#[inline]
fn used_chunk_bytes(chunk_idx: usize, slab_len: u32, per: usize, entry: usize) -> usize {
    let before = chunk_idx * per;
    (slab_len as usize).saturating_sub(before).min(per) * entry
}

/// Streams verified chunks of one slab from `file`, loading up to
/// [`LOAD_SUPER_BATCH_SUBS`] sub-batches in parallel via `pread` + CRC32C.
struct ParallelSlabReader<'a> {
    file: &'a File,
    slab_len: u32,
    per: usize,
    entry: usize,
    batches: Vec<SubBatch>,
    next_batch: usize,
    buffers: Vec<Vec<u8>>,
    buf_idx: usize,
    pos: usize,
}

impl<'a> ParallelSlabReader<'a> {
    fn new(file: &'a File, slab_start: u64, slab_len: u32, per: usize, entry: usize) -> Self {
        let n_chunks = (slab_len as usize).div_ceil(per);
        let mut batches = Vec::new();
        let mut off = slab_start;
        let mut start = 0usize;
        let mut acc = 0usize;
        let mut batch_off = off;
        for i in 0..n_chunks {
            let chunk_total = used_chunk_bytes(i, slab_len, per, entry) + 4;
            if acc > 0 && acc + chunk_total > LOAD_SUB_BATCH_BYTES {
                batches.push(SubBatch {
                    file_off: batch_off,
                    start_chunk: start,
                    end_chunk: i,
                    total_bytes: acc,
                });
                start = i;
                batch_off = off;
                acc = 0;
            }
            acc += chunk_total;
            off += chunk_total as u64;
        }
        if start < n_chunks {
            batches.push(SubBatch {
                file_off: batch_off,
                start_chunk: start,
                end_chunk: n_chunks,
                total_bytes: acc,
            });
        }
        Self {
            file,
            slab_len,
            per,
            entry,
            batches,
            next_batch: 0,
            buffers: Vec::new(),
            buf_idx: 0,
            pos: 0,
        }
    }

    fn refill(&mut self) -> Result<(), ()> {
        let end = (self.next_batch + LOAD_SUPER_BATCH_SUBS).min(self.batches.len());
        let slice = &self.batches[self.next_batch..end];
        let file = self.file;
        let slab_len = self.slab_len;
        let per = self.per;
        let entry = self.entry;
        let load_one = |b: &SubBatch| -> Result<Vec<u8>, ()> {
            let mut buf = vec![0u8; b.total_bytes];
            file.read_exact_at(&mut buf, b.file_off).map_err(|_| ())?;
            let mut pos = 0usize;
            for c in b.start_chunk..b.end_chunk {
                let used = used_chunk_bytes(c, slab_len, per, entry);
                if crc32c::crc32c(&buf[pos..pos + used]) != le_u32(&buf[pos + used..pos + used + 4])
                {
                    return Err(());
                }
                pos += used + 4;
            }
            Ok(buf)
        };
        let buffers = if slice.len() > 1 {
            slice
                .par_iter()
                .map(load_one)
                .collect::<Result<Vec<_>, ()>>()?
        } else {
            slice.iter().map(load_one).collect::<Result<Vec<_>, ()>>()?
        };
        self.next_batch = end;
        self.buffers = buffers;
        self.buf_idx = 0;
        self.pos = 0;
        Ok(())
    }

    fn fill_chunk(&mut self, dst: &mut [u8]) -> Result<(), ()> {
        if self.buf_idx >= self.buffers.len() {
            self.refill()?;
        }
        let buf = &self.buffers[self.buf_idx];
        let end = self.pos + dst.len();
        if end + 4 > buf.len() {
            return Err(());
        }
        dst.copy_from_slice(&buf[self.pos..end]);
        self.pos = end + 4;
        if self.pos == buf.len() {
            self.buf_idx += 1;
            self.pos = 0;
        }
        Ok(())
    }
}

/// Parallel version of [`Arena::validate_restored`] across all slabs and inner node blocks.
fn validate_restored_par(arena: &Arena) -> bool {
    let all_slabs: [&Slab; 17] = [
        &arena.leaves,
        &arena.inner[0],
        &arena.inner[1],
        &arena.inner[2],
        &arena.inner[3],
        &arena.inner[4],
        &arena.inner[5],
        &arena.inner[6],
        &arena.inner[7],
        &arena.inner[8],
        &arena.inner[9],
        &arena.inner[10],
        &arena.inner[11],
        &arena.inner[12],
        &arena.inner[13],
        &arena.inner[14],
        &arena.inner[15],
    ];
    if !all_slabs.par_iter().all(|s| s.validate_free_list()) {
        return false;
    }
    let mut blocks: Vec<(usize, u32, u32)> = Vec::new();
    for (class, slab) in arena.inner.iter().enumerate() {
        let len = slab.len();
        let mut start = 0u32;
        while start < len {
            let end = start.saturating_add(VALIDATE_BLOCK).min(len);
            blocks.push((class, start, end));
            start = end;
        }
    }
    blocks.into_par_iter().all(|(class, start, end)| {
        let slab = &arena.inner[class];
        let expected_children = (class + 1) as u32;
        let class_bits = (class as u32) << CLASS_SHIFT;
        for idx in start..end {
            if slab.is_free(idx) {
                continue;
            }
            let view = arena.inner(class_bits | idx);
            let mask = view.mask();
            let leaf_mask = view.leaf_mask();
            if mask.count_ones() != expected_children || (leaf_mask & !mask) != 0 {
                return false;
            }
            let mut bits = mask;
            let mut i = 0usize;
            while bits != 0 {
                let b = bits.trailing_zeros();
                let bit = 1u16 << b;
                let c = view.child(i);
                i += 1;
                if leaf_mask & bit != 0 {
                    if !arena.is_valid_leaf_ref(c) {
                        return false;
                    }
                } else if !arena.is_valid_inner_ref(c) {
                    return false;
                }
                bits &= bits - 1;
            }
        }
        true
    })
}

/// Verifies version sequence monotonicity, global uniqueness of garbage lists
/// across all retained versions, and that every version's inner-node graph is
/// acyclic with max depth <= 64 (so `find_leaf`/`succ`/`verify_inner` cannot
/// loop or overflow their 64-nibble depth bounds).
fn validate_version_trees(arena: &Arena, versions: &VecDeque<Version>) -> bool {
    const IDX_MASK: u32 = (1u32 << CLASS_SHIFT) - 1;
    const MAX_DEPTH: usize = 64;

    let mut prev_seq = 0u32;
    let mut seen_garbage_inner: HashSet<u32> = HashSet::new();
    let mut seen_garbage_leaf: HashSet<u32> = HashSet::new();
    for v in versions {
        if v.seq == 0 || v.seq < prev_seq {
            return false;
        }
        prev_seq = v.seq;
        for &n in &v.garbage_inner {
            if !seen_garbage_inner.insert(n) {
                return false;
            }
        }
        for &l in &v.garbage_leaf {
            if !seen_garbage_leaf.insert(l) {
                return false;
            }
        }
    }

    // Per inner node state: 0 = unvisited, 1 = on DFS stack (cycle), 2..=65 = done with height = state - 1.
    let mut state: [Vec<u8>; 16] =
        std::array::from_fn(|class| vec![0u8; arena.inner[class].len() as usize]);
    struct Frame {
        node: u32,
        mask: u16,
        leaf_mask: u16,
        child_pos: u8,
        max_child_h: u8,
    }
    let mut stack: Vec<Frame> = Vec::with_capacity(MAX_DEPTH);

    for v in versions {
        if v.root == NIL {
            continue;
        }
        let rc = (v.root >> CLASS_SHIFT) as usize;
        let ri = (v.root & IDX_MASK) as usize;
        if state[rc][ri] >= 2 {
            continue;
        }
        let root_view = arena.inner(v.root);
        state[rc][ri] = 1;
        stack.push(Frame {
            node: v.root,
            mask: root_view.mask(),
            leaf_mask: root_view.leaf_mask(),
            child_pos: 0,
            max_child_h: 0,
        });

        while !stack.is_empty() {
            let depth_after_top = stack.len();
            let mut pushed: Option<Frame> = None;
            {
                let Some(top) = stack.last_mut() else {
                    break;
                };
                let view = arena.inner(top.node);
                while top.mask != 0 {
                    let b = top.mask.trailing_zeros();
                    let bit = 1u16 << b;
                    top.mask &= top.mask - 1;
                    let pos = top.child_pos as usize;
                    top.child_pos += 1;
                    if top.leaf_mask & bit != 0 {
                        continue;
                    }
                    let child = view.child(pos);
                    let cc = (child >> CLASS_SHIFT) as usize;
                    let ci = (child & IDX_MASK) as usize;
                    let st = state[cc][ci];
                    if st == 1 {
                        return false;
                    }
                    if st >= 2 {
                        let ch = st - 1;
                        if depth_after_top + usize::from(ch) > MAX_DEPTH {
                            return false;
                        }
                        top.max_child_h = top.max_child_h.max(ch);
                    } else {
                        if depth_after_top >= MAX_DEPTH {
                            return false;
                        }
                        state[cc][ci] = 1;
                        let cview = arena.inner(child);
                        pushed = Some(Frame {
                            node: child,
                            mask: cview.mask(),
                            leaf_mask: cview.leaf_mask(),
                            child_pos: 0,
                            max_child_h: 0,
                        });
                        break;
                    }
                }
            }
            if let Some(frame) = pushed {
                stack.push(frame);
                continue;
            }
            let Some(done) = stack.pop() else {
                break;
            };
            let h = done.max_child_h + 1;
            if usize::from(h) > MAX_DEPTH {
                return false;
            }
            let dc = (done.node >> CLASS_SHIFT) as usize;
            let di = (done.node & IDX_MASK) as usize;
            state[dc][di] = h + 1;
            let parent_depth_after = stack.len();
            if let Some(parent) = stack.last_mut() {
                if parent_depth_after + usize::from(h) > MAX_DEPTH {
                    return false;
                }
                parent.max_child_h = parent.max_child_h.max(h);
            }
        }
    }
    true
}

fn read_checkpoint_file(file: &File, file_bytes: u64) -> Option<Loaded> {
    if file_bytes < 16 + 4 + 8 {
        return None;
    }
    let mut head = [0u8; 16];
    file.read_exact_at(&mut head, 0).ok()?;
    if &head[..8] != MAGIC {
        return None;
    }
    let meta_len = le_u64(&head[8..16]);
    if meta_len > MAX_META || 16u64.checked_add(meta_len)?.checked_add(4 + 8)? > file_bytes {
        return None;
    }
    let meta_len_usize = usize::try_from(meta_len).ok()?;
    let mut meta_and_crc = vec![0u8; meta_len_usize + 4];
    file.read_exact_at(&mut meta_and_crc, 16).ok()?;
    let (meta_bytes, crc) = meta_and_crc.split_at(meta_len_usize);
    if crc32c::crc32c(meta_bytes) != le_u32(crc) {
        return None;
    }
    let meta = decode_meta(meta_bytes)?;

    let mut arena = Arena::new();
    let mut off = 16u64 + meta_len + 4;
    let mut slab_starts = [0u64; 17];
    {
        let mut slabs: Vec<&mut Slab> = Vec::with_capacity(17);
        slabs.push(&mut arena.leaves);
        slabs.extend(arena.inner.iter_mut());
        for (slab_idx, (slab, m)) in slabs.iter().zip(&meta.slabs).enumerate() {
            if m.entry != slab.meta().entry || m.len > slab.max_len() || m.free_count > m.len {
                return None;
            }
            if m.free_head != NIL && m.free_head >= m.len {
                return None;
            }
            // Guard against absurd lengths before allocating.
            if u64::from(m.len).checked_mul(u64::from(m.entry))? > file_bytes {
                return None;
            }
            slab_starts[slab_idx] = off;
            let per = if slab_idx == 0 {
                LEAF_CHUNK_ENTRIES
            } else {
                INNER_CHUNK_ENTRIES
            };
            let n_chunks = (m.len as usize).div_ceil(per);
            let entry = m.entry as usize;
            for i in 0..n_chunks {
                let used = used_chunk_bytes(i, m.len, per, entry) as u64;
                off = off.checked_add(used)?.checked_add(4)?;
            }
        }
        if off.checked_add(8)? > file_bytes {
            return None;
        }
        // Fail fast if the end marker is missing or corrupt before reading slab data.
        let mut end = [0u8; 8];
        file.read_exact_at(&mut end, off).ok()?;
        if &end != END {
            return None;
        }

        for (slab_idx, (slab, m)) in slabs.into_iter().zip(&meta.slabs).enumerate() {
            let per = if slab_idx == 0 {
                LEAF_CHUNK_ENTRIES
            } else {
                INNER_CHUNK_ENTRIES
            };
            let mut reader =
                ParallelSlabReader::new(file, slab_starts[slab_idx], m.len, per, m.entry as usize);
            slab.restore(*m, |buf| reader.fill_chunk(buf)).ok()?;
        }
    }

    if !validate_restored_par(&arena) {
        return None;
    }
    let versions_ok = meta.versions.par_iter().all(|v| {
        if v.root != NIL && !arena.is_valid_inner_ref(v.root) {
            return false;
        }
        if !v
            .garbage_inner
            .iter()
            .chain(v.created_inner.iter())
            .all(|&n| arena.is_valid_inner_ref(n))
        {
            return false;
        }
        v.garbage_leaf
            .iter()
            .chain(v.created_leaf.iter())
            .all(|&l| arena.is_valid_leaf_ref(l))
    });
    if !versions_ok || !validate_version_trees(&arena, &meta.versions) {
        return None;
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

/// Exact serialized byte length of a checkpoint built from `meta_len` and `arena`.
pub(crate) fn serialized_size(meta_len: usize, arena: &ArenaSnapshot) -> u64 {
    let mut total = 16 + meta_len as u64 + 4;
    let slabs = std::iter::once(&arena.leaves).chain(arena.inner.iter());
    for slab in slabs {
        for i in 0..slab.chunk_count() {
            total += slab.used_chunk(i).len() as u64 + 4;
        }
    }
    total + END.len() as u64
}

/// Writes and optionally `sync_data()`s `checkpoint.tmp` from a CoW [`ArenaSnapshot`]
/// and pre-encoded checkpoint metadata. Safe to run completely off-lock.
#[cfg(test)]
pub(crate) fn write_tmp_from_snapshot(
    dir: &Path,
    meta: &[u8],
    arena: &ArenaSnapshot,
    durable: bool,
) -> Result<u64, FlatStateError> {
    write_tmp_from_snapshot_to_with_free_bits(&dir.join(CHECKPOINT_TMP), meta, arena, None, durable)
}

/// Borrowed pair of dirty free-slot bitmaps and expected slab metadata captured together
/// under `FlatState`'s mutex for verified off-lock free-list materialization.
pub(crate) struct DirtyFreeLists<'a> {
    pub(crate) bits: &'a [Option<Vec<u64>>; 17],
    pub(crate) metas: &'a [SlabMeta; 17],
}

/// Writes and optionally `sync_data()`s `checkpoint.tmp` from a CoW [`ArenaSnapshot`],
/// materializing any dirty intrusive free lists off-lock into a reusable chunk scratch
/// buffer so `FlatState`'s mutex never triggers CoW `Arc::make_mut` chunk copies.
pub(crate) fn write_tmp_from_snapshot_with_free_bits(
    dir: &Path,
    meta: &[u8],
    arena: &ArenaSnapshot,
    dirty_free_lists: Option<DirtyFreeLists<'_>>,
    durable: bool,
) -> Result<u64, FlatStateError> {
    write_tmp_from_snapshot_to_with_free_bits(
        &dir.join(CHECKPOINT_TMP),
        meta,
        arena,
        dirty_free_lists,
        durable,
    )
}

fn write_tmp_from_snapshot_to_with_free_bits(
    tmp: &Path,
    meta: &[u8],
    arena: &ArenaSnapshot,
    dirty_free_lists: Option<DirtyFreeLists<'_>>,
    durable: bool,
) -> Result<u64, FlatStateError> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(tmp)?;
    let mut w = BufWriter::with_capacity(WRITE_BUF_BYTES, file);
    let slabs = [
        &arena.leaves,
        &arena.inner[0],
        &arena.inner[1],
        &arena.inner[2],
        &arena.inner[3],
        &arena.inner[4],
        &arena.inner[5],
        &arena.inner[6],
        &arena.inner[7],
        &arena.inner[8],
        &arena.inner[9],
        &arena.inner[10],
        &arena.inner[11],
        &arena.inner[12],
        &arena.inner[13],
        &arena.inner[14],
        &arena.inner[15],
    ];
    let has_dirty = dirty_free_lists
        .as_ref()
        .is_some_and(|d| d.bits.iter().any(Option::is_some));
    w.write_all(MAGIC)?;
    w.write_all(&(meta.len() as u64).to_le_bytes())?;
    w.write_all(meta)?;
    w.write_all(&crc32c::crc32c(meta).to_le_bytes())?;
    let mut total = 16 + meta.len() as u64 + 4;
    if !has_dirty {
        // Precompute all chunk CRC32C checksums in parallel across all cores.
        let chunk_crcs: Vec<Vec<u32>> = slabs
            .par_iter()
            .map(|slab| {
                (0..slab.chunk_count())
                    .into_par_iter()
                    .map(|i| crc32c::crc32c(slab.used_chunk(i)))
                    .collect()
            })
            .collect();
        for (slab, crcs) in slabs.iter().zip(&chunk_crcs) {
            for (i, &crc) in crcs.iter().enumerate() {
                let chunk = slab.used_chunk(i);
                w.write_all(chunk)?;
                w.write_all(&crc.to_le_bytes())?;
                total += chunk.len() as u64 + 4;
            }
        }
    } else {
        let DirtyFreeLists {
            bits: dirty,
            metas: expected_metas,
        } = dirty_free_lists.expect("has_dirty implies Some");
        let mut scratch: Vec<u8> = Vec::new();
        for (slab_idx, slab) in slabs.iter().enumerate() {
            let entry_size = slab.entry();
            let chunk_entries = slab.chunk_entries();
            let entry_mask = chunk_entries - 1;
            if let Some(bits) = dirty[slab_idx].as_deref() {
                debug_assert!(slab.shift() >= 6, "chunk size must be a multiple of 64");
                let slab_len = slab.len();
                let shift = slab.shift();
                let mut head = crate::arena::NIL;
                let mut patched_count = 0u32;
                for i in 0..slab.chunk_count() {
                    let chunk = slab.used_chunk(i);
                    let chunk_start = (i as u32) << shift;
                    let chunk_end = chunk_start
                        .saturating_add(chunk_entries as u32)
                        .min(slab_len);
                    let first_word = (chunk_start >> 6) as usize;
                    let end_word = (chunk_end as usize).div_ceil(64).min(bits.len());
                    let has_free = first_word < end_word
                        && bits[first_word..end_word].iter().any(|&word| word != 0);
                    if has_free {
                        scratch.clear();
                        scratch.extend_from_slice(chunk);
                        for (rel_w, &word_val) in bits[first_word..end_word].iter().enumerate() {
                            let word_idx = first_word + rel_w;
                            let mut mask = word_val;
                            while mask != 0 {
                                let bit = mask.trailing_zeros();
                                mask &= mask - 1;
                                let idx = (word_idx as u32).saturating_mul(64).saturating_add(bit);
                                if idx >= slab_len {
                                    return Err(FlatStateError::corrupt(
                                        "free bit beyond slab length during checkpoint write",
                                    ));
                                }
                                let off = (idx as usize & entry_mask) * entry_size;
                                scratch[off..off + 4].copy_from_slice(&head.to_le_bytes());
                                scratch[off + crate::arena::MARK_OFF
                                    ..off + crate::arena::MARK_OFF + 4]
                                    .fill(0);
                                head = idx;
                                patched_count = patched_count.saturating_add(1);
                            }
                        }
                        let crc = crc32c::crc32c(&scratch);
                        w.write_all(&scratch)?;
                        w.write_all(&crc.to_le_bytes())?;
                        total += scratch.len() as u64 + 4;
                    } else {
                        let crc = crc32c::crc32c(chunk);
                        w.write_all(chunk)?;
                        w.write_all(&crc.to_le_bytes())?;
                        total += chunk.len() as u64 + 4;
                    }
                }
                let valid_words = (slab_len as usize).div_ceil(64);
                if bits
                    .get(valid_words..)
                    .is_some_and(|tail| tail.iter().any(|&word| word != 0))
                {
                    return Err(FlatStateError::corrupt(
                        "trailing free bit beyond slab length during checkpoint write",
                    ));
                }
                let expected = expected_metas[slab_idx];
                if patched_count != expected.free_count || head != expected.free_head {
                    return Err(FlatStateError::corrupt(format!(
                        "free-list metadata/bitmap mismatch on slab {slab_idx}: patched={patched_count} expected={} head={head} expected_head={}",
                        expected.free_count, expected.free_head
                    )));
                }
            } else {
                for i in 0..slab.chunk_count() {
                    let chunk = slab.used_chunk(i);
                    let crc = crc32c::crc32c(chunk);
                    w.write_all(chunk)?;
                    w.write_all(&crc.to_le_bytes())?;
                    total += chunk.len() as u64 + 4;
                }
            }
        }
    }
    w.write_all(END)?;
    total += END.len() as u64;
    let file = w
        .into_inner()
        .map_err(|e| FlatStateError::Io(e.into_error()))?;
    if durable {
        file.sync_data()?;
    }
    Ok(total)
}

impl FlatState {
    /// Cleanly shuts down the store by writing a checkpoint at the latest
    /// committed ledger (if any) and flushing all data to disk, so the next
    /// [`FlatState::open`] loads the checkpoint directly with zero journal
    /// replay.
    ///
    /// Dropping `FlatState` without calling `close` remains crash-safe; `open`
    /// will replay any ledgers after the last checkpoint or rebuild from the
    /// object log.
    pub fn close(mut self) -> Result<(), FlatStateError> {
        if !self.versions.is_empty() && self.checkpoint_epoch != Some(self.commit_epoch) {
            self.checkpoint()?;
        } else if self.durable() {
            self.sync()?;
        }
        Ok(())
    }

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
        if self.compaction_commit_in_flight.load(Ordering::Acquire) {
            return Err(FlatStateError::invalid(
                "cannot write checkpoint while a background compaction commit is in flight",
            ));
        }
        let durable = self.durable();
        if durable {
            // The checkpoint must never describe data that is not on disk yet.
            self.sync()?;
        }
        let dir = self.cfg.dir.clone();
        let meta = encode_meta(self, exclude_segs);
        let snap = self.arena.snapshot();
        let dirty_free_bits = self.arena.dirty_free_bits();
        let slab_metas = self.arena.checkpoint_slab_metas();
        let tmp_path = dir.join(state_checkpoint_tmp_name(self.compaction_gen));
        let total = match write_tmp_from_snapshot_to_with_free_bits(
            &tmp_path,
            &meta,
            &snap,
            Some(DirtyFreeLists {
                bits: &dirty_free_bits,
                metas: &slab_metas,
            }),
            durable,
        ) {
            Ok(total) => total,
            Err(err) => {
                let _ = crate::util::remove_if_exists(&tmp_path);
                return Err(err);
            }
        };
        if let Err(err) = std::fs::rename(&tmp_path, dir.join(CHECKPOINT_FILE)) {
            let _ = crate::util::remove_if_exists(&tmp_path);
            return Err(err.into());
        }
        if durable {
            sync_dir(&dir)?;
        }
        let ckpt_seq = self.latest_seq();
        let ckpt_root = self.root_hash();
        self.checkpoint_seq = Some(ckpt_seq);
        self.checkpoint_epoch = Some(self.commit_epoch);
        self.checkpoint_bytes = total;
        self.since_checkpoint = 0;
        self.prune_journal(remap, ranges_stale, ckpt_seq, ckpt_root, None)
    }

    /// Rewrites the journal keeping only entries inside the retention window
    /// (and any entries at or after `ckpt_seq` needed to replay from the
    /// checkpoint).
    ///
    /// The oldest kept entry loses its undo list: it points at the version
    /// before the window, whose records compaction is free to drop. When
    /// `ranges_stale` is set, only entries at or before `(ckpt_seq, ckpt_root)`
    /// (bounded to `ckpt_journal_len` when provided) are marked
    /// `FLAG_RANGE_DROPPED`, preserving replayable ranges for any newer ledgers
    /// committed while a background checkpoint was being written.
    pub(crate) fn prune_journal(
        &mut self,
        remap: Option<&HashMap<Loc, Loc>>,
        ranges_stale: bool,
        ckpt_seq: u32,
        ckpt_root: crate::Hash,
        ckpt_journal_len: Option<usize>,
    ) -> Result<(), FlatStateError> {
        let Some(oldest) = self.versions.front().map(|v| v.seq) else {
            return Ok(());
        };
        let keep_from = oldest.min(ckpt_seq);
        let raw_entries = self.journal.read_all()?;
        let search_limit = ckpt_journal_len
            .unwrap_or(raw_entries.len())
            .min(raw_entries.len());
        let mut entries = Vec::with_capacity(raw_entries.len());
        let mut ckpt_idx: Option<usize> = None;
        for (raw_idx, e) in raw_entries.into_iter().enumerate() {
            if e.seq >= keep_from && e.kind != KIND_BULK_START {
                let kept_idx = entries.len();
                if raw_idx < search_limit && e.seq == ckpt_seq && e.root == ckpt_root {
                    ckpt_idx = Some(kept_idx);
                }
                entries.push(e);
            }
        }
        let effective_ranges_stale = ranges_stale || self.pending_ranges_stale;
        let mut saw_oldest = false;
        for (idx, e) in entries.iter_mut().enumerate() {
            if e.seq == keep_from && !saw_oldest {
                saw_oldest = true;
                if !e.undo.is_empty() {
                    e.undo = Vec::new();
                    e.flags |= FLAG_UNDO_DROPPED;
                }
            }
            let at_or_before_ckpt = match ckpt_idx {
                Some(ci) => idx <= ci,
                None => e.seq <= ckpt_seq,
            };
            if effective_ranges_stale && at_or_before_ckpt {
                e.flags |= FLAG_RANGE_DROPPED;
            }
            if !self.pending_undo_remap.is_empty() || remap.is_some() {
                for (_, loc) in &mut e.undo {
                    if let Some(&new) = self.pending_undo_remap.get(loc) {
                        *loc = new;
                    }
                    if let Some(remap) = remap {
                        if let Some(&new) = remap.get(loc) {
                            *loc = new;
                        }
                    }
                }
            }
        }
        self.journal.rewrite(&entries, self.durable())?;
        self.pending_undo_remap.clear();
        self.pending_ranges_stale = false;
        Ok(())
    }
}
