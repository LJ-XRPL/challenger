#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod arena;
mod checkpoint;
mod compact;
mod error;
mod hashindex;
mod journal;
mod log;
mod recover;
mod store;
mod tree;
mod util;
mod verify;

use std::path::PathBuf;

pub use compact::{
    CompactOptions, CompactStats, CompactionJob, CompactionOutput, PendingCompactionCommit,
};
pub use error::FlatStateError;
pub use store::{FlatState, NodeLookupHandle, StateSnapshot};
pub use verify::VerifyReport;

/// A 32-byte ledger index (state object key).
pub type Key = [u8; 32];

/// A 32-byte SHA-512Half hash (node hash or state root).
pub type Hash = [u8; 32];

/// When committed ledgers are forced to stable storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    /// Never `fsync` on the commit path. A process crash is still safe (the
    /// kernel has the data); a power loss can lose recent ledgers. Explicit
    /// [`FlatState::sync`] still works.
    Never,
    /// `fsync` the object log and the journal before every ledger becomes visible.
    PerLedger,
    /// `fsync` once every `n` ledgers.
    EveryN(u32),
}

/// Which tree nodes [`FlatState::node_by_hash`] can find.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashIndexMode {
    /// No by-hash index; `node_by_hash` always returns `None`.
    Off,
    /// Nodes created by ledgers inside the retention window (plus the root of a
    /// bulk-loaded ledger). Small: a few bytes per recently changed node.
    Recent,
    /// Every node of every retained version, including old unchanged ones.
    /// Costs roughly 8-10 bytes of RAM per tree node (4-byte references in an
    /// open-addressing table; the hashes themselves stay in the tree).
    Full,
}

/// Store configuration.
#[derive(Debug, Clone)]
pub struct FlatStateConfig {
    /// Directory holding the object log segments, the journal and the checkpoint.
    pub dir: PathBuf,
    /// Number of most recent ledgers kept readable (`get_at`, `root_at`,
    /// `node_by_id`). At least 1.
    pub retention: u32,
    /// Durability policy for the commit path.
    pub sync: SyncMode,
    /// Target size of one object log segment in bytes (clamped to 4 KiB..4 GiB).
    pub segment_bytes: u64,
    /// By-hash index mode.
    pub hash_index: HashIndexMode,
    /// Write a tree checkpoint every this many applied ledgers (`0` = only
    /// after `bulk_load`, `compact` and explicit [`FlatState::checkpoint`] calls).
    pub checkpoint_every: u32,
    /// Total entries cached in the sharded in-RAM `RecordCache` (rounded to a multiple of 64).
    pub record_cache_capacity: usize,
}

impl FlatStateConfig {
    /// Defaults: retain 256 ledgers, `fsync` per ledger, 256 MiB segments,
    /// [`HashIndexMode::Recent`], checkpoint every 1,000 ledgers, 131,072 cached records.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            retention: 256,
            sync: SyncMode::PerLedger,
            segment_bytes: 256 << 20,
            hash_index: HashIndexMode::Recent,
            checkpoint_every: 1000,
            record_cache_capacity: 131_072,
        }
    }
}

/// Size and memory figures reported by [`FlatState::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlatStats {
    /// State objects in the latest ledger.
    pub objects: u64,
    /// Inner tree nodes of the latest ledger.
    pub inner_nodes: u64,
    /// RAM held by the node arena (all retained versions), in bytes. Counts
    /// whole allocated chunks, so it is an upper bound on what is touched.
    pub tree_ram_bytes: u64,
    /// RAM held by the by-hash index and the per-version bookkeeping lists.
    pub index_ram_bytes: u64,
    /// Bytes on disk: log segments + journal + checkpoint.
    pub disk_bytes: u64,
    /// Bytes of log records still referenced by a retained ledger.
    pub live_bytes: u64,
    /// Number of ledgers currently readable.
    pub retained_ledgers: u32,
}

/// Finer-grained counters reported by [`FlatState::detail`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlatDetail {
    /// Leaf entries allocated in the arena across all retained versions.
    pub arena_leaf_entries: u64,
    /// Inner nodes allocated in the arena across all retained versions.
    pub arena_inner_nodes: u64,
    /// Entries in the by-hash index.
    pub hash_index_entries: u64,
    /// Number of log segment files.
    pub segments: u32,
    /// Bytes in log segment files.
    pub log_bytes: u64,
    /// Bytes of tombstone records in the log.
    pub tombstone_bytes: u64,
    /// Bytes in the journal file.
    pub journal_bytes: u64,
    /// Bytes in the checkpoint file.
    pub checkpoint_bytes: u64,
    /// Ledger sequence of the newest checkpoint, if any.
    pub checkpoint_seq: Option<u32>,
}

/// What [`FlatState::open`] did to bring the store back.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoveryReport {
    /// Ledger sequence of the checkpoint that was loaded, if one was usable.
    pub checkpoint_seq: Option<u32>,
    /// Journal entries replayed on top of the checkpoint.
    pub replayed_ledgers: u32,
    /// Journal entries at the tail that were discarded because their log
    /// records were missing or torn (ledgers that never fully reached disk).
    pub discarded_ledgers: u32,
    /// `true` if no checkpoint was usable and the tree was rebuilt by scanning the log.
    pub rebuilt_from_log: bool,
    /// Older ledgers reconstructed from journal undo pointers after a log rebuild.
    pub restored_ledgers: u32,
}

/// Position of a node in the SHAMap: `depth` nibbles of `path` lead to it from
/// the root; nibbles past `depth` are zero. Same semantics as `rippled`'s
/// `SHAMapNodeID` (wire form: 32-byte path followed by one depth byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeId {
    /// Distance from the root in nibbles (`0..=64`).
    pub depth: u8,
    /// Key prefix leading to the node, zero-padded.
    pub path: [u8; 32],
}
