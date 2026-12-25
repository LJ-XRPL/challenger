//! Off-loop ledger fetch: one coordinator thread and a fixed pool of shard workers.
//!
//! The node loop never touches a tree. It hands a peer's reply to the
//! coordinator through a bounded queue and goes back to its sockets. The
//! coordinator is the only owner of the two root commitments of the ledger
//! being fetched. It routes each node of a reply to the worker that owns the
//! node's root branch, waits until every branch the reply touched has reported,
//! and only then tells the node loop that the reply is done.
//!
//! A worker owns the [`SyncShard`]s it was given until it seals or drops them.
//! A shard is in exactly one worker's map, so two threads cannot write one
//! branch, and no thread but the coordinator can reach a root. There is no
//! lock around a tree and no thread is spawned per reply.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::Arc;
use std::thread::JoinHandle;

use tokio::sync::mpsc as tokio_mpsc;
use tracing::{debug, warn};
use xrpl_crypto::Hash256;
use xrpl_overlay::messages::TMLedgerNode;
use xrpl_overlay::PeerId;
use xrpl_shamap::{
    select_branch, wire_leaf_key, DecodedNode, DetachedBranch, DetachedRoot, DetachedSync,
    LedgerHeader, NodeEncoding, SHAMap, SHAMapError, SHAMapKind, SHAMapNodeID, SealError,
    SealedBranch, ShardApply, ShardFrontier, SyncShard, BRANCH_FACTOR,
};

/// Node ids in one ask. 128 ids at `query_depth = 2` descends two tree levels per
/// RTT (~2,048 nodes max) while staying 4x safely under a rippled peer's 8,192-node reply cap.
pub(crate) const FETCH_BATCH: usize = 128;
/// Shard workers, whatever the core count.
const MAX_WORKERS: usize = BRANCH_FACTOR;
/// Replies and requests the node loop may have waiting for the coordinator.
pub(crate) const COMMAND_QUEUE: usize = 128;
/// Events the coordinator may have waiting for the node loop.
const EVENT_QUEUE: usize = 512;
/// Commands one worker may have waiting.
const WORKER_QUEUE: usize = 64;
/// Missing ids one shard reports after each batch.
const FRONTIER_PER_SHARD: usize = 1024;
/// Maximum cached `(depth, path, hash)` external-base probe results kept per shard
/// for the lifetime of a single acquisition, scaled by host RAM so 8 GiB machines
/// never swap while 32+ GiB hosts avoid O(N^2) `FlatState` re-probes on stale checkpoints.
fn ext_base_cache_limit_per_shard() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        let total_gib = detect_total_ram_gib();
        if total_gib <= 8 {
            131_072
        } else if total_gib <= 16 {
            262_144
        } else {
            1_048_576
        }
    })
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_memory_limit_bytes(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("max") {
        return None;
    }
    let bytes = trimmed.parse::<u64>().ok()?;
    // Ignore cgroup v1 "unlimited" sentinel values (>= 1 EiB) or zero.
    if bytes == 0 || bytes >= (1u64 << 60) {
        return None;
    }
    Some(bytes)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_v2_rel_path(proc_self_cgroup: &str) -> Option<&str> {
    proc_self_cgroup.lines().find_map(|line| {
        // Unified cgroup v2 entry format: `0::<path>`
        let rest = line.strip_prefix("0::")?;
        let trimmed = rest.trim().trim_start_matches('/');
        Some(trimmed)
    })
}

#[cfg(target_os = "linux")]
fn detect_cgroup_memory_limit_bytes() -> Option<u64> {
    let mut min_limit: Option<u64> = None;
    let mut record = |raw: &str| {
        if let Some(limit) = parse_cgroup_memory_limit_bytes(raw) {
            min_limit = Some(min_limit.map_or(limit, |cur| cur.min(limit)));
        }
    };

    // Walk nested cgroup v2 ancestors from `/proc/self/cgroup` up to `/sys/fs/cgroup`.
    if let Ok(proc_cg) = std::fs::read_to_string("/proc/self/cgroup") {
        if let Some(rel) = parse_cgroup_v2_rel_path(&proc_cg) {
            let root = std::path::Path::new("/sys/fs/cgroup");
            let mut cur = if rel.is_empty() {
                root.to_path_buf()
            } else {
                root.join(rel)
            };
            loop {
                if let Ok(raw) = std::fs::read_to_string(cur.join("memory.max")) {
                    record(&raw);
                }
                if cur == root {
                    break;
                }
                let Some(parent) = cur.parent() else {
                    break;
                };
                cur = parent.to_path_buf();
            }
        }
    }

    // Fallback to root cgroup v2 and cgroup v1 files.
    if let Ok(raw) = std::fs::read_to_string("/sys/fs/cgroup/memory.max") {
        record(&raw);
    }
    if let Ok(raw) = std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes") {
        record(&raw);
    }
    min_limit
}

pub(crate) fn detect_total_ram_gib() -> u64 {
    static CACHED_RAM_GIB: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *CACHED_RAM_GIB.get_or_init(detect_total_ram_gib_uncached)
}

fn detect_total_ram_gib_uncached() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let host_bytes = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|meminfo| {
                meminfo.lines().find_map(|line| {
                    line.strip_prefix("MemTotal:")
                        .and_then(|rest| rest.split_whitespace().next())
                        .and_then(|s| s.parse::<u64>().ok())
                        .map(|kb| kb.saturating_mul(1024))
                })
            });
        let cgroup_bytes = detect_cgroup_memory_limit_bytes();
        let effective_bytes = match (host_bytes, cgroup_bytes) {
            (Some(h), Some(c)) => Some(h.min(c)),
            (Some(h), None) => Some(h),
            (None, Some(c)) => Some(c),
            (None, None) => None,
        };
        if let Some(bytes) = effective_bytes {
            return (bytes / (1024 * 1024 * 1024)).max(1);
        }
        16
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
        {
            if let Ok(s) = std::str::from_utf8(&out.stdout) {
                if let Ok(bytes) = s.trim().parse::<u64>() {
                    return bytes / (1024 * 1024 * 1024);
                }
            }
        }
        16
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        16
    }
}

/// Reads a tree node this process already stores, by hash, as `NodeStore`-prefixed bytes.
pub(crate) type LocalSource = Arc<dyn Fn(&[u8; 32]) -> Option<Vec<u8>> + Send + Sync>;

/// Which of a ledger's two trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum MapKind {
    /// Account state tree.
    State,
    /// Transaction tree.
    Tx,
}

impl MapKind {
    const fn index(self) -> usize {
        match self {
            Self::State => 0,
            Self::Tx => 1,
        }
    }

    const fn shamap_kind(self) -> SHAMapKind {
        match self {
            Self::State => SHAMapKind::State,
            Self::Tx => SHAMapKind::TransactionWithMeta,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::State => "state",
            Self::Tx => "transaction",
        }
    }
}

/// Node ids of one tree to ask one peer for. The ids stay reserved by the
/// coordinator until a reply to this batch is fully applied.
#[derive(Debug, Clone)]
pub(crate) struct AskBatch {
    /// Coordinator's name for the batch.
    pub id: u64,
    /// Tree the ids belong to.
    pub map: MapKind,
    /// Wire node ids, at most [`FETCH_BATCH`].
    pub ids: Vec<[u8; 33]>,
}

/// Starts fetching one ledger whose header has been checked against its hash.
pub(crate) struct BeginFetch {
    /// Generation of this fetch. Unique per start.
    pub acq: u64,
    /// Ledger hash.
    pub hash: Hash256,
    /// Verified header.
    pub header: LedgerHeader,
    /// A complete local state tree to share unchanged nodes from.
    pub base: Option<SHAMap>,
    /// External state base predicate (Bonneville `FlatState::slot_hash_at`) used to
    /// prune unchanged subtrees in `O(1)` when `base` is `None`.
    pub external_base: Option<xrpl_shamap::ExternalBase>,
    /// State root node from the header reply, if it came with one.
    pub state_root: Option<Vec<u8>>,
    /// Transaction root node from the header reply, if it came with one.
    pub tx_root: Option<Vec<u8>>,
    /// Local node store lookup.
    pub local: Option<LocalSource>,
    /// Batches that may be out at once.
    pub window: usize,
}

/// One peer's node reply.
pub(crate) struct ReplyJob {
    /// Fetch the ask belonged to.
    pub acq: u64,
    /// Peer that answered.
    pub peer: PeerId,
    /// The ask this answers.
    pub request: u32,
    /// Tree the ask was for.
    pub map: MapKind,
    /// Batch the ask carried.
    pub batch: Option<u64>,
    /// The reply's nodes, moved out of the message.
    pub nodes: Vec<TMLedgerNode>,
    /// Batches that may be out at once.
    pub window: usize,
}

/// Work for the coordinator.
pub(crate) enum Command {
    /// Start a fetch.
    Begin(Box<BeginFetch>),
    /// Apply a reply.
    Reply(Box<ReplyJob>),
    /// The node loop has idle peers; hand out batches up to `window`.
    Want {
        /// Fetch.
        acq: u64,
        /// Batches that may be out at once.
        window: usize,
    },
    /// Releases a previously handed-out batch whose peer errored, stalled, or disconnected.
    ReleaseBatch {
        /// Fetch.
        acq: u64,
        /// Batch to release back into the frontier.
        batch: u64,
    },
    /// Drop a fetch and its trees.
    Abort {
        /// Fetch.
        acq: u64,
    },
    /// Stop the coordinator and its workers.
    Shutdown,
}

/// A fetched ledger. Both trees are attached, complete and hash to the header.
pub(crate) struct FinishedFetch {
    /// Fetch.
    pub acq: u64,
    /// Ledger hash.
    pub hash: Hash256,
    /// Verified header.
    pub header: LedgerHeader,
    /// Complete state tree.
    pub state_map: SHAMap,
    /// Complete transaction tree.
    pub tx_map: SHAMap,
    /// The base the state tree shares nodes with.
    pub base: Option<SHAMap>,
}

/// What the coordinator tells the node loop.
pub(crate) enum FetchEvent {
    /// Every branch a reply touched has applied or refused its nodes.
    ReplyAcked {
        /// Fetch.
        acq: u64,
        /// Peer that answered.
        peer: PeerId,
        /// The ask the reply answered.
        request: u32,
        /// Nodes linked into a tree.
        applied: usize,
        /// Nodes that were duplicates, orphans or unusable.
        unused: usize,
        /// `true` if the peer supplied corrupt or hash-mismatched nodes.
        bad_peer: bool,
    },
    /// Batches ready to be asked of peers.
    Asks {
        /// Fetch.
        acq: u64,
        /// Batches.
        batches: Vec<AskBatch>,
    },
    /// The fetch stopped. Its trees are gone.
    Failed {
        /// Fetch.
        acq: u64,
        /// Why.
        reason: String,
    },
    /// The ledger is complete.
    Finished(Box<FinishedFetch>),
}

/// Test probe run by a worker before it applies a batch to a branch.
#[cfg(test)]
pub(crate) type ApplyProbe = Arc<dyn Fn(MapKind, u8) + Send + Sync>;

/// How to start the coordinator.
#[derive(Clone, Default)]
pub(crate) struct FetchOptions {
    /// Worker threads. Defaults to the core count less two, at least one, at most sixteen.
    pub workers: Option<usize>,
    /// Called on the worker thread before a batch is applied.
    #[cfg(test)]
    pub before_apply: Option<ApplyProbe>,
}

fn default_workers() -> usize {
    std::thread::available_parallelism()
        .map_or(4, std::num::NonZero::get)
        .saturating_sub(2)
}

enum Inbox {
    Command(Command),
    Worker(WorkerMsg),
}

/// Lock-free-on-hot-path cancellation registry shared between the event loop,
/// coordinator thread, and shard workers so an aborted acquisition immediately
/// halts in-flight `local_node_source` scans and skips queued stale commands.
struct CancelRegistry {
    epoch: AtomicU64,
    aborted: std::sync::RwLock<HashSet<u64>>,
}

impl CancelRegistry {
    fn new() -> Self {
        Self {
            epoch: AtomicU64::new(0),
            aborted: std::sync::RwLock::new(HashSet::new()),
        }
    }

    fn abort(&self, acq: u64) {
        if let Ok(mut set) = self.aborted.write() {
            set.insert(acq);
            if set.len() > 2048 {
                let cutoff = acq.saturating_sub(1024);
                set.retain(|&id| id > cutoff);
            }
        }
        self.epoch.fetch_add(1, Ordering::Release);
    }

    fn is_aborted(&self, acq: u64) -> bool {
        self.aborted.read().is_ok_and(|set| set.contains(&acq))
    }

    fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Relaxed)
    }
}

/// The node loop's end of the coordinator.
pub(crate) struct FetchHandle {
    inbox: Sender<Inbox>,
    queued: Arc<AtomicUsize>,
    local_hits: Arc<AtomicU64>,
    local_neg_cache_hits: Arc<AtomicU64>,
    cancel: Arc<CancelRegistry>,
    events: tokio_mpsc::Receiver<FetchEvent>,
    thread: Option<JoinHandle<()>>,
    workers: usize,
}

impl std::fmt::Debug for FetchHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchHandle")
            .field("workers", &self.workers)
            .field("queued", &self.queued.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl FetchHandle {
    /// Starts the coordinator thread and its workers. They live until the handle is dropped.
    pub(crate) fn start(options: &FetchOptions) -> Self {
        let workers = options
            .workers
            .unwrap_or_else(default_workers)
            .clamp(1, MAX_WORKERS);
        let (inbox_tx, inbox_rx) = mpsc::channel();
        let (event_tx, event_rx) = tokio_mpsc::channel(EVENT_QUEUE);
        let queued = Arc::new(AtomicUsize::new(0));
        let local_hits = Arc::new(AtomicU64::new(0));
        let local_neg_cache_hits = Arc::new(AtomicU64::new(0));
        let cancel = Arc::new(CancelRegistry::new());

        let mut links = Vec::with_capacity(workers);
        for index in 0..workers {
            let (tx, rx) = mpsc::sync_channel(WORKER_QUEUE);
            let out = inbox_tx.clone();
            let worker_hits = Arc::clone(&local_hits);
            let worker_neg = Arc::clone(&local_neg_cache_hits);
            let worker_cancel = Arc::clone(&cancel);
            #[cfg(test)]
            let probe = options.before_apply.clone();
            let thread = std::thread::Builder::new()
                .name(format!("ledger-shard-{index}"))
                .spawn(move || {
                    worker_main(
                        &rx,
                        &out,
                        &worker_hits,
                        &worker_neg,
                        &worker_cancel,
                        #[cfg(test)]
                        probe,
                    );
                })
                .expect("spawn shard worker");
            links.push(WorkerLink {
                tx: Some(tx),
                thread: Some(thread),
            });
        }

        let coordinator = Coordinator {
            inbox: inbox_rx,
            events: event_tx,
            queued: Arc::clone(&queued),
            cancel: Arc::clone(&cancel),
            workers: links,
            fetches: HashMap::new(),
            stopped: false,
        };
        let thread = std::thread::Builder::new()
            .name("ledger-fetch".to_owned())
            .spawn(move || coordinator.run())
            .expect("spawn fetch coordinator");

        Self {
            inbox: inbox_tx,
            queued,
            local_hits,
            local_neg_cache_hits,
            cancel,
            events: event_rx,
            thread: Some(thread),
            workers,
        }
    }

    /// Queues work without waiting. Gives the command back when
    /// [`COMMAND_QUEUE`] commands are already waiting.
    pub(crate) fn try_submit(&self, cmd: Command) -> Result<(), Command> {
        if self.queued.fetch_add(1, Ordering::AcqRel) >= COMMAND_QUEUE {
            self.queued.fetch_sub(1, Ordering::AcqRel);
            return Err(cmd);
        }
        self.push(cmd)
    }

    /// Queues a start or a stop. There is one of each per fetch, so these are not refused.
    pub(crate) fn submit_control(&self, cmd: Command) {
        if let Command::Abort { acq } = cmd {
            self.cancel.abort(acq);
        }
        self.queued.fetch_add(1, Ordering::AcqRel);
        let _ = self.push(cmd);
    }

    fn push(&self, cmd: Command) -> Result<(), Command> {
        match self.inbox.send(Inbox::Command(cmd)) {
            Ok(()) => Ok(()),
            Err(mpsc::SendError(Inbox::Command(cmd))) => {
                self.queued.fetch_sub(1, Ordering::AcqRel);
                Err(cmd)
            }
            Err(mpsc::SendError(Inbox::Worker(_))) => unreachable!("sent a command"),
        }
    }

    /// Waits for the coordinator's next event.
    pub(crate) async fn next_event(&mut self) -> Option<FetchEvent> {
        self.events.recv().await
    }

    /// Commands waiting for the coordinator.
    pub(crate) fn queued_commands(&self) -> usize {
        self.queued.load(Ordering::Acquire)
    }

    /// Cumulative `(local_hits, local_neg_cache_hits)` across shard workers.
    pub(crate) fn local_lookup_stats(&self) -> (u64, u64) {
        (
            self.local_hits.load(Ordering::Relaxed),
            self.local_neg_cache_hits.load(Ordering::Relaxed),
        )
    }
}

impl Drop for FetchHandle {
    fn drop(&mut self) {
        // Closing the event queue first wakes a coordinator that is waiting to send.
        self.events.close();
        let _ = self.inbox.send(Inbox::Command(Command::Shutdown));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

enum WorkerCmd {
    Adopt {
        acq: u64,
        map: MapKind,
        shard: Box<SyncShard>,
        local: Option<LocalSource>,
    },
    Apply {
        acq: u64,
        map: MapKind,
        branch: u8,
        reply: u64,
        nodes: Vec<(SHAMapNodeID, Vec<u8>)>,
    },
    Seal {
        acq: u64,
        map: MapKind,
        branch: u8,
    },
    Drop {
        acq: u64,
    },
}

enum ReportCause {
    Adopted,
    Applied(u64),
    SealRefused,
}

enum WorkerMsg {
    Report {
        acq: u64,
        map: MapKind,
        branch: u8,
        cause: ReportCause,
        outcome: Result<ShardApply, (SHAMapError, usize)>,
        frontier: Option<ShardFrontier>,
    },
    Sealed {
        acq: u64,
        map: MapKind,
        branch: u8,
        result: Result<SealedBranch, SHAMapError>,
    },
}

struct WorkerLink {
    tx: Option<SyncSender<WorkerCmd>>,
    thread: Option<JoinHandle<()>>,
}

impl WorkerLink {
    /// Waits for room in the worker's queue. A worker never waits on the
    /// coordinator, so this cannot deadlock.
    fn send(&self, cmd: WorkerCmd) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(cmd);
        }
    }
}

const fn worker_for(map: MapKind, branch: u8, workers: usize) -> usize {
    (map.index() * 5 + branch as usize) % workers
}

type ExtBaseKey = (u8, [u8; 32], [u8; 32]);

/// Wraps a shared [`xrpl_shamap::ExternalBase`] predicate in a per-shard memoization
/// cache so repeated `shard.frontier()` passes and the final `shard.seal()` never
/// re-lock `FlatState` or re-walk Bonneville's arena for already-checked subtrees.
fn wrap_external_base_with_cache(ext: &xrpl_shamap::ExternalBase) -> xrpl_shamap::ExternalBase {
    let ext = Arc::clone(ext);
    let cache: std::sync::Mutex<HashMap<ExtBaseKey, bool>> = std::sync::Mutex::new(HashMap::new());
    Arc::new(move |depth: u8, path: &[u8; 32], hash: &[u8; 32]| {
        let key = (depth, *path, *hash);
        if let Ok(guard) = cache.lock() {
            if let Some(&hit) = guard.get(&key) {
                return hit;
            }
        }
        let result = ext(depth, path, hash);
        let limit = ext_base_cache_limit_per_shard();
        if let Ok(mut guard) = cache.lock() {
            if guard.len() < limit {
                guard.insert(key, result);
            }
        }
        result
    })
}

fn shard_frontier(
    acq: u64,
    shard: &mut SyncShard,
    local: Option<&LocalSource>,
    checked_missing: &mut HashSet<[u8; 32]>,
    local_hits: &AtomicU64,
    local_neg_cache_hits: &AtomicU64,
    cancel: &CancelRegistry,
) -> ShardFrontier {
    match local {
        Some(source) => {
            let missed = std::cell::RefCell::new(checked_missing);
            let probed_or_counted = std::cell::RefCell::new(HashSet::<[u8; 32]>::new());
            let last_epoch = std::cell::Cell::new(cancel.epoch());
            let aborted = std::cell::Cell::new(cancel.is_aborted(acq));
            let lookup = |hash: &[u8; 32]| {
                if aborted.get() {
                    return None;
                }
                let ep = cancel.epoch();
                if ep != last_epoch.get() {
                    last_epoch.set(ep);
                    if cancel.is_aborted(acq) {
                        aborted.set(true);
                        return None;
                    }
                }
                if missed.borrow().contains(hash) {
                    local_neg_cache_hits.fetch_add(1, Ordering::Relaxed);
                    probed_or_counted.borrow_mut().insert(*hash);
                    return None;
                }
                match source(hash) {
                    Some(bytes) => {
                        local_hits.fetch_add(1, Ordering::Relaxed);
                        Some(bytes)
                    }
                    None => {
                        missed.borrow_mut().insert(*hash);
                        probed_or_counted.borrow_mut().insert(*hash);
                        None
                    }
                }
            };
            let frontier = shard.frontier(FRONTIER_PER_SHARD, Some(&lookup));
            if !aborted.get() {
                // `SyncShard` maintains its own `local_misses` set and short-circuits
                // previously missed hashes before invoking `lookup`. Count every
                // still-missing hash that was already recorded in `checked_missing`
                // and skipped without re-probing `source`.
                let missed_ref = missed.borrow();
                let probed_ref = probed_or_counted.borrow();
                let mut shard_neg_hits = 0u64;
                for (_, hash) in &frontier.missing {
                    if !probed_ref.contains(hash) && missed_ref.contains(hash) {
                        shard_neg_hits += 1;
                    }
                }
                if shard_neg_hits > 0 {
                    local_neg_cache_hits.fetch_add(shard_neg_hits, Ordering::Relaxed);
                }
            }
            frontier
        }
        None => shard.frontier(FRONTIER_PER_SHARD, None),
    }
}

struct WorkerShard {
    shard: SyncShard,
    local: Option<LocalSource>,
    /// Hashes already probed in `local` and confirmed absent during this acquisition.
    checked_missing: HashSet<[u8; 32]>,
}

fn worker_main(
    rx: &Receiver<WorkerCmd>,
    out: &Sender<Inbox>,
    local_hits: &AtomicU64,
    local_neg_cache_hits: &AtomicU64,
    cancel: &CancelRegistry,
    #[cfg(test)] probe: Option<ApplyProbe>,
) {
    let mut shards: HashMap<(u64, MapKind, u8), WorkerShard> = HashMap::new();
    while let Ok(cmd) = rx.recv() {
        let msg = match cmd {
            WorkerCmd::Adopt {
                acq,
                map,
                shard,
                local,
            } => {
                if cancel.is_aborted(acq) {
                    shards.retain(|&(a, _, _), _| a != acq);
                    continue;
                }
                let mut shard = *shard;
                let branch = shard.branch();
                let mut checked_missing = HashSet::new();
                let frontier = shard_frontier(
                    acq,
                    &mut shard,
                    local.as_ref(),
                    &mut checked_missing,
                    local_hits,
                    local_neg_cache_hits,
                    cancel,
                );
                if cancel.is_aborted(acq) {
                    shards.retain(|&(a, _, _), _| a != acq);
                    continue;
                }
                shards.insert(
                    (acq, map, branch),
                    WorkerShard {
                        shard,
                        local,
                        checked_missing,
                    },
                );
                WorkerMsg::Report {
                    acq,
                    map,
                    branch,
                    cause: ReportCause::Adopted,
                    outcome: Ok(ShardApply::default()),
                    frontier: Some(frontier),
                }
            }
            WorkerCmd::Apply {
                acq,
                map,
                branch,
                reply,
                nodes,
            } => {
                if cancel.is_aborted(acq) {
                    shards.retain(|&(a, _, _), _| a != acq);
                    continue;
                }
                let node_count = nodes.len();
                let Some(entry) = shards.get_mut(&(acq, map, branch)) else {
                    if out
                        .send(Inbox::Worker(WorkerMsg::Report {
                            acq,
                            map,
                            branch,
                            cause: ReportCause::Applied(reply),
                            outcome: Ok(ShardApply {
                                rejected: node_count,
                                ..ShardApply::default()
                            }),
                            frontier: None,
                        }))
                        .is_err()
                    {
                        break;
                    }
                    continue;
                };
                #[cfg(test)]
                if let Some(probe) = &probe {
                    probe(map, branch);
                }
                let outcome = entry
                    .shard
                    .apply(nodes, NodeEncoding::Wire)
                    .map_err(|e| (e, node_count));
                // Skip rescanning the shard tree when a reply applied zero new nodes
                // (duplicates, orphans, or rejected nodes); the coordinator retains
                // the shard's previously reported frontier unchanged.
                let frontier = if outcome.as_ref().is_ok_and(|done| done.applied > 0) {
                    Some(shard_frontier(
                        acq,
                        &mut entry.shard,
                        entry.local.as_ref(),
                        &mut entry.checked_missing,
                        local_hits,
                        local_neg_cache_hits,
                        cancel,
                    ))
                } else {
                    None
                };
                if cancel.is_aborted(acq) {
                    shards.retain(|&(a, _, _), _| a != acq);
                    continue;
                }
                WorkerMsg::Report {
                    acq,
                    map,
                    branch,
                    cause: ReportCause::Applied(reply),
                    outcome,
                    frontier,
                }
            }
            WorkerCmd::Seal { acq, map, branch } => {
                let Some(entry) = shards.remove(&(acq, map, branch)) else {
                    continue;
                };
                let WorkerShard {
                    shard,
                    local,
                    mut checked_missing,
                } = entry;
                match shard.seal() {
                    Ok(sealed) => WorkerMsg::Sealed {
                        acq,
                        map,
                        branch,
                        result: Ok(sealed),
                    },
                    Err(SealError::Corrupt(e)) => WorkerMsg::Sealed {
                        acq,
                        map,
                        branch,
                        result: Err(e),
                    },
                    Err(SealError::Incomplete(shard)) => {
                        let mut shard = *shard;
                        let frontier = shard_frontier(
                            acq,
                            &mut shard,
                            local.as_ref(),
                            &mut checked_missing,
                            local_hits,
                            local_neg_cache_hits,
                            cancel,
                        );
                        shards.insert(
                            (acq, map, branch),
                            WorkerShard {
                                shard,
                                local,
                                checked_missing,
                            },
                        );
                        WorkerMsg::Report {
                            acq,
                            map,
                            branch,
                            cause: ReportCause::SealRefused,
                            outcome: Ok(ShardApply::default()),
                            frontier: Some(frontier),
                        }
                    }
                }
            }
            WorkerCmd::Drop { acq } => {
                shards.retain(|(owner, _, _), _| *owner != acq);
                continue;
            }
        };
        if out.send(Inbox::Worker(msg)).is_err() {
            break;
        }
    }
}

/// Node id of a reply node, without hashing its payload.
fn resolve_node_id(node: &TMLedgerNode) -> Option<SHAMapNodeID> {
    if let Some(raw) = node.nodeid.as_deref().or(node.id.as_deref()) {
        return SHAMapNodeID::from_bytes(raw).ok();
    }
    let depth = u8::try_from(node.depth?).ok()?;
    let key = match wire_leaf_key(&node.nodedata) {
        Some(key) => key,
        None => match DecodedNode::from_wire_bytes(&node.nodedata).ok()? {
            DecodedNode::Leaf { key, .. } => key,
            DecodedNode::Inner { .. } | DecodedNode::InnerV2 { .. } => return None,
        },
    };
    SHAMapNodeID::new(depth, key).ok()
}

struct OwnedBranch {
    worker: usize,
    /// The shard's last report of what it lacks.
    frontier: Vec<(SHAMapNodeID, [u8; 32])>,
    /// The shard's last report said nothing is unloaded. Sealing checks it.
    complete: bool,
    /// Commands sent to the shard that it has not reported on.
    pending: usize,
    sealing: bool,
}

enum BranchState {
    Settled(SealedBranch),
    Owned(OwnedBranch),
}

#[allow(clippy::large_enum_variant)]
enum MapState {
    /// The root node has not arrived. No branch exists yet.
    AwaitingRoot(SHAMap),
    /// The root is a commitment and the branches are with their owners.
    Detached {
        root: DetachedRoot,
        branches: Vec<BranchState>,
    },
    /// Sealed branches were attached and hashed to the commitment.
    Attached(SHAMap),
    /// Placeholder while a state is being replaced.
    Gone,
}

struct PendingReply {
    peer: PeerId,
    request: u32,
    batch: Option<u64>,
    /// Branches that were sent nodes of this reply and have not reported.
    waiting: usize,
    applied: usize,
    unused: usize,
    bad_peer: bool,
}

enum RootOutcome {
    Installed,
    Ignored,
    Rejected,
}

enum Pump {
    Asks(Vec<AskBatch>),
    Finished,
    Failed(String),
}

struct Acquisition {
    acq: u64,
    hash: Hash256,
    header: LedgerHeader,
    base: Option<SHAMap>,
    external_base: Option<xrpl_shamap::ExternalBase>,
    local: Option<LocalSource>,
    maps: [MapState; 2],
    replies: HashMap<u64, PendingReply>,
    next_reply: u64,
    next_batch: u64,
    /// Batches handed to the node loop and not yet answered in full.
    reserved: HashMap<u64, (MapKind, Vec<SHAMapNodeID>)>,
    reserved_ids: [HashSet<SHAMapNodeID>; 2],
    window: usize,
}

impl Acquisition {
    /// Creates the tree for `map` and installs its root if one is at hand.
    fn install_map(
        &mut self,
        map: MapKind,
        root_hash: [u8; 32],
        wire: Option<Vec<u8>>,
        workers: &[WorkerLink],
    ) -> Result<(), String> {
        let mut tree = SHAMap::new_syncing(map.shamap_kind(), root_hash);
        if root_hash == [0u8; 32] {
            // An empty tree is complete as it stands.
            tree.set_immutable();
            self.maps[map.index()] = MapState::Attached(tree);
            return Ok(());
        }
        if let Some(wire) = wire {
            if let Err(e) = tree.add_root_node_wire(&wire) {
                warn!(hash = %self.hash, error = %e, map = map.name(), "root node in the header reply is unusable");
            }
        }
        if tree.is_empty() {
            if let Some(bytes) = self.local.as_ref().and_then(|local| local(&root_hash)) {
                let _ = tree.add_root_node_prefixed(&bytes);
            }
        }
        if tree.is_empty() {
            self.maps[map.index()] = MapState::AwaitingRoot(tree);
            Ok(())
        } else {
            self.detach(map, tree, workers)
        }
    }

    /// Turns the root into a commitment and gives every branch that differs
    /// from the base to its worker.
    fn detach(&mut self, map: MapKind, tree: SHAMap, workers: &[WorkerLink]) -> Result<(), String> {
        let base = match map {
            MapKind::State => self.base.as_ref(),
            MapKind::Tx => None,
        };
        let DetachedSync { root, branches } = tree
            .detach_for_sync(base)
            .map_err(|e| format!("{} root could not be detached: {e}", map.name()))?;
        let mut states = Vec::with_capacity(BRANCH_FACTOR);
        for entry in branches {
            match entry {
                DetachedBranch::Settled(sealed) => states.push(BranchState::Settled(sealed)),
                DetachedBranch::Owned(mut shard) => {
                    if map == MapKind::State {
                        shard.set_external_base(
                            self.external_base
                                .as_ref()
                                .map(wrap_external_base_with_cache),
                        );
                    }
                    let worker = worker_for(map, shard.branch(), workers.len());
                    workers[worker].send(WorkerCmd::Adopt {
                        acq: self.acq,
                        map,
                        shard: Box::new(shard),
                        local: self.local.clone(),
                    });
                    states.push(BranchState::Owned(OwnedBranch {
                        worker,
                        frontier: Vec::new(),
                        complete: false,
                        pending: 1,
                        sealing: false,
                    }));
                }
            }
        }
        self.maps[map.index()] = MapState::Detached {
            root,
            branches: states,
        };
        Ok(())
    }

    /// Handles a root node that arrived in a node reply.
    fn root_arrived(
        &mut self,
        map: MapKind,
        wire: &[u8],
        workers: &[WorkerLink],
    ) -> Result<RootOutcome, String> {
        let idx = map.index();
        match std::mem::replace(&mut self.maps[idx], MapState::Gone) {
            MapState::AwaitingRoot(mut tree) => match tree.add_root_node_wire(wire) {
                Ok(()) => {
                    self.detach(map, tree, workers)?;
                    Ok(RootOutcome::Installed)
                }
                Err(e) => {
                    warn!(hash = %self.hash, map = map.name(), error = %e, "rejecting bad root node from peer");
                    self.maps[idx] = MapState::AwaitingRoot(tree);
                    Ok(RootOutcome::Rejected)
                }
            },
            MapState::Detached { root, branches } => {
                // The root is already a commitment. A second copy is compared, never installed.
                let checked = root.check_root_wire(wire);
                self.maps[idx] = MapState::Detached { root, branches };
                match checked {
                    Err(e) => {
                        warn!(hash = %self.hash, map = map.name(), error = %e, "rejecting bad duplicate root node from peer");
                        Ok(RootOutcome::Rejected)
                    }
                    Ok(()) => Ok(RootOutcome::Ignored),
                }
            }
            MapState::Attached(tree) => {
                let expected = tree.root_hash();
                self.maps[idx] = MapState::Attached(tree);
                match DecodedNode::from_wire_bytes(wire) {
                    Ok(decoded) if decoded.hash() != expected => {
                        warn!(hash = %self.hash, map = map.name(), "rejecting mismatched root node from peer");
                        Ok(RootOutcome::Rejected)
                    }
                    Err(e) => {
                        warn!(hash = %self.hash, map = map.name(), error = %e, "rejecting malformed root node from peer");
                        Ok(RootOutcome::Rejected)
                    }
                    Ok(_) => Ok(RootOutcome::Ignored),
                }
            }
            MapState::Gone => Ok(RootOutcome::Ignored),
        }
    }

    /// Sends each node of a reply to the owner of its root branch. Returns the
    /// ack at once if no branch was sent anything.
    fn route_reply(
        &mut self,
        job: ReplyJob,
        workers: &[WorkerLink],
    ) -> Result<Option<FetchEvent>, String> {
        let ReplyJob {
            acq,
            peer,
            request,
            map,
            batch,
            nodes,
            window,
        } = job;
        self.window = window;
        let seq = self.next_reply;
        self.next_reply += 1;
        let mut applied = 0usize;
        let mut unused = 0usize;
        let mut bad_peer = false;

        let mut groups: Vec<Vec<(SHAMapNodeID, Vec<u8>)>> =
            (0..BRANCH_FACTOR).map(|_| Vec::new()).collect();
        for node in nodes {
            let Some(id) = resolve_node_id(&node) else {
                unused += 1;
                continue;
            };
            if id.is_root() {
                // The root goes in on this thread, before any of its children is routed.
                match self.root_arrived(map, &node.nodedata, workers)? {
                    RootOutcome::Installed => applied += 1,
                    RootOutcome::Ignored => unused += 1,
                    RootOutcome::Rejected => {
                        unused += 1;
                        bad_peer = true;
                    }
                }
            } else {
                groups[select_branch(0, id.node_id()) as usize].push((id, node.nodedata));
            }
        }

        let mut waiting = 0usize;
        match &mut self.maps[map.index()] {
            MapState::Detached { branches, .. } => {
                for (branch, group) in groups.into_iter().enumerate() {
                    if group.is_empty() {
                        continue;
                    }
                    match &mut branches[branch] {
                        BranchState::Owned(owned) if !owned.sealing => {
                            owned.pending += 1;
                            waiting += 1;
                            workers[owned.worker].send(WorkerCmd::Apply {
                                acq,
                                map,
                                branch: branch as u8,
                                reply: seq,
                                nodes: group,
                            });
                        }
                        // The branch is settled: these nodes are already in it or do not belong.
                        _ => unused += group.len(),
                    }
                }
            }
            // No root yet, so every node is an orphan. Complete, so every node is a duplicate.
            _ => unused += groups.iter().map(Vec::len).sum::<usize>(),
        }

        if waiting == 0 {
            self.release_batch(batch);
            return Ok(Some(FetchEvent::ReplyAcked {
                acq,
                peer,
                request,
                applied,
                unused,
                bad_peer,
            }));
        }
        self.replies.insert(
            seq,
            PendingReply {
                peer,
                request,
                batch,
                waiting,
                applied,
                unused,
                bad_peer,
            },
        );
        Ok(None)
    }

    fn release_batch(&mut self, batch: Option<u64>) {
        let Some((map, ids)) = batch.and_then(|id| self.reserved.remove(&id)) else {
            return;
        };
        for id in ids {
            self.reserved_ids[map.index()].remove(&id);
        }
    }

    /// Records a shard's report. Returns the reply's ack when this was the
    /// last branch the reply was waiting on.
    fn on_report(
        &mut self,
        map: MapKind,
        branch: u8,
        cause: &ReportCause,
        outcome: Result<ShardApply, (SHAMapError, usize)>,
        frontier: Option<ShardFrontier>,
    ) -> Option<FetchEvent> {
        if let MapState::Detached { branches, .. } = &mut self.maps[map.index()] {
            if let Some(BranchState::Owned(owned)) = branches.get_mut(branch as usize) {
                match cause {
                    ReportCause::Adopted | ReportCause::Applied(_) => {
                        owned.pending = owned.pending.saturating_sub(1);
                    }
                    ReportCause::SealRefused => owned.sealing = false,
                }
                if let Some(frontier) = frontier {
                    owned.complete = frontier.complete;
                    owned.frontier = frontier.missing;
                }
            }
        }
        let ReportCause::Applied(seq) = cause else {
            return None;
        };
        let pending = self.replies.get_mut(seq)?;
        match outcome {
            Ok(done) => {
                pending.applied += done.applied;
                pending.unused += done.duplicates + done.orphaned + done.rejected;
            }
            Err((e, rejected)) => {
                warn!(
                    hash = %self.hash,
                    peer = ?pending.peer,
                    map = map.name(),
                    branch,
                    error = %e,
                    "rejecting corrupt shard reply from peer"
                );
                pending.unused += rejected;
                pending.bad_peer = true;
            }
        }
        pending.waiting = pending.waiting.saturating_sub(1);
        if pending.waiting > 0 {
            return None;
        }
        let pending = self.replies.remove(seq)?;
        self.release_batch(pending.batch);
        Some(FetchEvent::ReplyAcked {
            acq: self.acq,
            peer: pending.peer,
            request: pending.request,
            applied: pending.applied,
            unused: pending.unused,
            bad_peer: pending.bad_peer,
        })
    }

    fn on_sealed(
        &mut self,
        map: MapKind,
        branch: u8,
        result: Result<SealedBranch, SHAMapError>,
    ) -> Result<(), String> {
        let sealed = result.map_err(|e| {
            format!(
                "{} branch {branch} does not hash to the root: {e}",
                map.name()
            )
        })?;
        if let MapState::Detached { branches, .. } = &mut self.maps[map.index()] {
            if let Some(state) = branches.get_mut(branch as usize) {
                *state = BranchState::Settled(sealed);
            }
        }
        Ok(())
    }

    /// Seals what reports complete, attaches what is all sealed, and otherwise
    /// hands out batches up to the window.
    fn pump(&mut self, workers: &[WorkerLink]) -> Pump {
        for map in [MapKind::State, MapKind::Tx] {
            let idx = map.index();
            let MapState::Detached { branches, .. } = &mut self.maps[idx] else {
                continue;
            };
            let mut all_settled = true;
            for (branch, state) in branches.iter_mut().enumerate() {
                let BranchState::Owned(owned) = state else {
                    continue;
                };
                all_settled = false;
                if owned.complete && owned.pending == 0 && !owned.sealing {
                    owned.sealing = true;
                    workers[owned.worker].send(WorkerCmd::Seal {
                        acq: self.acq,
                        map,
                        branch: branch as u8,
                    });
                }
            }
            if !all_settled {
                continue;
            }
            let MapState::Detached { root, branches } =
                std::mem::replace(&mut self.maps[idx], MapState::Gone)
            else {
                unreachable!("matched above");
            };
            let sealed: Vec<SealedBranch> = branches
                .into_iter()
                .filter_map(|state| match state {
                    BranchState::Settled(sealed) => Some(sealed),
                    BranchState::Owned(_) => None,
                })
                .collect();
            let attached = if map == MapKind::State && self.external_base.is_some() {
                root.attach_allow_pruned(sealed)
            } else {
                root.attach(sealed)
            };
            match attached {
                Ok(tree) => self.maps[idx] = MapState::Attached(tree),
                Err(e) => {
                    return Pump::Failed(format!(
                        "{} tree does not hash to the header: {e}",
                        map.name()
                    ));
                }
            }
        }

        if let [MapState::Attached(state), MapState::Attached(tx)] = &self.maps {
            if (!state.is_complete() && self.external_base.is_none())
                || !tx.is_complete()
                || state.root_hash() != self.header.account_hash
                || tx.root_hash() != self.header.tx_hash
            {
                return Pump::Failed("attached trees do not match the header".to_owned());
            }
            return Pump::Finished;
        }

        let mut batches = Vec::new();
        while self.reserved.len() < self.window {
            let Some(batch) = self
                .compose(MapKind::State)
                .or_else(|| self.compose(MapKind::Tx))
            else {
                break;
            };
            batches.push(batch);
        }
        Pump::Asks(batches)
    }

    /// Takes up to [`FETCH_BATCH`] missing ids of one tree that no batch holds
    /// yet, one branch after another so every owner gets work.
    fn compose(&mut self, map: MapKind) -> Option<AskBatch> {
        let idx = map.index();
        let reserved = &self.reserved_ids[idx];
        let mut picked: Vec<SHAMapNodeID> = Vec::new();
        match &self.maps[idx] {
            MapState::AwaitingRoot(_) => {
                let root = SHAMapNodeID::root();
                if !reserved.contains(&root) {
                    picked.push(root);
                }
            }
            MapState::Detached { branches, .. } => {
                let mut cursors = [0usize; BRANCH_FACTOR];
                loop {
                    let mut progressed = false;
                    for (branch, state) in branches.iter().enumerate() {
                        let BranchState::Owned(owned) = state else {
                            continue;
                        };
                        if owned.sealing || picked.len() >= FETCH_BATCH {
                            continue;
                        }
                        while cursors[branch] < owned.frontier.len() {
                            let id = owned.frontier[cursors[branch]].0;
                            cursors[branch] += 1;
                            if !reserved.contains(&id) {
                                picked.push(id);
                                progressed = true;
                                break;
                            }
                        }
                    }
                    if !progressed || picked.len() >= FETCH_BATCH {
                        break;
                    }
                }
            }
            MapState::Attached(_) | MapState::Gone => {}
        }
        if picked.is_empty() {
            return None;
        }
        let id = self.next_batch;
        self.next_batch += 1;
        let ids = picked.iter().map(SHAMapNodeID::to_bytes).collect();
        self.reserved_ids[idx].extend(picked.iter().copied());
        self.reserved.insert(id, (map, picked));
        Some(AskBatch { id, map, ids })
    }

    fn into_finished(self) -> Option<FinishedFetch> {
        let Self {
            acq,
            hash,
            header,
            base,
            maps,
            ..
        } = self;
        let [MapState::Attached(state_map), MapState::Attached(tx_map)] = maps else {
            return None;
        };
        Some(FinishedFetch {
            acq,
            hash,
            header,
            state_map,
            tx_map,
            base,
        })
    }
}

struct Coordinator {
    inbox: Receiver<Inbox>,
    events: tokio_mpsc::Sender<FetchEvent>,
    queued: Arc<AtomicUsize>,
    cancel: Arc<CancelRegistry>,
    workers: Vec<WorkerLink>,
    fetches: HashMap<u64, Acquisition>,
    stopped: bool,
}

impl Coordinator {
    fn run(mut self) {
        while !self.stopped {
            let Ok(msg) = self.inbox.recv() else {
                break;
            };
            match msg {
                Inbox::Command(cmd) => {
                    self.queued.fetch_sub(1, Ordering::AcqRel);
                    match cmd {
                        Command::Shutdown => break,
                        Command::Begin(begin) => {
                            if self.cancel.is_aborted(begin.acq) {
                                continue;
                            }
                            self.begin(*begin);
                        }
                        Command::Reply(job) => {
                            if self.cancel.is_aborted(job.acq) {
                                continue;
                            }
                            self.reply(*job);
                        }
                        Command::Want { acq, window } => {
                            if self.cancel.is_aborted(acq) {
                                continue;
                            }
                            if let Some(fetch) = self.fetches.get_mut(&acq) {
                                fetch.window = window;
                            }
                            self.advance(acq);
                        }
                        Command::ReleaseBatch { acq, batch } => {
                            if self.cancel.is_aborted(acq) {
                                continue;
                            }
                            if let Some(fetch) = self.fetches.get_mut(&acq) {
                                fetch.release_batch(Some(batch));
                            }
                            self.advance(acq);
                        }
                        Command::Abort { acq } => self.discard(acq),
                    }
                }
                Inbox::Worker(msg) => {
                    let msg_acq = match &msg {
                        WorkerMsg::Report { acq, .. } | WorkerMsg::Sealed { acq, .. } => *acq,
                    };
                    if self.cancel.is_aborted(msg_acq) {
                        continue;
                    }
                    self.on_worker(msg);
                }
            }
        }
        // Closing a worker's queue ends its loop; the shards it holds go with it.
        for worker in &mut self.workers {
            worker.tx = None;
        }
        for worker in &mut self.workers {
            if let Some(thread) = worker.thread.take() {
                let _ = thread.join();
            }
        }
    }

    /// Waits for room in the node loop's event queue. The node loop never
    /// waits on this thread, and closing the queue wakes the wait.
    fn emit(&mut self, event: FetchEvent) {
        if self.events.blocking_send(event).is_err() {
            self.stopped = true;
        }
    }

    fn begin(&mut self, begin: BeginFetch) {
        let BeginFetch {
            acq,
            hash,
            header,
            base,
            external_base,
            state_root,
            tx_root,
            local,
            window,
        } = begin;
        let roots = [
            (MapKind::State, header.account_hash, state_root),
            (MapKind::Tx, header.tx_hash, tx_root),
        ];
        let mut fetch = Acquisition {
            acq,
            hash,
            header,
            base,
            external_base,
            local,
            maps: [MapState::Gone, MapState::Gone],
            replies: HashMap::new(),
            next_reply: 0,
            next_batch: 0,
            reserved: HashMap::new(),
            reserved_ids: [HashSet::new(), HashSet::new()],
            window: window.max(1),
        };
        for (map, root_hash, wire) in roots {
            if let Err(reason) = fetch.install_map(map, root_hash, wire, &self.workers) {
                self.fail(acq, reason);
                return;
            }
        }
        self.fetches.insert(acq, fetch);
        self.advance(acq);
    }

    fn reply(&mut self, job: ReplyJob) {
        let acq = job.acq;
        let Some(fetch) = self.fetches.get_mut(&acq) else {
            // The fetch ended while this reply was queued. The ask is still over.
            self.emit(FetchEvent::ReplyAcked {
                acq,
                peer: job.peer,
                request: job.request,
                applied: 0,
                unused: job.nodes.len(),
                bad_peer: false,
            });
            return;
        };
        match fetch.route_reply(job, &self.workers) {
            Err(reason) => self.fail(acq, reason),
            Ok(Some(ack)) => {
                self.emit(ack);
                self.advance(acq);
            }
            Ok(None) => {}
        }
    }

    fn on_worker(&mut self, msg: WorkerMsg) {
        match msg {
            WorkerMsg::Report {
                acq,
                map,
                branch,
                cause,
                outcome,
                frontier,
            } => {
                let Some(fetch) = self.fetches.get_mut(&acq) else {
                    return;
                };
                if let Some(ack) = fetch.on_report(map, branch, &cause, outcome, frontier) {
                    self.emit(ack);
                }
                self.advance(acq);
            }
            WorkerMsg::Sealed {
                acq,
                map,
                branch,
                result,
            } => {
                let Some(fetch) = self.fetches.get_mut(&acq) else {
                    return;
                };
                match fetch.on_sealed(map, branch, result) {
                    Err(reason) => self.fail(acq, reason),
                    Ok(()) => self.advance(acq),
                }
            }
        }
    }

    fn advance(&mut self, acq: u64) {
        let Some(fetch) = self.fetches.get_mut(&acq) else {
            return;
        };
        match fetch.pump(&self.workers) {
            Pump::Failed(reason) => self.fail(acq, reason),
            Pump::Asks(batches) => {
                if !batches.is_empty() {
                    self.emit(FetchEvent::Asks { acq, batches });
                }
            }
            Pump::Finished => {
                let Some(finished) = self
                    .fetches
                    .remove(&acq)
                    .and_then(Acquisition::into_finished)
                else {
                    return;
                };
                debug!(hash = %finished.hash, seq = finished.header.ledger_seq, "ledger trees complete");
                self.emit(FetchEvent::Finished(Box::new(finished)));
            }
        }
    }

    /// Drops a fetch: its commitments here, its shards on every worker.
    fn discard(&mut self, acq: u64) {
        self.fetches.remove(&acq);
        for worker in &self.workers {
            worker.send(WorkerCmd::Drop { acq });
        }
    }

    /// Stops a fetch. Nothing it holds is patched or reused.
    fn fail(&mut self, acq: u64, reason: String) {
        self.discard(acq);
        self.emit(FetchEvent::Failed { acq, reason });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use xrpl_overlay::messages::{TMLedgerData, TMLedgerInfoType};

    fn build_synthetic_ledger(leaf_count: usize) -> (LedgerHeader, Hash256, SHAMap, SHAMap) {
        let mut state_map = SHAMap::new(SHAMapKind::State);
        for i in 0..leaf_count {
            let mut key = [0u8; 32];
            // Spread across all 16 root branches, 16 depth-2 sub-branches, and depth-3 leaves.
            key[0] = ((i % 16) as u8) << 4 | (((i / 16) % 16) as u8);
            key[1] = (((i / 256) % 16) as u8) << 4 | (((i / 4096) % 16) as u8);
            key[2] = (i & 0xff) as u8;
            key[3] = ((i >> 8) & 0xff) as u8;
            state_map
                .insert(key, vec![key[0], key[1], key[2], 0xAA, 0xBB])
                .unwrap();
        }
        state_map.set_immutable();

        let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        for i in 0..4u8 {
            let mut key = [0u8; 32];
            key[0] = i << 4;
            key[31] = i;
            tx_map.insert(key, vec![i, 0x11, 0x22, 0x33]).unwrap();
        }
        tx_map.set_immutable();

        let mut header = LedgerHeader {
            ledger_seq: 100,
            drops: 100_000_000_000,
            parent_hash: [7u8; 32],
            tx_hash: tx_map.root_hash(),
            account_hash: state_map.root_hash(),
            parent_close_time: 1000,
            close_time: 1010,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: true,
        };
        header.update_hash();
        let hash = header.hash256();
        (header, hash, state_map, tx_map)
    }

    #[tokio::test]
    async fn bounded_inflight_window_disjoint_batches_and_release_requeue() {
        // 512 leaves spread across all 16 branches -> 256 depth-2 nodes (> 2 * FETCH_BATCH).
        let (header, hash, state_map, tx_map) = build_synthetic_ledger(512);
        let base_msg =
            TMLedgerData::from_ledger_base(&header, Some(&state_map), Some(&tx_map), Some(1))
                .unwrap();
        let (_, state_root_wire, tx_root_wire) = base_msg.decode_base_header().unwrap();

        let window = 2usize;
        let mut fetch = FetchHandle::start(&FetchOptions {
            workers: Some(4),
            before_apply: None,
        });
        fetch.submit_control(Command::Begin(Box::new(BeginFetch {
            acq: 1,
            hash,
            header: header.clone(),
            base: None,
            external_base: None,
            state_root: state_root_wire.map(ToOwned::to_owned),
            tx_root: tx_root_wire.map(ToOwned::to_owned),
            local: None,
            window,
        })));

        // Step 1: Collect depth-1 asks for State & Tx and reply with query_depth = 0
        // so all 16 state branches expose their depth-2 children (> 256 missing nodes).
        let mut inflight: HashMap<u64, AskBatch> = HashMap::new();
        let mut inflight_ids: HashSet<(MapKind, [u8; 33])> = HashSet::new();
        let mut req_id = 1u32;

        // Wait for initial asks (bounded by window) and answer them at query_depth = 0.
        let mut state_depth1_answered = false;
        while !state_depth1_answered {
            let ev = tokio::time::timeout(Duration::from_secs(2), fetch.next_event())
                .await
                .expect("timed out waiting for initial asks")
                .expect("coordinator closed");
            match ev {
                FetchEvent::Asks { acq, batches } => {
                    assert_eq!(acq, 1);
                    for batch in batches {
                        assert!(!batch.ids.is_empty());
                        assert!(
                            batch.ids.len() <= FETCH_BATCH,
                            "batch exceeded FETCH_BATCH: {}",
                            batch.ids.len()
                        );
                        for &raw_id in &batch.ids {
                            assert!(
                                inflight_ids.insert((batch.map, raw_id)),
                                "duplicate node id {:?} scheduled while already in-flight",
                                raw_id
                            );
                        }
                        inflight.insert(batch.id, batch);
                        assert!(
                            inflight.len() <= window,
                            "in-flight batches {} exceeded window {window}",
                            inflight.len()
                        );
                    }
                    // Answer all current depth-1 state batches with query_depth = 0.
                    let to_answer: Vec<AskBatch> = inflight
                        .values()
                        .filter(|b| b.map == MapKind::State)
                        .cloned()
                        .collect();
                    for batch in to_answer {
                        let ids: Vec<SHAMapNodeID> = batch
                            .ids
                            .iter()
                            .map(|b| SHAMapNodeID::from_bytes(b).unwrap())
                            .collect();
                        let reply = TMLedgerData::from_shamap_nodes(
                            hash,
                            header.ledger_seq,
                            TMLedgerInfoType::LiAsNode,
                            &state_map,
                            &ids,
                            0,
                            true,
                        )
                        .unwrap();
                        req_id += 1;
                        assert!(fetch
                            .try_submit(Command::Reply(Box::new(ReplyJob {
                                acq: 1,
                                peer: PeerId(1),
                                request: req_id,
                                map: MapKind::State,
                                batch: Some(batch.id),
                                nodes: reply.nodes,
                                window,
                            })))
                            .is_ok());
                        if let Some(removed) = inflight.remove(&batch.id) {
                            for raw_id in removed.ids {
                                inflight_ids.remove(&(removed.map, raw_id));
                            }
                        }
                        state_depth1_answered = true;
                    }
                }
                FetchEvent::ReplyAcked { .. } => {}
                other => panic!(
                    "unexpected event during setup: {:?}",
                    std::mem::discriminant(&other)
                ),
            }
        }

        // Step 2: Drain depth-2 asks WITHOUT answering them; verify window cap and strict disjointness.
        let mut drained_batches = Vec::new();
        while inflight.len() < window {
            let ev = tokio::time::timeout(Duration::from_secs(2), fetch.next_event())
                .await
                .expect("timed out waiting for depth-2 asks")
                .expect("coordinator closed");
            if let FetchEvent::Asks { batches, .. } = ev {
                for batch in batches {
                    assert!(batch.ids.len() <= FETCH_BATCH);
                    for &raw_id in &batch.ids {
                        assert!(
                            inflight_ids.insert((batch.map, raw_id)),
                            "duplicate node id scheduled across concurrent batches"
                        );
                    }
                    drained_batches.push(batch.clone());
                    inflight.insert(batch.id, batch);
                    assert!(
                        inflight.len() <= window,
                        "in-flight batches {} exceeded window {window}",
                        inflight.len()
                    );
                }
            }
        }
        assert_eq!(inflight.len(), window);

        // Step 3: Sending Want while window is full must NOT emit extra batches.
        assert!(fetch.try_submit(Command::Want { acq: 1, window }).is_ok());
        let extra = tokio::time::timeout(Duration::from_millis(120), fetch.next_event()).await;
        assert!(
            extra.is_err(),
            "coordinator emitted work while in-flight window was full"
        );

        // Step 4: Release one timed-out batch -> coordinator re-schedules while preserving window & disjointness.
        let released_batch = drained_batches[0].clone();
        for raw_id in &released_batch.ids {
            inflight_ids.remove(&(released_batch.map, *raw_id));
        }
        inflight.remove(&released_batch.id);
        assert!(fetch
            .try_submit(Command::ReleaseBatch {
                acq: 1,
                batch: released_batch.id,
            })
            .is_ok());

        let ev = tokio::time::timeout(Duration::from_secs(2), fetch.next_event())
            .await
            .expect("timed out waiting for replacement batch after ReleaseBatch")
            .expect("coordinator closed");
        match ev {
            FetchEvent::Asks { acq, batches } => {
                assert_eq!(acq, 1);
                assert_eq!(batches.len(), 1);
                let replacement = &batches[0];
                assert!(replacement.ids.len() <= FETCH_BATCH);
                for &raw_id in &replacement.ids {
                    assert!(
                        inflight_ids.insert((replacement.map, raw_id)),
                        "replacement batch overlapped still-reserved batch"
                    );
                }
                inflight.insert(replacement.id, replacement.clone());
                assert!(inflight.len() <= window);
            }
            _ => panic!("expected replacement AskBatch after ReleaseBatch"),
        }
    }

    #[tokio::test]
    async fn fail_closed_on_corrupt_root_and_shard_replies_and_abort() {
        let (header, hash, state_map, tx_map) = build_synthetic_ledger(32);
        let mut fetch = FetchHandle::start(&FetchOptions {
            workers: Some(2),
            before_apply: None,
        });

        // Start WITHOUT roots so coordinator awaits both roots.
        fetch.submit_control(Command::Begin(Box::new(BeginFetch {
            acq: 7,
            hash,
            header: header.clone(),
            base: None,
            external_base: None,
            state_root: None,
            tx_root: None,
            local: None,
            window: 2,
        })));

        // Wait for root ask.
        let root_batch = loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), fetch.next_event())
                .await
                .expect("timed out waiting for root ask")
                .expect("coordinator closed");
            if let FetchEvent::Asks { batches, .. } = ev {
                if let Some(b) = batches.into_iter().find(|b| b.map == MapKind::State) {
                    break b;
                }
            }
        };

        // Send garbage root node -> must ack with bad_peer=true, applied=0 (fail-closed).
        assert!(fetch
            .try_submit(Command::Reply(Box::new(ReplyJob {
                acq: 7,
                peer: PeerId(99),
                request: 1,
                map: MapKind::State,
                batch: Some(root_batch.id),
                nodes: vec![TMLedgerNode {
                    nodedata: vec![0xDE, 0xAD, 0xBE, 0xEF],
                    nodeid: Some(SHAMapNodeID::root().to_bytes().to_vec()),
                    id: None,
                    depth: None,
                }],
                window: 2,
            })))
            .is_ok());

        loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), fetch.next_event())
                .await
                .expect("timed out waiting for corrupt root ack")
                .expect("coordinator closed");
            match ev {
                FetchEvent::ReplyAcked {
                    acq,
                    peer,
                    request,
                    applied,
                    bad_peer,
                    ..
                } => {
                    assert_eq!(acq, 7);
                    assert_eq!(peer, PeerId(99));
                    assert_eq!(request, 1);
                    assert_eq!(applied, 0);
                    assert!(bad_peer, "corrupt root reply must flag bad_peer");
                    break;
                }
                FetchEvent::Finished(_) => panic!("corrupt root must never finish fetch"),
                _ => {}
            }
        }

        // Now install valid state root, then send corrupt child node to a shard.
        let base_msg =
            TMLedgerData::from_ledger_base(&header, Some(&state_map), Some(&tx_map), Some(1))
                .unwrap();
        let (_, state_root_wire, _) = base_msg.decode_base_header().unwrap();
        assert!(fetch
            .try_submit(Command::Reply(Box::new(ReplyJob {
                acq: 7,
                peer: PeerId(1),
                request: 2,
                map: MapKind::State,
                batch: None,
                nodes: vec![TMLedgerNode {
                    nodedata: state_root_wire.unwrap().to_vec(),
                    nodeid: Some(SHAMapNodeID::root().to_bytes().to_vec()),
                    id: None,
                    depth: None,
                }],
                window: 2,
            })))
            .is_ok());

        // Wait for valid root ack, then send corrupt child node under branch 0.
        let child0 = SHAMapNodeID::root().child(0).unwrap();
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), fetch.next_event())
                .await
                .expect("timed out waiting for valid root ack")
                .expect("coordinator closed");
            if let FetchEvent::ReplyAcked {
                request: 2,
                applied,
                bad_peer,
                ..
            } = ev
            {
                assert_eq!(applied, 1);
                assert!(!bad_peer);
                break;
            }
        }

        // Take a validly-framed wire node for `child0` and corrupt its payload so its hash mismatches.
        let mut corrupt_reply = TMLedgerData::from_shamap_nodes(
            hash,
            header.ledger_seq,
            TMLedgerInfoType::LiAsNode,
            &state_map,
            &[child0],
            0,
            true,
        )
        .unwrap();
        assert!(!corrupt_reply.nodes.is_empty());
        corrupt_reply.nodes[0].nodedata[0] ^= 0xFF;

        assert!(fetch
            .try_submit(Command::Reply(Box::new(ReplyJob {
                acq: 7,
                peer: PeerId(99),
                request: 3,
                map: MapKind::State,
                batch: None,
                nodes: corrupt_reply.nodes,
                window: 2,
            })))
            .is_ok());

        loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), fetch.next_event())
                .await
                .expect("timed out waiting for corrupt shard ack")
                .expect("coordinator closed");
            match ev {
                FetchEvent::ReplyAcked {
                    request: 3,
                    applied,
                    unused,
                    bad_peer,
                    ..
                } => {
                    assert_eq!(applied, 0);
                    assert!(
                        bad_peer || unused >= 1,
                        "corrupt shard reply must be rejected (applied=0, bad_peer={bad_peer}, unused={unused})"
                    );
                    break;
                }
                FetchEvent::Finished(_) => panic!("corrupt shard must never finish fetch"),
                _ => {}
            }
        }

        // Abort acquisition -> CancelRegistry immediately records abort, stale commands ignored.
        fetch.submit_control(Command::Abort { acq: 7 });
        assert!(fetch.cancel.is_aborted(7));
        assert!(fetch
            .try_submit(Command::Want { acq: 7, window: 4 })
            .is_ok());
        let after_abort =
            tokio::time::timeout(Duration::from_millis(120), fetch.next_event()).await;
        if let Ok(Some(FetchEvent::Finished(_))) = after_abort {
            panic!("aborted acquisition must never finish");
        }
    }

    #[tokio::test]
    async fn complete_round_trip_clamps_zero_window_and_workers_and_verifies_roots() {
        let (header, hash, state_map, tx_map) = build_synthetic_ledger(48);
        let base_msg =
            TMLedgerData::from_ledger_base(&header, Some(&state_map), Some(&tx_map), Some(1))
                .unwrap();
        let (_, state_root_wire, tx_root_wire) = base_msg.decode_base_header().unwrap();

        // workers=Some(0) clamps to 1; window=0 clamps to 1.
        let mut fetch = FetchHandle::start(&FetchOptions {
            workers: Some(0),
            before_apply: None,
        });
        assert_eq!(fetch.workers, 1);

        fetch.submit_control(Command::Begin(Box::new(BeginFetch {
            acq: 42,
            hash,
            header: header.clone(),
            base: None,
            external_base: None,
            state_root: state_root_wire.map(ToOwned::to_owned),
            tx_root: tx_root_wire.map(ToOwned::to_owned),
            local: None,
            window: 0,
        })));

        let mut req = 1u32;
        let finished = loop {
            let ev = tokio::time::timeout(Duration::from_secs(3), fetch.next_event())
                .await
                .expect("timed out waiting for completion")
                .expect("coordinator closed");
            match ev {
                FetchEvent::Asks { acq, batches } => {
                    assert_eq!(acq, 42);
                    assert!(
                        batches.len() <= 1,
                        "clamped window=1 must emit at most 1 batch"
                    );
                    for batch in batches {
                        let ids: Vec<SHAMapNodeID> = batch
                            .ids
                            .iter()
                            .map(|b| SHAMapNodeID::from_bytes(b).unwrap())
                            .collect();
                        let (tree, info_type) = match batch.map {
                            MapKind::State => (&state_map, TMLedgerInfoType::LiAsNode),
                            MapKind::Tx => (&tx_map, TMLedgerInfoType::LiTxNode),
                        };
                        let reply = TMLedgerData::from_shamap_nodes(
                            hash,
                            header.ledger_seq,
                            info_type,
                            tree,
                            &ids,
                            2,
                            true,
                        )
                        .unwrap();
                        req += 1;
                        assert!(fetch
                            .try_submit(Command::Reply(Box::new(ReplyJob {
                                acq: 42,
                                peer: PeerId(1),
                                request: req,
                                map: batch.map,
                                batch: Some(batch.id),
                                nodes: reply.nodes,
                                window: 1,
                            })))
                            .is_ok());
                    }
                }
                FetchEvent::ReplyAcked { bad_peer, .. } => {
                    assert!(!bad_peer);
                }
                FetchEvent::Finished(done) => break done,
                FetchEvent::Failed { reason, .. } => panic!("unexpected failure: {reason}"),
            }
        };

        assert_eq!(finished.acq, 42);
        assert_eq!(finished.hash, hash);
        assert_eq!(finished.state_map.root_hash(), header.account_hash);
        assert_eq!(finished.tx_map.root_hash(), header.tx_hash);
        assert!(finished.state_map.is_complete());
        assert!(finished.tx_map.is_complete());
    }

    #[test]
    fn cancel_registry_bounds_and_worker_mapping_invariants() {
        let reg = CancelRegistry::new();
        assert_eq!(reg.epoch(), 0);
        for id in 1..=2_200u64 {
            reg.abort(id);
            assert!(reg.is_aborted(id));
            assert_eq!(reg.epoch(), id);
        }
        // Eviction keeps aborted set bounded while preserving recent IDs.
        assert!(reg.aborted.read().unwrap().len() <= 2048);
        assert!(reg.is_aborted(2_200));

        // worker_for always maps into 0..workers for all branches and worker counts.
        for workers in 1..=MAX_WORKERS {
            for map in [MapKind::State, MapKind::Tx] {
                for branch in 0..BRANCH_FACTOR as u8 {
                    let w = worker_for(map, branch, workers);
                    assert!(
                        w < workers,
                        "worker_for({map:?}, {branch}, {workers}) = {w}"
                    );
                }
            }
        }
    }

    #[test]
    fn cgroup_memory_limit_parser_handles_v1_v2_and_unlimited() {
        assert_eq!(parse_cgroup_memory_limit_bytes("max\n"), None);
        assert_eq!(parse_cgroup_memory_limit_bytes(""), None);
        assert_eq!(parse_cgroup_memory_limit_bytes("0\n"), None);
        // cgroup v1 unlimited sentinel (~8 EiB)
        assert_eq!(
            parse_cgroup_memory_limit_bytes("9223372036854771712\n"),
            None
        );
        // 256 MiB & 4 GiB cgroup limits
        assert_eq!(
            parse_cgroup_memory_limit_bytes("268435456\n"),
            Some(268_435_456)
        );
        assert_eq!(
            parse_cgroup_memory_limit_bytes("4294967296"),
            Some(4_294_967_296)
        );
        assert_eq!(
            parse_cgroup_v2_rel_path("0::/system.slice/alphanet-350ms@1.service\n"),
            Some("system.slice/alphanet-350ms@1.service")
        );
        assert_eq!(parse_cgroup_v2_rel_path("0::/\n"), Some(""));
    }
}
