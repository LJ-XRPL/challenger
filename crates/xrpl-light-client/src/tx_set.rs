//! Proven transaction-set fetch (`LiTxNode`) for a quorum-validated ledger.
//!
//! Hubs speaking `XRPL/2.3` put a leaf's tree position in [`TMLedgerNode::depth`] and set
//! [`TMLedgerNode::id`] only on inner nodes. The walk resolves every node with
//! [`TMLedgerNode::resolve_node_id`], checks the node hash against the hash its parent
//! committed to, and accepts children that already arrived with a `query_depth: 1` reply
//! instead of asking for them again.
//!
//! The walk stops when every expected node is resolved. It fails after
//! [`Limits::max_stall_rounds`] rounds with no new node, or once [`Limits::deadline`] has
//! passed, including while a peer request is outstanding. After a round with no new node it
//! waits a jittered, growing backoff before asking again.
//! A leaf whose hash is valid but which is not `VL(tx) || VL(meta)` with a
//! `TransactionIndex` fails the whole fetch. Other rejects (bad id, undecodable bytes,
//! hash mismatch, unsolicited node) are counted on [`Stats`] and are not applied.

use std::collections::hash_map::{Entry, RandomState};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::hash::BuildHasher;
use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};
use thiserror::Error;
use xrpl_codec::{sf, STObject};
use xrpl_crypto::{sha512_half_prefixed, HashPrefix};
use xrpl_overlay::TMLedgerNode;
use xrpl_shamap::{DecodedNode, SHAMapKind, SHAMapNodeID, BRANCH_FACTOR};

/// Bounds for one transaction-set walk.
#[derive(Debug, Clone)]
pub(crate) struct Limits {
    /// Maximum node ids requested in one peer round.
    pub batch: usize,
    /// Consecutive rounds with no newly resolved node before the walk fails.
    pub max_stall_rounds: u32,
    /// Wall-clock cap for the whole walk, peer requests included.
    pub deadline: Duration,
    /// Wait after the first stalled round. Doubles per consecutive stall, up to
    /// [`Limits::max_backoff`], with up to 50% random jitter added.
    pub stall_backoff: Duration,
    /// Upper bound for one backoff wait, before jitter.
    pub max_backoff: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            batch: 64,
            max_stall_rounds: 8,
            deadline: Duration::from_secs(90),
            stall_backoff: Duration::from_millis(250),
            max_backoff: Duration::from_secs(4),
        }
    }
}

/// Counters for one walk. Nodes that are rejected are counted here and never applied.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct Stats {
    /// Peer rounds attempted.
    pub rounds: u32,
    /// Rounds that resolved nothing new.
    pub stall_rounds: u32,
    /// The `fetch` callback returned an error.
    pub fetch_errors: u32,
    /// Leaves parsed into transactions.
    pub leaf_ok: u64,
    /// A proven id arrived again.
    pub duplicate: u64,
    /// Nodes that never became children of a proven parent.
    pub unsolicited: u64,
    /// `nodedata` was not a SHAMap node.
    pub decode_fail: u64,
    /// The reply had no `nodeid`, `id`, or `depth`, or it did not resolve to a node id.
    pub bad_node_id: u64,
    /// Node hash differed from the hash its parent committed to.
    pub hash_mismatch: u64,
}

impl fmt::Display for Stats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rounds={} stall_rounds={} fetch_errors={} leaf_ok={} duplicate={} unsolicited={} decode_fail={} bad_node_id={} hash_mismatch={}",
            self.rounds,
            self.stall_rounds,
            self.fetch_errors,
            self.leaf_ok,
            self.duplicate,
            self.unsolicited,
            self.decode_fail,
            self.bad_node_id,
            self.hash_mismatch
        )
    }
}

/// Why a transaction-set walk stopped short of a proven set.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(crate) enum TxSetFail {
    /// `deadline` elapsed with nodes still unresolved.
    #[error("tx_set deadline {deadline:?} exceeded with {unresolved} node(s) unresolved")]
    Deadline {
        /// Configured deadline.
        deadline: Duration,
        /// Nodes still missing when the deadline fired.
        unresolved: usize,
    },
    /// Several rounds in a row produced no new proven node.
    #[error(
        "tx_set incomplete: no progress for {stalled} rounds, {unresolved} node(s) unresolved (last fetch error: {last_fetch_error})"
    )]
    Incomplete {
        /// Stall rounds observed.
        stalled: u32,
        /// Nodes still missing.
        unresolved: usize,
        /// Last peer or transport error, or `"none"` when the stall was local.
        last_fetch_error: String,
    },
    /// Hash matched, but the leaf is not a transaction with metadata.
    #[error("leaf {key} failed to parse: {source}")]
    LeafParse {
        /// Uppercase hex of the leaf key.
        key: String,
        /// Parse failure.
        #[source]
        source: LeafParseError,
    },
    /// A proven leaf was not a `TransactionWithMeta` item.
    #[error("unexpected leaf kind {kind:?} in the transaction map")]
    UnexpectedLeaf {
        /// Kind decoded from the wire node.
        kind: SHAMapKind,
    },
    /// Parent branch could not be turned into a child id.
    #[error("bad child id: {detail}")]
    BadChild {
        /// Underlying id error.
        detail: String,
    },
    /// Proven leaves do not have `TransactionIndex` `0..n-1` in order.
    #[error("TransactionIndex not contiguous: position {position} has index {index}")]
    IndexGap {
        /// Position after sorting by index.
        position: usize,
        /// Index stored on that transaction.
        index: u32,
    },
}

/// Failure to read `VL(tx) || VL(meta)` and its `TransactionIndex`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(crate) enum LeafParseError {
    /// Transaction VL prefix or body is truncated or illegal.
    #[error("bad tx VL: {0}")]
    TxVl(String),
    /// Metadata VL prefix or body is truncated or illegal.
    #[error("bad meta VL: {0}")]
    MetaVl(String),
    /// Bytes follow the metadata VL.
    #[error("{0} trailing byte(s) after metadata")]
    Trailing(usize),
    /// Leaf key is not `sha512_half(TXN\\0 || tx)`.
    #[error("leaf key is not the transaction id of its tx blob")]
    KeyMismatch,
    /// Metadata bytes are not a canonical `STObject`.
    #[error("metadata does not decode: {0}")]
    MetaDecode(String),
    /// Metadata has no `sfTransactionIndex`.
    #[error("metadata has no TransactionIndex")]
    MissingIndex,
}

/// One proven transaction and its metadata. The walk sorts these by [`TxEntry::index`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TxEntry {
    /// `sfTransactionIndex` from the metadata.
    pub index: u32,
    /// SHAMap key (`sha512_half(TXN\\0 || tx)`).
    pub key: [u8; 32],
    /// Raw signed transaction bytes, without the VL prefix.
    pub tx: Vec<u8>,
    /// Raw metadata object bytes, without the VL prefix.
    pub meta: Vec<u8>,
}

/// JSON result for the `tx_set` RPC. Blobs are uppercase hex of the raw bytes, with no VL prefix.
/// `close_time` is the ledger close time in seconds since the Ripple epoch (2000-01-01 UTC).
pub(crate) fn tx_set_success_json(
    ledger_index: u32,
    ledger_hash: &[u8; 32],
    transaction_hash: &[u8; 32],
    close_time: u32,
    validated: bool,
    entries: &[TxEntry],
    stats: &Stats,
) -> Value {
    let transactions: Vec<Value> = entries
        .iter()
        .map(|entry| {
            json!({
                "index": entry.index,
                "hash": hex::encode_upper(entry.key),
                "tx_blob": hex::encode_upper(&entry.tx),
                "meta_blob": hex::encode_upper(&entry.meta),
            })
        })
        .collect();
    json!({
        "status": "success",
        "validated": validated,
        "ledger_index": ledger_index,
        "ledger_hash": hex::encode_upper(ledger_hash),
        "transaction_hash": hex::encode_upper(transaction_hash),
        "close_time": close_time,
        "tx_count": entries.len(),
        "transactions": transactions,
        "fetch": stats,
    })
}

/// Parses a `TransactionWithMeta` leaf payload. Fails on anything other than `VL(tx) || VL(meta)`.
pub(crate) fn parse_tx_meta_leaf(
    key: &[u8; 32],
    payload: &[u8],
) -> Result<TxEntry, LeafParseError> {
    let mut cur = payload;
    let tx = xrpl_codec::read_vl(&mut cur)
        .map_err(|e| LeafParseError::TxVl(e.to_string()))?
        .to_vec();
    let meta = xrpl_codec::read_vl(&mut cur)
        .map_err(|e| LeafParseError::MetaVl(e.to_string()))?
        .to_vec();
    if !cur.is_empty() {
        return Err(LeafParseError::Trailing(cur.len()));
    }
    let id = sha512_half_prefixed(HashPrefix::TransactionId, &[&tx]);
    if id != *key {
        return Err(LeafParseError::KeyMismatch);
    }
    let index = STObject::from_bytes(&meta)
        .map_err(|e| LeafParseError::MetaDecode(e.to_string()))?
        .get_u32(&sf::TRANSACTION_INDEX)
        .ok_or(LeafParseError::MissingIndex)?;
    Ok(TxEntry {
        index,
        key: *key,
        tx,
        meta,
    })
}

/// Walks the transaction SHAMap rooted at `tx_root`.
///
/// `fetch` receives up to [`Limits::batch`] 33-byte node ids and returns whatever nodes the peer
/// sent. Extra, missing, or wrong nodes are counted. Only a node whose id was committed by a
/// proven parent and whose hash matches that commitment is applied.
pub(crate) async fn fetch_tx_set<F, Fut>(
    tx_root: [u8; 32],
    limits: &Limits,
    stats: &mut Stats,
    mut fetch: F,
) -> Result<Vec<TxEntry>, TxSetFail>
where
    F: FnMut(Vec<[u8; 33]>) -> Fut,
    Fut: Future<Output = Result<Vec<TMLedgerNode>, String>>,
{
    if tx_root == [0u8; 32] {
        return Ok(Vec::new());
    }
    let deadline = tokio::time::Instant::now() + limits.deadline;
    let mut walk = Walk::new(tx_root);
    let mut stalled = 0u32;
    let mut last_fetch_error: Option<String> = None;
    let batch_limit = limits.batch.max(1);

    while !walk.queue.is_empty() {
        if stalled >= limits.max_stall_rounds {
            return Err(incomplete(stalled, walk.unresolved(), last_fetch_error));
        }
        if stalled > 0 {
            let wait = stall_backoff(limits, stalled);
            if tokio::time::Instant::now() + wait >= deadline {
                return Err(deadline_exceeded(limits, &walk));
            }
            tokio::time::sleep(wait).await;
        }

        let mut batch = Vec::with_capacity(batch_limit);
        let mut seen_in_batch = HashSet::new();
        while batch.len() < batch_limit {
            let Some(id) = walk.queue.pop_front() else {
                break;
            };
            if !walk.resolved.contains(&id) && seen_in_batch.insert(id) {
                batch.push(id);
            }
        }
        if batch.is_empty() {
            continue;
        }

        stats.rounds += 1;
        let resolved_before = walk.resolved.len();
        let request = fetch(batch.iter().map(SHAMapNodeID::to_bytes).collect());
        match tokio::time::timeout_at(deadline, request).await {
            Err(_elapsed) => return Err(deadline_exceeded(limits, &walk)),
            Ok(Err(e)) => {
                stats.fetch_errors += 1;
                last_fetch_error = Some(e);
            }
            Ok(Ok(nodes)) => absorb_reply(&mut walk, &nodes, stats)?,
        }
        for id in batch {
            if !walk.resolved.contains(&id) {
                walk.queue.push_back(id);
            }
        }
        if walk.resolved.len() == resolved_before {
            stalled += 1;
            stats.stall_rounds += 1;
        } else {
            stalled = 0;
        }
    }

    if walk.resolved.len() != walk.expected.len() {
        return Err(incomplete(stalled, walk.unresolved(), last_fetch_error));
    }
    walk.finish()
}

/// Backoff before the round that follows `stalled` consecutive stalled rounds:
/// `stall_backoff * 2^(stalled - 1)`, capped at `max_backoff`, plus up to 50% jitter.
fn stall_backoff(limits: &Limits, stalled: u32) -> Duration {
    let base = limits
        .stall_backoff
        .saturating_mul(1u32 << stalled.saturating_sub(1).min(16))
        .min(limits.max_backoff);
    let jitter_ms = u64::try_from(base.as_millis() / 2).unwrap_or(u64::MAX);
    if jitter_ms == 0 {
        return base;
    }
    let rand = RandomState::new().hash_one(stalled);
    base + Duration::from_millis(rand % (jitter_ms + 1))
}

fn deadline_exceeded(limits: &Limits, walk: &Walk) -> TxSetFail {
    TxSetFail::Deadline {
        deadline: limits.deadline,
        unresolved: walk.unresolved(),
    }
}

fn incomplete(stalled: u32, unresolved: usize, last_fetch_error: Option<String>) -> TxSetFail {
    TxSetFail::Incomplete {
        stalled,
        unresolved,
        last_fetch_error: last_fetch_error.unwrap_or_else(|| "none".to_owned()),
    }
}

fn absorb_reply(
    walk: &mut Walk,
    nodes: &[TMLedgerNode],
    stats: &mut Stats,
) -> Result<(), TxSetFail> {
    let mut pending = classify_nodes(nodes, stats);
    loop {
        let mut progressed = false;
        let mut later = Vec::new();
        for (id, decoded) in pending {
            match walk.place(id, decoded, stats)? {
                Place::Pending(decoded) => later.push((id, decoded)),
                Place::Resolved => progressed = true,
                Place::Rejected => {}
            }
        }
        pending = later;
        if !progressed || pending.is_empty() {
            break;
        }
    }
    stats.unsolicited += pending.len() as u64;
    Ok(())
}

fn classify_nodes(nodes: &[TMLedgerNode], stats: &mut Stats) -> Vec<(SHAMapNodeID, DecodedNode)> {
    let mut pending = Vec::with_capacity(nodes.len());
    for node in nodes {
        let id = match node.resolve_node_id() {
            Ok(Some(id)) => id,
            Ok(None) | Err(_) => {
                stats.bad_node_id += 1;
                continue;
            }
        };
        match DecodedNode::from_wire_bytes(&node.nodedata) {
            Ok(decoded) => pending.push((id, decoded)),
            Err(_) => stats.decode_fail += 1,
        }
    }
    pending
}

enum Place {
    /// Child arrived before the parent that names it. Try again this round.
    Pending(DecodedNode),
    /// Hash matched and the node is now part of the proven set.
    Resolved,
    /// Counted and dropped (duplicate or hash mismatch).
    Rejected,
}

struct Walk {
    expected: HashMap<SHAMapNodeID, [u8; 32]>,
    resolved: HashSet<SHAMapNodeID>,
    queue: VecDeque<SHAMapNodeID>,
    entries: Vec<TxEntry>,
}

impl Walk {
    fn new(tx_root: [u8; 32]) -> Self {
        let mut expected = HashMap::new();
        let mut queue = VecDeque::new();
        expected.insert(SHAMapNodeID::root(), tx_root);
        queue.push_back(SHAMapNodeID::root());
        Self {
            expected,
            resolved: HashSet::new(),
            queue,
            entries: Vec::new(),
        }
    }

    fn unresolved(&self) -> usize {
        self.expected.len().saturating_sub(self.resolved.len())
    }

    fn place(
        &mut self,
        id: SHAMapNodeID,
        decoded: DecodedNode,
        stats: &mut Stats,
    ) -> Result<Place, TxSetFail> {
        if self.resolved.contains(&id) {
            stats.duplicate += 1;
            return Ok(Place::Rejected);
        }
        let Some(&want) = self.expected.get(&id) else {
            return Ok(Place::Pending(decoded));
        };
        if decoded.hash() != want {
            stats.hash_mismatch += 1;
            return Ok(Place::Rejected);
        }
        if matches!(decoded, DecodedNode::InnerV2 { .. }) {
            stats.hash_mismatch += 1;
            return Ok(Place::Rejected);
        }
        self.resolved.insert(id);
        match decoded {
            DecodedNode::Inner { child_hashes, .. } => {
                self.enqueue_children(id, &child_hashes)?;
                Ok(Place::Resolved)
            }
            DecodedNode::InnerV2 { .. } => Ok(Place::Rejected),
            DecodedNode::Leaf {
                kind, key, data, ..
            } => {
                if kind != SHAMapKind::TransactionWithMeta {
                    return Err(TxSetFail::UnexpectedLeaf { kind });
                }
                match parse_tx_meta_leaf(&key, &data) {
                    Ok(entry) => {
                        stats.leaf_ok += 1;
                        self.entries.push(entry);
                        Ok(Place::Resolved)
                    }
                    Err(source) => Err(TxSetFail::LeafParse {
                        key: hex::encode_upper(key),
                        source,
                    }),
                }
            }
        }
    }

    fn enqueue_children(
        &mut self,
        id: SHAMapNodeID,
        child_hashes: &[[u8; 32]; BRANCH_FACTOR],
    ) -> Result<(), TxSetFail> {
        for (branch, hash) in (0u8..).zip(child_hashes) {
            if *hash == [0u8; 32] {
                continue;
            }
            let child = id.child(branch).map_err(|e| TxSetFail::BadChild {
                detail: e.to_string(),
            })?;
            // A child id has exactly one parent, and a parent is applied once, so the
            // slot is always vacant here.
            if let Entry::Vacant(slot) = self.expected.entry(child) {
                slot.insert(*hash);
                self.queue.push_back(child);
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<TxEntry>, TxSetFail> {
        self.entries.sort_by_key(|entry| entry.index);
        for (position, entry) in self.entries.iter().enumerate() {
            if usize::try_from(entry.index) != Ok(position) {
                return Err(TxSetFail::IndexGap {
                    position,
                    index: entry.index,
                });
            }
        }
        Ok(self.entries)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::time::Instant;

    use super::*;
    use xrpl_shamap::SHAMap;

    fn fast_limits() -> Limits {
        Limits {
            deadline: Duration::from_secs(15),
            stall_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(4),
            ..Limits::default()
        }
    }

    fn meta(index: u32) -> Vec<u8> {
        let mut obj = STObject::new();
        obj.set_u32(sf::TRANSACTION_INDEX, index).unwrap();
        obj.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
        obj.to_bytes().unwrap()
    }

    fn payload(tx: &[u8], meta_bytes: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        xrpl_codec::write_vl(tx, &mut data).unwrap();
        xrpl_codec::write_vl(meta_bytes, &mut data).unwrap();
        data
    }

    fn tx_id(tx: &[u8]) -> [u8; 32] {
        sha512_half_prefixed(HashPrefix::TransactionId, &[tx])
    }

    fn synthetic(n: u32) -> (SHAMap, Vec<TxEntry>) {
        let mut map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        let mut want = Vec::new();
        for i in 0..n {
            let tx = format!("synthetic-tx-{i:06}-padding-to-look-like-a-blob").into_bytes();
            let meta_bytes = meta(i);
            let key = tx_id(&tx);
            map.insert(key, payload(&tx, &meta_bytes)).unwrap();
            want.push(TxEntry {
                index: i,
                key,
                tx,
                meta: meta_bytes,
            });
        }
        (map, want)
    }

    /// `fat_depth` is the `query_depth` passed to `SHAMap::get_node_fat`.
    /// `v2_3` selects depth-addressed leaves (`true`) or legacy `nodeid` (`false`).
    fn serve(
        map: &SHAMap,
        ids: &[[u8; 33]],
        fat_depth: u32,
        v2_3: bool,
        mutate: &dyn Fn(&SHAMapNodeID, &mut Vec<u8>) -> bool,
    ) -> Vec<TMLedgerNode> {
        let mut out = Vec::new();
        for raw in ids {
            let id = SHAMapNodeID::from_bytes(raw).unwrap();
            for (nid, mut bytes) in map.get_node_fat(&id, fat_depth, true).unwrap() {
                if !mutate(&nid, &mut bytes) {
                    continue;
                }
                out.push(TMLedgerNode::from_shamap_node(&nid, bytes, v2_3));
            }
        }
        out
    }

    fn run(
        map: &SHAMap,
        limits: &Limits,
        fat_depth: u32,
        v2_3: bool,
        mutate: &dyn Fn(&SHAMapNodeID, &mut Vec<u8>) -> bool,
    ) -> (Result<Vec<TxEntry>, TxSetFail>, Stats) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut stats = Stats::default();
        let res = rt.block_on(fetch_tx_set(map.root_hash(), limits, &mut stats, |ids| {
            let nodes = serve(map, &ids, fat_depth, v2_3, mutate);
            async move { Ok(nodes) }
        }));
        (res, stats)
    }

    fn assert_same(got: &[TxEntry], want: &[TxEntry]) {
        assert_eq!(got.len(), want.len());
        for (got, want) in got.iter().zip(want) {
            assert_eq!(got, want);
        }
    }

    #[test]
    fn depth_addressed_leaf_resolves_through_node_id() {
        let (map, want) = synthetic(8);
        let nodes = map.get_node_fat(&SHAMapNodeID::root(), 64, true).unwrap();
        let mut leaves = 0u32;
        for (nid, bytes) in nodes {
            let wire = TMLedgerNode::from_shamap_node(&nid, bytes.clone(), true);
            let decoded = DecodedNode::from_wire_bytes(&bytes).unwrap();
            if matches!(decoded, DecodedNode::Leaf { .. }) {
                leaves += 1;
                assert!(wire.id.is_none());
                assert!(wire.nodeid.is_none());
                assert_eq!(wire.depth, Some(u32::from(nid.depth())));
            } else {
                assert!(wire.depth.is_none());
                assert_eq!(wire.id.as_deref(), Some(nid.to_bytes().as_slice()));
            }
            assert_eq!(wire.resolve_node_id().unwrap().unwrap(), nid);
        }
        assert_eq!(leaves, 8);

        let (res, stats) = run(&map, &fast_limits(), 1, true, &|_, _| true);
        assert_same(&res.expect("depth-addressed walk"), &want);
        assert_eq!(stats.leaf_ok, 8);
        assert_eq!(
            stats.bad_node_id + stats.decode_fail + stats.hash_mismatch,
            0
        );
    }

    #[test]
    fn legacy_nodeid_leaves_still_round_trip() {
        let (map, want) = synthetic(8);
        let (res, stats) = run(&map, &fast_limits(), 1, false, &|_, _| true);
        assert_same(&res.expect("legacy nodeid walk"), &want);
        assert_eq!(stats.leaf_ok, 8);
        assert_eq!(stats.bad_node_id + stats.decode_fail, 0);
    }

    #[test]
    fn already_returned_query_depth_children_are_not_requested_again() {
        let (map, want) = synthetic(40);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut stats = Stats::default();
        let seen = RefCell::new(HashSet::<[u8; 33]>::new());
        let repeats = Cell::new(0u32);
        let res = rt.block_on(fetch_tx_set(
            map.root_hash(),
            &fast_limits(),
            &mut stats,
            |ids| {
                for id in &ids {
                    if seen.borrow().contains(id) {
                        repeats.set(repeats.get() + 1);
                    }
                }
                let nodes = serve(&map, &ids, 1, true, &|_, _| true);
                for node in &nodes {
                    if let Ok(Some(id)) = node.resolve_node_id() {
                        seen.borrow_mut().insert(id.to_bytes());
                    }
                }
                async move { Ok(nodes) }
            },
        ));
        assert_same(&res.expect("query_depth walk"), &want);
        assert_eq!(
            repeats.get(),
            0,
            "a node that already arrived was requested again"
        );
        assert!(stats.rounds >= 1);
    }

    #[test]
    fn walk_continues_past_the_old_32_round_cap() {
        // One node per round and no piggybacked children: the old `for _ in 0..32` cap stops here.
        let (map, want) = synthetic(48);
        let limits = Limits {
            batch: 1,
            ..fast_limits()
        };
        let (res, stats) = run(&map, &limits, 0, true, &|_, _| true);
        assert_same(&res.expect("long walk"), &want);
        assert!(
            stats.rounds > 32,
            "expected a walk longer than the old cap, rounds={}",
            stats.rounds
        );
    }

    #[test]
    fn omitted_leaf_errors_instead_of_a_short_set() {
        let (map, want) = synthetic(24);
        let victim = want[7].key;
        let limits = Limits {
            max_stall_rounds: 3,
            ..fast_limits()
        };
        let (res, stats) = run(&map, &limits, 1, true, &|_id, bytes| {
            !matches!(
                DecodedNode::from_wire_bytes(bytes),
                Ok(DecodedNode::Leaf { key, .. }) if key == victim
            )
        });
        let err = res.expect_err("missing leaf must fail the fetch");
        assert!(matches!(err, TxSetFail::Incomplete { .. }), "{err}");
        assert!(stats.stall_rounds >= 3);
        assert!(stats.leaf_ok < 24);
    }

    #[test]
    fn hash_mismatch_is_counted_and_fails_closed() {
        let (map, want) = synthetic(16);
        let victim = want[3].key;
        let limits = Limits {
            max_stall_rounds: 3,
            ..fast_limits()
        };
        let (res, stats) = run(&map, &limits, 1, true, &|_id, bytes| {
            if matches!(
                DecodedNode::from_wire_bytes(bytes),
                Ok(DecodedNode::Leaf { key, .. }) if key == victim
            ) && bytes.len() > 4
            {
                bytes[3] ^= 0x01;
            }
            true
        });
        assert!(res.is_err());
        assert!(stats.hash_mismatch > 0, "{stats}");
    }

    #[test]
    fn undecodable_depth_leaf_is_counted_and_not_applied() {
        let (map, _) = synthetic(8);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut stats = Stats::default();
        let limits = Limits {
            max_stall_rounds: 2,
            ..fast_limits()
        };
        let res = rt.block_on(fetch_tx_set(map.root_hash(), &limits, &mut stats, |ids| {
            let mut nodes = serve(&map, &ids, 1, true, &|_, _| true);
            if let Some(leaf) = nodes.iter_mut().find(|n| n.depth.is_some()) {
                if let Some(last) = leaf.nodedata.last_mut() {
                    *last ^= 0xff;
                }
            }
            async move { Ok(nodes) }
        }));
        assert!(res.is_err());
        assert!(stats.bad_node_id > 0, "{stats}");
    }

    #[test]
    fn missing_node_id_is_counted_and_not_applied() {
        let (map, _) = synthetic(4);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut stats = Stats::default();
        let limits = Limits {
            max_stall_rounds: 2,
            ..fast_limits()
        };
        let res = rt.block_on(fetch_tx_set(map.root_hash(), &limits, &mut stats, |ids| {
            let mut nodes = serve(&map, &ids, 1, true, &|_, _| true);
            for node in &mut nodes {
                node.id = None;
                node.nodeid = None;
                node.depth = None;
            }
            async move { Ok(nodes) }
        }));
        let err = res.expect_err("nodes with no id must not be applied");
        assert!(matches!(err, TxSetFail::Incomplete { .. }), "{err}");
        assert!(stats.bad_node_id > 0, "{stats}");
        assert_eq!(stats.leaf_ok, 0);
    }

    #[test]
    fn hash_valid_unparseable_leaf_fails_closed() {
        let (mut map, _) = synthetic(6);
        let tx = b"tx-with-no-metadata".to_vec();
        let key = tx_id(&tx);
        let mut data = Vec::new();
        xrpl_codec::write_vl(&tx, &mut data).unwrap();
        map.insert(key, data).unwrap();
        let (res, _) = run(&map, &fast_limits(), 1, true, &|_, _| true);
        let err = res.expect_err("unparseable leaf");
        assert!(
            matches!(
                err,
                TxSetFail::LeafParse {
                    source: LeafParseError::MetaVl(_),
                    ..
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn leaf_key_that_is_not_the_tx_id_fails_closed() {
        let (mut map, _) = synthetic(4);
        let tx = b"tx-under-the-wrong-key".to_vec();
        let mut key = tx_id(&tx);
        key[0] ^= 0xff;
        let meta_bytes = meta(99);
        map.insert(key, payload(&tx, &meta_bytes)).unwrap();
        let (res, _) = run(&map, &fast_limits(), 1, true, &|_, _| true);
        let err = res.expect_err("key mismatch");
        assert!(
            matches!(
                err,
                TxSetFail::LeafParse {
                    source: LeafParseError::KeyMismatch,
                    ..
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn trailing_bytes_and_missing_index_fail_the_parser() {
        let tx = b"parser-unit-tx-bytes".to_vec();
        let key = tx_id(&tx);
        let meta_bytes = meta(3);
        let mut body = payload(&tx, &meta_bytes);
        body.push(0x00);
        assert!(matches!(
            parse_tx_meta_leaf(&key, &body),
            Err(LeafParseError::Trailing(1))
        ));

        let mut no_index = STObject::new();
        no_index.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
        let bare = payload(&tx, &no_index.to_bytes().unwrap());
        assert!(matches!(
            parse_tx_meta_leaf(&key, &bare),
            Err(LeafParseError::MissingIndex)
        ));
    }

    #[test]
    fn index_gap_fails_closed() {
        let (mut map, _) = synthetic(3);
        let tx = b"gap-tx-skipping-an-index".to_vec();
        let key = tx_id(&tx);
        map.insert(key, payload(&tx, &meta(5))).unwrap();
        let (res, stats) = run(&map, &fast_limits(), 1, true, &|_, _| true);
        let err = res.expect_err("index gap");
        assert!(matches!(err, TxSetFail::IndexGap { .. }), "{err}");
        assert!(stats.leaf_ok >= 4);
    }

    #[test]
    fn flaky_peer_is_retried_until_the_set_is_proven() {
        let (map, want) = synthetic(20);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut stats = Stats::default();
        let mut n = 0u32;
        let res = rt.block_on(fetch_tx_set(
            map.root_hash(),
            &fast_limits(),
            &mut stats,
            |ids| {
                n += 1;
                // The first round fails. A `query_depth: 1` reply can finish the tree on the next
                // round, so a later modulo would never fire.
                let result = if n == 1 {
                    Err("timeout".to_owned())
                } else {
                    Ok(serve(&map, &ids, 1, true, &|_, _| true))
                };
                async move { result }
            },
        ));
        assert_same(&res.expect("retry"), &want);
        assert_eq!(stats.fetch_errors, 1);
        assert!(stats.rounds > 1);
    }

    #[test]
    fn empty_root_is_an_empty_set() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut stats = Stats::default();
        let res = rt.block_on(fetch_tx_set(
            [0u8; 32],
            &fast_limits(),
            &mut stats,
            |_ids| async { Ok(Vec::new()) },
        ));
        assert!(res.unwrap().is_empty());
        assert_eq!(stats.rounds, 0);
    }

    #[test]
    fn deadline_fires_while_a_peer_request_is_outstanding() {
        let (map, _) = synthetic(4);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let limits = Limits {
            deadline: Duration::from_millis(150),
            ..fast_limits()
        };
        let mut stats = Stats::default();
        let started = Instant::now();
        let res = rt.block_on(fetch_tx_set(map.root_hash(), &limits, &mut stats, |_ids| {
            std::future::pending::<Result<Vec<TMLedgerNode>, String>>()
        }));
        let err = res.expect_err("a peer that never answers must hit the deadline");
        assert!(matches!(err, TxSetFail::Deadline { .. }), "{err}");
        assert_eq!(stats.rounds, 1);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn stall_backoff_grows_is_capped_and_jittered_within_half() {
        let limits = Limits {
            stall_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(400),
            ..Limits::default()
        };
        for _ in 0..50 {
            for (stalled, base_ms) in [(1u32, 100u64), (2, 200), (3, 400), (4, 400), (30, 400)] {
                let wait = stall_backoff(&limits, stalled);
                let base = Duration::from_millis(base_ms);
                assert!(
                    wait >= base && wait <= base + base / 2,
                    "stalled={stalled} wait={wait:?}"
                );
            }
        }
    }

    #[test]
    fn instant_peer_errors_are_spaced_by_the_backoff() {
        let (map, _) = synthetic(4);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let limits = Limits {
            max_stall_rounds: 4,
            stall_backoff: Duration::from_millis(20),
            max_backoff: Duration::from_secs(1),
            ..fast_limits()
        };
        let mut stats = Stats::default();
        let started = Instant::now();
        let res = rt.block_on(fetch_tx_set(
            map.root_hash(),
            &limits,
            &mut stats,
            |_ids| async { Err("peer busy".to_owned()) },
        ));
        let err = res.expect_err("a peer that always errors must fail");
        assert!(matches!(err, TxSetFail::Incomplete { .. }), "{err}");
        assert_eq!(stats.rounds, 4);
        assert_eq!(stats.fetch_errors, 4);
        // Waits before rounds 2, 3 and 4: at least 20 + 40 + 80 ms.
        assert!(
            started.elapsed() >= Duration::from_millis(140),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn backoff_that_would_pass_the_deadline_fails_without_sleeping() {
        let (map, _) = synthetic(4);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let limits = Limits {
            deadline: Duration::from_millis(100),
            stall_backoff: Duration::from_secs(10),
            max_backoff: Duration::from_secs(10),
            ..fast_limits()
        };
        let mut stats = Stats::default();
        let started = Instant::now();
        let res = rt.block_on(fetch_tx_set(
            map.root_hash(),
            &limits,
            &mut stats,
            |_ids| async { Err("peer busy".to_owned()) },
        ));
        assert!(matches!(res, Err(TxSetFail::Deadline { .. })));
        assert_eq!(stats.rounds, 1);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn mainnet_ledger_fixture_round_trips_depth_addressed_leaves() {
        let fx: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/ledger_108783439_txset.json"
        ))
        .unwrap();
        let mut map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        for pair in fx["txs"].as_array().unwrap() {
            let tx = hex::decode(pair[0].as_str().unwrap()).unwrap();
            let meta_bytes = hex::decode(pair[1].as_str().unwrap()).unwrap();
            map.insert(tx_id(&tx), payload(&tx, &meta_bytes)).unwrap();
        }
        assert_eq!(
            hex::encode_upper(map.root_hash()),
            fx["transaction_hash"].as_str().unwrap()
        );
        let (res, stats) = run(&map, &fast_limits(), 1, true, &|_, _| true);
        let txs = res.expect("fixture walk");
        assert_eq!(txs.len(), fx["txs"].as_array().unwrap().len());
        assert!(txs.iter().enumerate().all(|(i, e)| e.index as usize == i));
        assert_eq!(stats.leaf_ok, txs.len() as u64);
        assert_eq!(stats.bad_node_id + stats.hash_mismatch, 0);
    }

    #[test]
    fn tx_set_success_json_uses_uppercase_raw_blobs() {
        let entry = TxEntry {
            index: 3,
            key: [0xab; 32],
            tx: vec![0x12, 0x34],
            meta: vec![0xde, 0xad],
        };
        let stats = Stats {
            rounds: 2,
            leaf_ok: 1,
            ..Stats::default()
        };
        let value = tx_set_success_json(
            7,
            &[0x11; 32],
            &[0xcd; 32],
            850_000_000,
            true,
            &[entry],
            &stats,
        );
        assert_eq!(value["status"], "success");
        assert_eq!(value["validated"], true);
        assert_eq!(value["ledger_index"], 7);
        assert_eq!(value["ledger_hash"], "11".repeat(32));
        assert_eq!(value["transaction_hash"], "CD".repeat(32));
        assert_eq!(value["close_time"], 850_000_000);
        assert_eq!(value["tx_count"], 1);
        assert_eq!(value["transactions"][0]["index"], 3);
        assert_eq!(value["transactions"][0]["hash"], "AB".repeat(32));
        assert_eq!(value["transactions"][0]["tx_blob"], "1234");
        assert_eq!(value["transactions"][0]["meta_blob"], "DEAD");
        assert_eq!(value["fetch"]["rounds"], 2);
        assert_eq!(value["fetch"]["leaf_ok"], 1);
    }
}
