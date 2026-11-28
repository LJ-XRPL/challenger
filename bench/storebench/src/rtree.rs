//! rippled's storage layout: a SHAMap whose every node (inner and leaf) is a
//! content-addressed node object in a key/value node store, keyed by the node
//! hash, fetched through a tree-node cache.
//!
//! What is stored per node is exactly what rippled's
//! `SHAMapTreeNode::serializeWithPrefix` produces:
//!   inner: `MIN\0` + 16 x 32-byte child hashes (zero = empty)   (516 bytes)
//!   leaf:  `MLN\0` + item data + 32-byte key
//! and the node hash is `sha512Half` of those bytes, so the store key is the
//! hash of the stored payload. Tree operations mirror `SHAMap::addGiveItem`,
//! `updateGiveItem`, `delItem` (+ `onlyBelow`), `walkTowardsKey`,
//! `upperBound`, `flushDirty` and `getNodeFat`.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use rayon::prelude::*;
use serde_json::{json, Value};
use xrpl_crypto::sha512_half;

use crate::backend::{NodeBackend, NodeObject, TYPE_ACCOUNT_NODE, TYPE_LEDGER};
use crate::cache::{InnerNode, LeafNode, Node, NodeCache};
use crate::data::Change;
use crate::util::{common_nibbles, nibble, Hash, Key, ZERO};

const PREFIX_INNER: &[u8; 4] = b"MIN\0";
const PREFIX_LEAF: &[u8; 4] = b"MLN\0";
const PREFIX_LEDGER: &[u8; 4] = b"LWR\0";

/// `SHAMapInnerNode::serializeWithPrefix`.
pub fn serialize_inner(hashes: &[Hash; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(516);
    out.extend_from_slice(PREFIX_INNER);
    for h in hashes {
        out.extend_from_slice(h);
    }
    out
}

/// `SHAMapAccountStateLeafNode::serializeWithPrefix`.
pub fn serialize_leaf(key: &Key, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len() + 32);
    out.extend_from_slice(PREFIX_LEAF);
    out.extend_from_slice(data);
    out.extend_from_slice(key);
    out
}

/// `SHAMapTreeNode::makeFromPrefix` for state-tree nodes.
pub fn parse_prefixed(payload: &[u8]) -> Result<Node, String> {
    if payload.len() < 4 {
        return Err("node object shorter than its prefix".to_owned());
    }
    let (prefix, body) = payload.split_at(4);
    if prefix == PREFIX_INNER {
        if body.len() != 512 {
            return Err(format!("inner node body is {} bytes", body.len()));
        }
        let mut full = [[0u8; 32]; 16];
        for (i, slot) in full.iter_mut().enumerate() {
            slot.copy_from_slice(&body[i * 32..(i + 1) * 32]);
        }
        Ok(Node::Inner(InnerNode::from_full(&full)))
    } else if prefix == PREFIX_LEAF {
        if body.len() < 32 {
            return Err("leaf node shorter than its key".to_owned());
        }
        let split = body.len() - 32;
        let mut key = [0u8; 32];
        key.copy_from_slice(&body[split..]);
        Ok(Node::Leaf(LeafNode {
            key,
            data: body[..split].to_vec().into_boxed_slice(),
        }))
    } else {
        Err(format!("unexpected node prefix {prefix:02X?}"))
    }
}

/// `serializeForWire`: what a peer receives in `TMLedgerNode.nodedata`.
pub fn wire_bytes(node: &Node) -> Vec<u8> {
    match node {
        Node::Inner(inner) => {
            if inner.branch_count() < 12 {
                let mut out = Vec::with_capacity(inner.hashes.len() * 33 + 1);
                let mut idx = 0;
                for b in 0..16u8 {
                    if inner.mask & (1 << b) != 0 {
                        out.extend_from_slice(&inner.hashes[idx]);
                        out.push(b);
                        idx += 1;
                    }
                }
                out.push(3); // wireTypeCompressedInner
                out
            } else {
                let mut out = Vec::with_capacity(513);
                for h in &inner.to_full() {
                    out.extend_from_slice(h);
                }
                out.push(2); // wireTypeInner
                out
            }
        }
        Node::Leaf(leaf) => {
            let mut out = Vec::with_capacity(leaf.data.len() + 33);
            out.extend_from_slice(&leaf.data);
            out.extend_from_slice(&leaf.key);
            out.push(1); // wireTypeAccountState
            out
        }
    }
}

#[derive(Default)]
pub struct TreeCounters {
    pub node_fetches: AtomicU64,
    pub backend_fetches: AtomicU64,
}

/// The rippled-layout state tree over a node-store backend.
pub struct RTree {
    backend: Option<Box<dyn NodeBackend>>,
    pub cache: NodeCache,
    pub root: Hash,
    pub counters: TreeCounters,
}

/// A slot of an inner node that is being modified.
enum Slot {
    Empty,
    /// Unmodified subtree, identified by its stored hash.
    Clean(Hash),
    Dirty(Box<DNode>),
}

enum DNode {
    Inner {
        /// Hash this node had in the store before it was copied for writing.
        orig: Option<Hash>,
        ch: Box<[Slot; 16]>,
    },
    Leaf {
        key: Key,
        data: Vec<u8>,
    },
}

fn empty_slots() -> Box<[Slot; 16]> {
    Box::new(std::array::from_fn(|_| Slot::Empty))
}

fn slots_of(inner: &InnerNode) -> Box<[Slot; 16]> {
    let mut idx = 0;
    Box::new(std::array::from_fn(|b| {
        if inner.mask & (1 << b) != 0 {
            let h = inner.hashes[idx];
            idx += 1;
            Slot::Clean(h)
        } else {
            Slot::Empty
        }
    }))
}

/// Result of applying one ledger.
pub struct ApplyOutcome {
    pub root: Hash,
    pub deletes_of_missing_keys: u64,
}

/// Counters of a bulk build.
#[derive(Default, Debug, Clone)]
pub struct BulkStats {
    pub objects: u64,
    pub object_bytes: u64,
    pub inner_nodes: u64,
    pub leaf_nodes: u64,
    pub payload_bytes: u64,
    pub max_leaf_depth: u32,
}

impl RTree {
    pub fn new(backend: Box<dyn NodeBackend>, cache: NodeCache, root: Hash) -> Self {
        Self {
            backend: Some(backend),
            cache,
            root,
            counters: TreeCounters::default(),
        }
    }

    pub fn backend(&self) -> &dyn NodeBackend {
        self.backend.as_deref().expect("backend open")
    }

    pub fn backend_mut(&mut self) -> &mut dyn NodeBackend {
        self.backend.as_deref_mut().expect("backend open")
    }

    pub fn close(mut self) -> Result<(), String> {
        match self.backend.take() {
            Some(b) => b.close(),
            None => Ok(()),
        }
    }

    /// `SHAMap::fetchNodeNT`: tree-node cache first, then the node store.
    pub fn fetch(&self, hash: &Hash) -> Result<Arc<Node>, String> {
        self.counters.node_fetches.fetch_add(1, Ordering::Relaxed);
        if let Some(n) = self.cache.get(hash) {
            return Ok(n);
        }
        self.counters
            .backend_fetches
            .fetch_add(1, Ordering::Relaxed);
        let (_ty, payload) = self
            .backend()
            .fetch(hash)?
            .ok_or_else(|| format!("missing node {}", hex::encode_upper(hash)))?;
        let node = Arc::new(parse_prefixed(&payload)?);
        self.cache.insert(*hash, node.clone());
        Ok(node)
    }

    // ------------------------------------------------------------- reads

    /// `SHAMap::peekItem` at `root`: walk from the root by hash.
    pub fn get_at(&self, root: &Hash, key: &Key) -> Result<Option<Vec<u8>>, String> {
        if *root == ZERO {
            return Ok(None);
        }
        let mut node = self.fetch(root)?;
        let mut depth = 0usize;
        loop {
            let next = match &*node {
                Node::Inner(inner) => match inner.child(nibble(key, depth)) {
                    Some(h) => *h,
                    None => return Ok(None),
                },
                Node::Leaf(leaf) => {
                    return Ok(if leaf.key == *key {
                        Some(leaf.data.to_vec())
                    } else {
                        None
                    });
                }
            };
            node = self.fetch(&next)?;
            depth += 1;
        }
    }

    /// `SHAMap::upperBound` + the `< limit` check of `ReadView::succ`:
    /// smallest key strictly greater than `key` (and strictly below `limit`).
    pub fn succ_at(
        &self,
        root: &Hash,
        key: &Key,
        limit: Option<&Key>,
    ) -> Result<Option<Key>, String> {
        if *root == ZERO {
            return Ok(None);
        }
        let found = self.upper(root, 0, key, true)?;
        Ok(match (found, limit) {
            (Some(k), Some(l)) if k >= *l => None,
            (f, _) => f,
        })
    }

    fn upper(
        &self,
        hash: &Hash,
        depth: usize,
        key: &Key,
        tight: bool,
    ) -> Result<Option<Key>, String> {
        let node = self.fetch(hash)?;
        match &*node {
            Node::Leaf(leaf) => Ok(if !tight || leaf.key > *key {
                Some(leaf.key)
            } else {
                None
            }),
            Node::Inner(inner) => {
                let start = if tight { nibble(key, depth) } else { 0 };
                for b in start..16 {
                    if let Some(h) = inner.child(b) {
                        if let Some(k) = self.upper(h, depth + 1, key, tight && b == start)? {
                            return Ok(Some(k));
                        }
                    }
                }
                Ok(None)
            }
        }
    }

    /// The node at `SHAMapNodeID(depth, path)` under `root`, in wire format
    /// (the lookup half of `SHAMap::getNodeFat`).
    pub fn node_by_id(
        &self,
        root: &Hash,
        depth: u8,
        path: &Key,
    ) -> Result<Option<Vec<u8>>, String> {
        if *root == ZERO {
            return Ok(None);
        }
        let mut node = self.fetch(root)?;
        for d in 0..depth as usize {
            let next = match &*node {
                Node::Inner(inner) => match inner.child(nibble(path, d)) {
                    Some(h) => *h,
                    None => return Ok(None),
                },
                Node::Leaf(_) => return Ok(None),
            };
            node = self.fetch(&next)?;
        }
        Ok(Some(wire_bytes(&node)))
    }

    /// `TMGetObjectByHash`: straight node-store fetch (no tree cache), the
    /// payload is the prefix-format node object rippled puts in the reply.
    pub fn object_by_hash(&self, hash: &Hash) -> Result<Option<Vec<u8>>, String> {
        Ok(self.backend().fetch(hash)?.map(|(_, d)| d))
    }

    // ------------------------------------------------------------ writes

    /// Applies one ledger's changes (sorted by key) to the tree, writes every
    /// new node plus the ledger header object as ONE batch, and returns the
    /// new root. Mirrors rippled: copy-on-write along each path, hashes
    /// computed at flush, nodes canonicalised into the tree cache.
    pub fn apply_ledger(
        &mut self,
        ledger_hash: &Hash,
        header_raw: &[u8],
        changes: &[Change],
        sync: bool,
    ) -> Result<ApplyOutcome, String> {
        let mut root_ch = if self.root == ZERO {
            empty_slots()
        } else {
            match &*self.fetch(&self.root)? {
                Node::Inner(inner) => slots_of(inner),
                Node::Leaf(_) => return Err("root node is a leaf".to_owned()),
            }
        };
        let mut missing = 0u64;
        for (key, value) in changes {
            match value {
                Some(data) => self.insert(&mut root_ch, 0, key, data)?,
                None => {
                    if !self.delete(&mut root_ch, 0, key)? {
                        missing += 1;
                    }
                }
            }
        }
        let mut batch: Vec<NodeObject> = Vec::new();
        let orig = if self.root == ZERO {
            None
        } else {
            Some(self.root)
        };
        let mut root_slot = Slot::Dirty(Box::new(DNode::Inner { orig, ch: root_ch }));
        let new_root = self.flush(&mut root_slot, &mut batch)?;
        // Ledger header node object (hotLEDGER): LWR\0 + raw header.
        let mut hdr = Vec::with_capacity(4 + header_raw.len());
        hdr.extend_from_slice(PREFIX_LEDGER);
        hdr.extend_from_slice(header_raw);
        batch.push((*ledger_hash, TYPE_LEDGER, hdr));
        self.backend_mut().store_batch(&batch, sync)?;
        self.root = new_root;
        Ok(ApplyOutcome {
            root: new_root,
            deletes_of_missing_keys: missing,
        })
    }

    /// `SHAMap::addGiveItem` / `updateGiveItem`.
    fn insert(
        &self,
        ch: &mut [Slot; 16],
        depth: usize,
        key: &Key,
        data: &[u8],
    ) -> Result<(), String> {
        let b = nibble(key, depth);
        match &mut ch[b] {
            Slot::Empty => {
                ch[b] = Slot::Dirty(Box::new(DNode::Leaf {
                    key: *key,
                    data: data.to_vec(),
                }));
                Ok(())
            }
            Slot::Dirty(n) => match n.as_mut() {
                DNode::Inner { ch: c2, .. } => self.insert(c2, depth + 1, key, data),
                DNode::Leaf { key: k2, data: d2 } => {
                    if k2 == key {
                        *d2 = data.to_vec();
                        return Ok(());
                    }
                    let other_key = *k2;
                    let old = std::mem::replace(&mut ch[b], Slot::Empty);
                    ch[b] = Self::split(old, &other_key, depth + 1, key, data);
                    Ok(())
                }
            },
            Slot::Clean(h) => {
                let h = *h;
                let node = self.fetch(&h)?;
                match &*node {
                    Node::Inner(inner) => {
                        let mut c2 = slots_of(inner);
                        self.insert(&mut c2, depth + 1, key, data)?;
                        ch[b] = Slot::Dirty(Box::new(DNode::Inner {
                            orig: Some(h),
                            ch: c2,
                        }));
                    }
                    Node::Leaf(leaf) => {
                        if leaf.key == *key {
                            ch[b] = Slot::Dirty(Box::new(DNode::Leaf {
                                key: *key,
                                data: data.to_vec(),
                            }));
                        } else {
                            // The existing leaf moves down unchanged: same
                            // hash, no rewrite (rippled moves the node too).
                            ch[b] = Self::split(Slot::Clean(h), &leaf.key, depth + 1, key, data);
                        }
                    }
                }
                Ok(())
            }
        }
    }

    /// Builds the chain of new inner nodes below which two keys diverge.
    fn split(old: Slot, old_key: &Key, depth: usize, key: &Key, data: &[u8]) -> Slot {
        let diverge = common_nibbles(old_key, key);
        debug_assert!(diverge >= depth && diverge < 64);
        let mut ch = empty_slots();
        ch[nibble(old_key, diverge)] = old;
        ch[nibble(key, diverge)] = Slot::Dirty(Box::new(DNode::Leaf {
            key: *key,
            data: data.to_vec(),
        }));
        let mut slot = Slot::Dirty(Box::new(DNode::Inner { orig: None, ch }));
        let mut d = diverge;
        while d > depth {
            d -= 1;
            let mut up = empty_slots();
            up[nibble(key, d)] = slot;
            slot = Slot::Dirty(Box::new(DNode::Inner { orig: None, ch: up }));
        }
        slot
    }

    /// `SHAMap::delItem`. Returns whether the key was present.
    fn delete(&self, ch: &mut [Slot; 16], depth: usize, key: &Key) -> Result<bool, String> {
        let b = nibble(key, depth);
        let found = match &mut ch[b] {
            Slot::Empty => false,
            Slot::Dirty(n) => match n.as_mut() {
                DNode::Leaf { key: k2, .. } => {
                    if k2 == key {
                        ch[b] = Slot::Empty;
                        return Ok(true);
                    }
                    false
                }
                DNode::Inner { ch: c2, .. } => self.delete(c2, depth + 1, key)?,
            },
            Slot::Clean(h) => {
                let h = *h;
                let node = self.fetch(&h)?;
                match &*node {
                    Node::Leaf(leaf) => {
                        if leaf.key == *key {
                            ch[b] = Slot::Empty;
                            return Ok(true);
                        }
                        false
                    }
                    Node::Inner(inner) => {
                        let mut c2 = slots_of(inner);
                        let found = self.delete(&mut c2, depth + 1, key)?;
                        if found {
                            ch[b] = Slot::Dirty(Box::new(DNode::Inner {
                                orig: Some(h),
                                ch: c2,
                            }));
                        }
                        found
                    }
                }
            }
        };
        if found {
            self.collapse(&mut ch[b])?;
        }
        Ok(found)
    }

    /// After a delete below a non-root inner node: remove it if empty, or
    /// pull a lone leaf up in its place (`onlyBelow`).
    fn collapse(&self, slot: &mut Slot) -> Result<(), String> {
        let replacement = {
            let Slot::Dirty(n) = slot else { return Ok(()) };
            let DNode::Inner { ch, .. } = n.as_mut() else {
                return Ok(());
            };
            let mut count = 0;
            let mut only = 0;
            for (i, c) in ch.iter().enumerate() {
                if !matches!(c, Slot::Empty) {
                    count += 1;
                    only = i;
                }
            }
            match count {
                0 => Some(Slot::Empty),
                1 => match &ch[only] {
                    Slot::Dirty(c) if matches!(c.as_ref(), DNode::Leaf { .. }) => {
                        Some(std::mem::replace(&mut ch[only], Slot::Empty))
                    }
                    Slot::Clean(h) => {
                        let h = *h;
                        match &*self.fetch(&h)? {
                            Node::Leaf(_) => Some(Slot::Clean(h)),
                            Node::Inner(_) => None,
                        }
                    }
                    _ => None,
                },
                _ => None,
            }
        };
        if let Some(r) = replacement {
            *slot = r;
        }
        Ok(())
    }

    /// `SHAMap::flushDirty`: post-order, children before parents.
    fn flush(&self, slot: &mut Slot, batch: &mut Vec<NodeObject>) -> Result<Hash, String> {
        match slot {
            Slot::Empty => Ok(ZERO),
            Slot::Clean(h) => Ok(*h),
            Slot::Dirty(n) => match n.as_mut() {
                DNode::Leaf { key, data } => {
                    let payload = serialize_leaf(key, data);
                    let hash = sha512_half(&payload);
                    self.cache.insert(
                        hash,
                        Arc::new(Node::Leaf(LeafNode {
                            key: *key,
                            data: std::mem::take(data).into_boxed_slice(),
                        })),
                    );
                    batch.push((hash, TYPE_ACCOUNT_NODE, payload));
                    Ok(hash)
                }
                DNode::Inner { orig, ch } => {
                    let mut hashes = [[0u8; 32]; 16];
                    for (i, c) in ch.iter_mut().enumerate() {
                        hashes[i] = self.flush(c, batch)?;
                    }
                    if hashes.iter().all(|h| *h == ZERO) {
                        return Ok(ZERO);
                    }
                    let payload = serialize_inner(&hashes);
                    let hash = sha512_half(&payload);
                    if *orig != Some(hash) {
                        self.cache
                            .insert(hash, Arc::new(Node::Inner(InnerNode::from_full(&hashes))));
                        batch.push((hash, TYPE_ACCOUNT_NODE, payload));
                    }
                    Ok(hash)
                }
            },
        }
    }

    /// Stores the header object of a ledger whose nodes are already stored.
    pub fn store_header(&mut self, ledger_hash: &Hash, header_raw: &[u8]) -> Result<(), String> {
        let mut hdr = Vec::with_capacity(4 + header_raw.len());
        hdr.extend_from_slice(PREFIX_LEDGER);
        hdr.extend_from_slice(header_raw);
        self.backend_mut()
            .store_batch(&[(*ledger_hash, TYPE_LEDGER, hdr)], false)
    }

    /// Fetches a ledger header object and returns the raw 118-byte header.
    pub fn fetch_header(&self, ledger_hash: &Hash) -> Result<Option<Vec<u8>>, String> {
        Ok(self.backend().fetch(ledger_hash)?.and_then(|(ty, d)| {
            (ty == TYPE_LEDGER && d.len() > 4 && &d[..4] == PREFIX_LEDGER).then(|| d[4..].to_vec())
        }))
    }

    // --------------------------------------------------------- bulk build

    /// Builds the complete node set of a state tree, streaming from input
    /// sorted strictly ascending by key, and stores every node. Leaves are
    /// hashed in parallel; writes go to the backend in batches of
    /// `batch_nodes` from a dedicated writer thread.
    pub fn bulk_build<I>(
        &mut self,
        sorted: I,
        batch_nodes: usize,
    ) -> Result<(Hash, BulkStats), String>
    where
        I: Iterator<Item = (Key, Vec<u8>)>,
    {
        const CHUNK: usize = 32 * 1024;
        let backend = self.backend.as_deref_mut().expect("backend open");
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<NodeObject>>(8);
        let mut stats = BulkStats::default();
        let mut root = ZERO;
        let result: Result<(), String> = std::thread::scope(|scope| {
            let writer = scope.spawn(move || -> Result<(), String> {
                for batch in rx {
                    backend.store_batch(&batch, false)?;
                }
                Ok(())
            });
            let build = (|| -> Result<(), String> {
                let mut b = Builder::new(batch_nodes, tx);
                let mut sorted = sorted.peekable();
                let mut prev_key: Option<Key> = None;
                let mut pending: Option<(Key, Hash, Vec<u8>)> = None;
                loop {
                    let chunk: Vec<(Key, Vec<u8>)> = sorted.by_ref().take(CHUNK).collect();
                    if chunk.is_empty() {
                        break;
                    }
                    for w in chunk.windows(2) {
                        if w[0].0 >= w[1].0 {
                            return Err("bulk input is not strictly ascending".to_owned());
                        }
                    }
                    stats.objects += chunk.len() as u64;
                    stats.object_bytes += chunk.iter().map(|(_, d)| d.len() as u64).sum::<u64>();
                    let hashed: Vec<(Key, Hash, Vec<u8>)> = chunk
                        .into_par_iter()
                        .map(|(k, d)| {
                            let payload = serialize_leaf(&k, &d);
                            (k, sha512_half(&payload), payload)
                        })
                        .collect();
                    for item in hashed {
                        if let Some(cur) = pending.take() {
                            if cur.0 >= item.0 {
                                return Err("bulk input is not strictly ascending".to_owned());
                            }
                            let lcp_next = common_nibbles(&cur.0, &item.0);
                            b.leaf(cur, prev_key.as_ref(), Some(lcp_next))?;
                            prev_key = Some(b.last_key);
                        }
                        pending = Some(item);
                    }
                }
                if let Some(cur) = pending.take() {
                    b.leaf(cur, prev_key.as_ref(), None)?;
                }
                root = b.finish()?;
                stats.inner_nodes = b.inner_nodes;
                stats.leaf_nodes = b.leaf_nodes;
                stats.payload_bytes = b.payload_bytes;
                stats.max_leaf_depth = b.max_leaf_depth;
                Ok(())
            })();
            // `b` (and its sender) is dropped here, which ends the writer.
            let wrote = writer
                .join()
                .map_err(|_| "writer thread panicked".to_owned())?;
            build.and(wrote)
        });
        result?;
        self.root = root;
        Ok((root, stats))
    }

    pub fn stats_json(&self) -> Value {
        let (items, bytes) = self.cache.usage();
        json!({
            "tree_node_fetches": self.counters.node_fetches.load(Ordering::Relaxed),
            "tree_backend_fetches": self.counters.backend_fetches.load(Ordering::Relaxed),
            "cache_items": items,
            "cache_accounted_bytes": bytes,
            "cache_hits": self.cache.hits.load(Ordering::Relaxed),
            "cache_misses": self.cache.misses.load(Ordering::Relaxed),
            "cache_evictions": self.cache.evictions.load(Ordering::Relaxed),
            "backend": self.backend().info(),
        })
    }
}

/// Streaming bottom-up tree builder over sorted keys.
struct Builder {
    /// `levels[d]` = child hashes of the open inner node at depth `d` on the
    /// path of the most recently placed key.
    levels: Vec<[Hash; 16]>,
    /// Deepest open level (0 = only the root).
    open: usize,
    last_key: Key,
    batch: Vec<NodeObject>,
    batch_nodes: usize,
    tx: std::sync::mpsc::SyncSender<Vec<NodeObject>>,
    inner_nodes: u64,
    leaf_nodes: u64,
    payload_bytes: u64,
    max_leaf_depth: u32,
}

impl Builder {
    fn new(batch_nodes: usize, tx: std::sync::mpsc::SyncSender<Vec<NodeObject>>) -> Self {
        Self {
            levels: vec![[[0u8; 32]; 16]; 65],
            open: 0,
            last_key: [0u8; 32],
            batch: Vec::with_capacity(batch_nodes),
            batch_nodes: batch_nodes.max(1),
            tx,
            inner_nodes: 0,
            leaf_nodes: 0,
            payload_bytes: 0,
            max_leaf_depth: 0,
        }
    }

    fn emit(&mut self, hash: Hash, payload: Vec<u8>) -> Result<(), String> {
        self.payload_bytes += payload.len() as u64;
        self.batch.push((hash, TYPE_ACCOUNT_NODE, payload));
        if self.batch.len() >= self.batch_nodes {
            let full = std::mem::replace(&mut self.batch, Vec::with_capacity(self.batch_nodes));
            self.tx
                .send(full)
                .map_err(|_| "writer thread stopped".to_owned())?;
        }
        Ok(())
    }

    /// Closes open levels deeper than `keep`, hashing each inner node and
    /// hanging it under its parent.
    fn close_to(&mut self, keep: usize) -> Result<(), String> {
        while self.open > keep {
            let d = self.open;
            let hashes = std::mem::take(&mut self.levels[d]);
            let payload = serialize_inner(&hashes);
            let hash = sha512_half(&payload);
            self.emit(hash, payload)?;
            self.inner_nodes += 1;
            let b = nibble(&self.last_key, d - 1);
            self.levels[d - 1][b] = hash;
            self.open -= 1;
        }
        Ok(())
    }

    /// Places one leaf. `prev` is the previous key, `lcp_next` the number of
    /// nibbles shared with the next key (None for the last key).
    fn leaf(
        &mut self,
        (key, hash, payload): (Key, Hash, Vec<u8>),
        prev: Option<&Key>,
        lcp_next: Option<usize>,
    ) -> Result<(), String> {
        let lcp_prev = prev.map(|p| common_nibbles(p, &key));
        // Inner nodes deeper than the prefix shared with the previous key
        // belong to the previous key's path only: they are complete.
        self.close_to(lcp_prev.unwrap_or(0))?;
        // The leaf hangs below the inner node at depth max(lcp_prev, lcp_next):
        // the shallowest depth at which it is the only key with its prefix.
        let parent = lcp_prev.unwrap_or(0).max(lcp_next.unwrap_or(0));
        self.open = self.open.max(parent);
        self.levels[parent][nibble(&key, parent)] = hash;
        self.emit(hash, payload)?;
        self.leaf_nodes += 1;
        self.max_leaf_depth = self.max_leaf_depth.max(parent as u32 + 1);
        self.last_key = key;
        Ok(())
    }

    fn finish(&mut self) -> Result<Hash, String> {
        self.close_to(0)?;
        let hashes = self.levels[0];
        let root = if hashes.iter().all(|h| *h == ZERO) {
            ZERO
        } else {
            let payload = serialize_inner(&hashes);
            let hash = sha512_half(&payload);
            self.emit(hash, payload)?;
            self.inner_nodes += 1;
            hash
        };
        if !self.batch.is_empty() {
            let last = std::mem::take(&mut self.batch);
            self.tx
                .send(last)
                .map_err(|_| "writer thread stopped".to_owned())?;
        }
        Ok(root)
    }
}

/// Recent ledgers of a baseline database: the stand-in for rippled's SQLite
/// ledger index (seq -> ledger hash) kept beside the node store.
#[derive(Default, Clone)]
pub struct LedgerIndex {
    /// seq -> (ledger hash, account_hash)
    pub ledgers: BTreeMap<u32, (Hash, Hash)>,
}

impl LedgerIndex {
    pub fn latest(&self) -> Option<(u32, Hash, Hash)> {
        self.ledgers
            .iter()
            .next_back()
            .map(|(s, (l, a))| (*s, *l, *a))
    }
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut ledgers = BTreeMap::new();
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() != 3 {
                continue;
            }
            let seq: u32 = f[0]
                .parse()
                .map_err(|_| "bad ledger index line".to_owned())?;
            let mut l = [0u8; 32];
            let mut a = [0u8; 32];
            hex::decode_to_slice(f[1], &mut l).map_err(|e| e.to_string())?;
            hex::decode_to_slice(f[2], &mut a).map_err(|e| e.to_string())?;
            ledgers.insert(seq, (l, a));
        }
        Ok(Self { ledgers })
    }
    pub fn line(seq: u32, ledger_hash: &Hash, account_hash: &Hash) -> String {
        format!(
            "{seq}\t{}\t{}\n",
            hex::encode_upper(ledger_hash),
            hex::encode_upper(account_hash)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::MemBackend;
    use crate::util::Rng;
    use std::collections::BTreeMap;
    use xrpl_shamap::{DecodedNode, SHAMap, SHAMapKind};

    fn tree(cache_bytes: u64) -> RTree {
        RTree::new(
            Box::new(MemBackend::default()),
            NodeCache::new(cache_bytes, 0),
            ZERO,
        )
    }

    fn rand_key(rng: &mut Rng, pool: &[Key]) -> Key {
        // Long shared prefixes exercise deep chains and the pull-up path.
        if !pool.is_empty() && rng.below(3) == 0 {
            let mut k = pool[rng.below(pool.len() as u64) as usize];
            let n = 1 + rng.below(4) as usize;
            for i in 0..n {
                k[31 - i] = rng.next_u64() as u8;
            }
            k
        } else if rng.below(4) == 0 {
            let mut k = [0u8; 32];
            k[0] = rng.next_u64() as u8;
            k[1] = rng.next_u64() as u8 & 0xF0;
            k[31] = rng.next_u64() as u8;
            k
        } else {
            rng.key()
        }
    }

    fn reference(model: &BTreeMap<Key, Vec<u8>>) -> Hash {
        let mut m = SHAMap::new(SHAMapKind::State);
        for (k, v) in model {
            m.insert(*k, v.clone()).unwrap();
        }
        m.root_hash()
    }

    #[test]
    fn bulk_build_matches_reference_shamap() {
        for (n, seed) in [(0usize, 1u64), (1, 2), (2, 3), (17, 4), (3000, 5)] {
            let mut rng = Rng::new(seed);
            let mut model = BTreeMap::new();
            let mut pool = Vec::new();
            while model.len() < n {
                let k = rand_key(&mut rng, &pool);
                pool.push(k);
                model.insert(k, vec![rng.next_u64() as u8; 12 + rng.below(100) as usize]);
            }
            let mut t = tree(1 << 20);
            let (root, stats) = t.bulk_build(model.clone().into_iter(), 100).unwrap();
            assert_eq!(root, reference(&model), "n={n}");
            assert_eq!(stats.leaf_nodes as usize, n);
            for (k, v) in &model {
                assert_eq!(t.get_at(&root, k).unwrap().as_deref(), Some(v.as_slice()));
            }
            assert_eq!(t.get_at(&root, &[0xEE; 32]).unwrap(), None);
        }
    }

    #[test]
    fn bulk_build_rejects_unsorted_input() {
        let mut t = tree(0);
        let v = vec![([2u8; 32], vec![1u8; 12]), ([1u8; 32], vec![1u8; 12])];
        assert!(t.bulk_build(v.into_iter(), 10).is_err());
    }

    #[test]
    fn random_ledgers_match_reference_and_reads_agree() {
        for cache_bytes in [0u64, 64 << 10, 64 << 20] {
            let mut rng = Rng::new(99 + cache_bytes);
            let mut model: BTreeMap<Key, Vec<u8>> = BTreeMap::new();
            let mut pool: Vec<Key> = Vec::new();
            for _ in 0..800 {
                let k = rand_key(&mut rng, &pool);
                pool.push(k);
                model.insert(k, vec![7u8; 20]);
            }
            let mut t = tree(cache_bytes);
            let (root0, _) = t.bulk_build(model.clone().into_iter(), 64).unwrap();
            assert_eq!(root0, reference(&model));
            let mut roots = vec![(root0, model.clone())];
            for ledger in 0..60u32 {
                let mut changes: BTreeMap<Key, Option<Vec<u8>>> = BTreeMap::new();
                // Late ledgers delete heavily, down to (almost) nothing.
                let deletes = if ledger >= 50 { 9 } else { 2 };
                for _ in 0..40 {
                    let r = rng.below(10);
                    if r < deletes {
                        if let Some(k) = model
                            .keys()
                            .nth(rng.below(model.len().max(1) as u64) as usize)
                        {
                            changes.insert(*k, None);
                        }
                    } else if r < 6 {
                        if let Some(k) = model
                            .keys()
                            .nth(rng.below(model.len().max(1) as u64) as usize)
                        {
                            changes.insert(
                                *k,
                                Some(vec![rng.next_u64() as u8; 12 + rng.below(60) as usize]),
                            );
                        }
                    } else {
                        let k = rand_key(&mut rng, &pool);
                        pool.push(k);
                        changes.insert(
                            k,
                            Some(vec![rng.next_u64() as u8; 12 + rng.below(60) as usize]),
                        );
                    }
                }
                let changes: Vec<Change> = changes.into_iter().collect();
                for (k, v) in &changes {
                    match v {
                        Some(d) => {
                            model.insert(*k, d.clone());
                        }
                        None => {
                            model.remove(k);
                        }
                    }
                }
                let out = t
                    .apply_ledger(&[ledger as u8 + 1; 32], &[0u8; 118], &changes, false)
                    .unwrap();
                assert_eq!(out.root, reference(&model), "ledger {ledger}");
                assert_eq!(out.deletes_of_missing_keys, 0);
                roots.push((out.root, model.clone()));
            }
            // Every historical root stays readable (nodes are never deleted).
            for (root, m) in roots.iter().step_by(7) {
                for (k, v) in m.iter().step_by(5) {
                    assert_eq!(t.get_at(root, k).unwrap().as_deref(), Some(v.as_slice()));
                }
            }
            // succ() against a brute-force model, with and without limits.
            let root = t.root;
            for _ in 0..500 {
                let q = if rng.below(2) == 0 {
                    rand_key(&mut rng, &pool)
                } else {
                    *model
                        .keys()
                        .nth(rng.below(model.len() as u64) as usize)
                        .unwrap()
                };
                let want = model
                    .range((std::ops::Bound::Excluded(q), std::ops::Bound::Unbounded))
                    .next()
                    .map(|(k, _)| *k);
                assert_eq!(t.succ_at(&root, &q, None).unwrap(), want);
                let limit = rand_key(&mut rng, &pool);
                let want_l = want.filter(|k| *k < limit);
                assert_eq!(t.succ_at(&root, &q, Some(&limit)).unwrap(), want_l);
            }
            // node_by_id returns wire nodes that decode and hash correctly.
            let rootwire = t.node_by_id(&root, 0, &[0u8; 32]).unwrap().unwrap();
            assert_eq!(
                DecodedNode::from_wire_bytes(&rootwire).unwrap().hash(),
                root
            );
            for k in model.keys().step_by(11) {
                let mut seen_leaf = false;
                for depth in 1..=64u8 {
                    match t.node_by_id(&root, depth, k).unwrap() {
                        Some(w) => {
                            let d = DecodedNode::from_wire_bytes(&w).unwrap();
                            // by-hash fetch returns the prefix format of the same node
                            let p = t.object_by_hash(&d.hash()).unwrap().unwrap();
                            assert_eq!(
                                DecodedNode::from_prefixed_bytes(&p).unwrap().hash(),
                                d.hash()
                            );
                            if let DecodedNode::Leaf { key, .. } = d {
                                assert_eq!(&key, k);
                                seen_leaf = true;
                            }
                        }
                        None => break,
                    }
                }
                assert!(seen_leaf);
            }
        }
    }

    #[test]
    fn deleting_everything_gives_zero_root_and_reinsert_works() {
        let mut t = tree(1 << 20);
        let mut model = BTreeMap::new();
        for i in 0..40u8 {
            let mut k = [0u8; 32];
            k[0] = i / 4; // several keys per top-level branch
            k[20] = i;
            model.insert(k, vec![i; 16]);
        }
        t.bulk_build(model.clone().into_iter(), 8).unwrap();
        let del: Vec<Change> = model.keys().map(|k| (*k, None)).collect();
        let out = t
            .apply_ledger(&[1; 32], &[0u8; 118], &del[..39], false)
            .unwrap();
        let last: BTreeMap<Key, Vec<u8>> = model
            .iter()
            .skip(39)
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        assert_eq!(out.root, reference(&last));
        let out = t
            .apply_ledger(&[2; 32], &[0u8; 118], &del[39..], false)
            .unwrap();
        assert_eq!(out.root, ZERO);
        // deleting a missing key is reported, not applied
        let out = t
            .apply_ledger(&[3; 32], &[0u8; 118], &del[..1], false)
            .unwrap();
        assert_eq!((out.root, out.deletes_of_missing_keys), (ZERO, 1));
        let ins: Vec<Change> = model.iter().map(|(k, v)| (*k, Some(v.clone()))).collect();
        let out = t.apply_ledger(&[4; 32], &[0u8; 118], &ins, false).unwrap();
        assert_eq!(out.root, reference(&model));
        assert_eq!(t.fetch_header(&[4; 32]).unwrap().unwrap(), vec![0u8; 118]);
    }

    #[test]
    fn ledger_index_roundtrip() {
        let text =
            LedgerIndex::line(5, &[1; 32], &[2; 32]) + &LedgerIndex::line(6, &[3; 32], &[4; 32]);
        let idx = LedgerIndex::parse(&text).unwrap();
        assert_eq!(idx.latest(), Some((6, [3; 32], [4; 32])));
        assert_eq!(idx.ledgers.len(), 2);
    }
}
