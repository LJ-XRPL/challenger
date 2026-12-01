//! Sharing with a local base map, and loading from a local node source.

use std::collections::HashMap;
use std::sync::Arc;

use super::shard::{DetachedBranch, DetachedSync, NodeEncoding, SealedBranch};
use crate::map::SHAMap;
use crate::node::{BranchSlot, InnerNode, SHAMapKind};
use crate::node_id::SHAMapNodeID;

fn key(i: u32) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[..4].copy_from_slice(&i.wrapping_mul(2_654_435_761).to_be_bytes());
    k[4..8].copy_from_slice(&i.to_be_bytes());
    k[31] = 1;
    k
}

fn filled(n: u32) -> SHAMap {
    let mut map = SHAMap::new(SHAMapKind::State);
    for i in 0..n {
        map.insert(key(i), vec![i as u8; 40]).unwrap();
    }
    map
}

fn syncing_with_root(full: &SHAMap) -> SHAMap {
    let root = full.get_node_fat(&SHAMapNodeID::root(), 0, false).unwrap();
    let mut sync = SHAMap::new_syncing(SHAMapKind::State, full.root_hash());
    sync.add_root_node_wire(&root[0].1).unwrap();
    sync
}

/// Completes every owned branch by asking `source` for exactly what the shard
/// reports missing. Returns the map and the number of nodes asked for.
fn fetch_missing(detached: DetachedSync, source: &SHAMap) -> (SHAMap, usize) {
    let DetachedSync { root, branches } = detached;
    let mut sealed: Vec<SealedBranch> = Vec::new();
    let mut asked = 0usize;
    for entry in branches {
        match entry {
            DetachedBranch::Settled(s) => sealed.push(s),
            DetachedBranch::Owned(mut shard) => {
                loop {
                    let frontier = shard.frontier(64, None);
                    if frontier.missing.is_empty() {
                        break;
                    }
                    let mut batch = Vec::new();
                    for (id, _) in frontier.missing {
                        let fat = source.get_node_fat(&id, 0, true).unwrap();
                        batch.push((id, fat[0].1.clone()));
                    }
                    asked += batch.len();
                    let done = shard.apply(batch, NodeEncoding::Wire).unwrap();
                    assert_eq!(done.orphaned, 0);
                    assert!(asked < 10_000, "fetch does not converge");
                }
                sealed.push(shard.seal().unwrap());
            }
        }
    }
    (root.attach(sealed).unwrap(), asked)
}

/// Inner nodes of `map` that are the very node `base` holds at the same
/// position, counted at depth 2 and below under a root child that differs.
fn shared_below_changed_branches(map: &SHAMap, base: &SHAMap) -> usize {
    fn walk(node: &InnerNode, base: &InnerNode) -> usize {
        let mut shared = 0;
        for (slot, base_slot) in node.branches.iter().zip(&base.branches) {
            match (slot, base_slot) {
                (BranchSlot::Inner(a), BranchSlot::Inner(b)) => {
                    if Arc::ptr_eq(a, b) {
                        shared += 1;
                    } else {
                        shared += walk(a, b);
                    }
                }
                (BranchSlot::Leaf(a), BranchSlot::Leaf(b)) if Arc::ptr_eq(a, b) => shared += 1,
                _ => {}
            }
        }
        shared
    }
    let mut shared = 0;
    for (slot, base_slot) in map.root.branches.iter().zip(&base.root.branches) {
        if let (BranchSlot::Inner(a), BranchSlot::Inner(b)) = (slot, base_slot) {
            if !Arc::ptr_eq(a, b) {
                shared += walk(a, b);
            }
        }
    }
    shared
}

#[test]
fn graft_shares_unchanged_subtrees_and_asks_only_for_the_change() {
    let mut base = filled(2_000);
    let mut next = base.snapshot();
    next.update(key(7), vec![0xEE; 48]).unwrap();
    next.insert(key(100_000), vec![0xAB; 40]).unwrap();
    next.delete(&key(11));
    base.set_immutable();
    let base_hash = base.root_hash();

    // What a peer has to send: the nodes of `next` the base does not hold, less the root.
    let mut new_nodes = 0usize;
    next.visit_new_nodes(Some(&base), |_| {
        new_nodes += 1;
        true
    })
    .unwrap();
    assert!(new_nodes > 1);

    let detached = syncing_with_root(&next)
        .detach_for_sync(Some(&base))
        .unwrap();
    let owned = detached
        .branches
        .iter()
        .filter(|b| matches!(b, DetachedBranch::Owned(_)))
        .count();
    assert!(
        (1..=3).contains(&owned),
        "three changed keys touch at most three root branches, got {owned}"
    );

    let (map, asked) = fetch_missing(detached, &next);
    assert_eq!(
        asked,
        new_nodes - 1,
        "a node the base holds was asked of a peer, or a new one was not"
    );

    // Same tree as the one built by ordinary inserts.
    assert_eq!(map.root_hash(), next.root_hash());
    assert_eq!(map.verify_deep().unwrap(), next.root_hash());
    assert!(map.is_complete());
    assert!(map.missing_nodes(1).is_empty());
    assert_eq!(map.len(), next.len());
    assert!(map.iter().eq(next.iter()));
    assert_eq!(map.get(&key(7)), Some(&[0xEE; 48][..]));
    assert_eq!(map.get(&key(11)), None);
    assert_eq!(map.get(&key(3)), base.get(&key(3)));
    assert!(map.diff(&next).is_empty());

    // Unchanged root children are the base's own nodes, and so are unchanged
    // subtrees inside a root child that changed.
    let whole = map
        .root
        .branches
        .iter()
        .zip(&base.root.branches)
        .filter(|(a, b)| match (a, b) {
            (BranchSlot::Inner(a), BranchSlot::Inner(b)) => Arc::ptr_eq(a, b),
            _ => false,
        })
        .count();
    assert!(whole >= 13, "{whole} root children shared");
    assert!(
        shared_below_changed_branches(&map, &base) > 0,
        "nothing shared below a changed root child"
    );

    // The base was read, never written.
    assert_eq!(base.root_hash(), base_hash);
    assert_eq!(base.verify_deep().unwrap(), base_hash);
    assert_eq!(base.len(), 2_000);
    assert_eq!(base.get(&key(7)), Some(&[7u8; 40][..]));
    assert!(base.get(&key(11)).is_some());
}

#[test]
fn graft_takes_the_whole_tree_when_the_root_matches() {
    let mut base = filled(64);
    base.set_immutable();
    let detached = syncing_with_root(&base)
        .detach_for_sync(Some(&base))
        .unwrap();
    assert!(detached
        .branches
        .iter()
        .all(|b| matches!(b, DetachedBranch::Settled(_))));
    let (map, asked) = fetch_missing(detached, &base);
    assert_eq!(asked, 0);
    assert!(map.is_complete());
    assert_eq!(map.root_hash(), base.root_hash());
    for (slot, base_slot) in map.root.branches.iter().zip(&base.root.branches) {
        match (slot, base_slot) {
            (BranchSlot::Inner(a), BranchSlot::Inner(b)) => assert!(Arc::ptr_eq(a, b)),
            (BranchSlot::Leaf(a), BranchSlot::Leaf(b)) => assert!(Arc::ptr_eq(a, b)),
            (BranchSlot::Empty, BranchSlot::Empty) => {}
            _ => panic!("root child differs from the base"),
        }
    }

    // A base of another kind, or one that is still syncing, is not used.
    let other = filled(65);
    let syncing_base = syncing_with_root(&other);
    let detached = syncing_with_root(&other)
        .detach_for_sync(Some(&syncing_base))
        .unwrap();
    assert!(detached
        .branches
        .iter()
        .all(|b| matches!(b, DetachedBranch::Owned(_))));
}

#[test]
fn local_nodes_are_loaded_before_they_are_asked() {
    let full = filled(300);
    let mut stored: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
    full.visit_nodes(|info| {
        stored.insert(info.hash, info.prefixed_bytes);
        true
    })
    .unwrap();

    // Everything is local: nothing is reported missing.
    let lookup = |hash: &[u8; 32]| stored.get(hash).cloned();
    let DetachedSync { root, branches } = syncing_with_root(&full).detach_for_sync(None).unwrap();
    let mut sealed = Vec::new();
    let mut loaded = 0usize;
    for entry in branches {
        match entry {
            DetachedBranch::Settled(s) => sealed.push(s),
            DetachedBranch::Owned(mut shard) => {
                let frontier = shard.frontier(64, Some(&lookup));
                assert!(frontier.missing.is_empty(), "a stored node was asked for");
                assert!(frontier.complete);
                loaded += frontier.loaded_local;
                sealed.push(shard.seal().unwrap());
            }
        }
    }
    assert_eq!(loaded, stored.len() - 1, "every node but the root");
    let map = root.attach(sealed).unwrap();
    assert_eq!(map.verify_deep().unwrap(), full.root_hash());
    assert!(map.iter().eq(full.iter()));

    // Leaves are not local: inner nodes load, leaves are what is left to ask.
    let inner_only = |hash: &[u8; 32]| {
        stored
            .get(hash)
            .filter(|bytes| bytes.starts_with(b"MIN\0"))
            .cloned()
    };
    let detached = syncing_with_root(&full).detach_for_sync(None).unwrap();
    let mut missing_leaves = 0usize;
    for entry in detached.branches {
        if let DetachedBranch::Owned(mut shard) = entry {
            let first = shard.frontier(4_096, Some(&inner_only));
            assert!(!first.complete);
            // A second pass does not find more locally, and reports the same set.
            let second = shard.frontier(4_096, Some(&inner_only));
            assert_eq!(second.loaded_local, 0);
            assert_eq!(first.missing, second.missing);
            missing_leaves += second.missing.len();
        }
    }
    assert_eq!(missing_leaves, full.len());

    // A stored object that is not the node asked for is ignored, not linked.
    let wrong = |_: &[u8; 32]| stored.values().next().cloned();
    let detached = syncing_with_root(&full).detach_for_sync(None).unwrap();
    for entry in detached.branches {
        if let DetachedBranch::Owned(mut shard) = entry {
            let frontier = shard.frontier(8, Some(&wrong));
            assert!(frontier.loaded_local <= 1);
            assert!(!frontier.missing.is_empty() || frontier.complete);
        }
    }
}

#[test]
fn graft_from_cache_resolves_shared_tx_set_subtrees_in_o1() {
    use super::SHAMapNodeCache;

    let mut donor = SHAMap::new(SHAMapKind::TransactionNoMeta);
    for i in 0..80u32 {
        donor.insert(key(i), vec![i as u8; 40]).unwrap();
    }
    let mut target_full = donor.snapshot();
    // Target has 2 extra transactions that donor does not have.
    target_full.insert(key(999), vec![0xAA; 40]).unwrap();
    target_full.insert(key(1000), vec![0xBB; 40]).unwrap();

    let mut cache = SHAMapNodeCache::new(SHAMapKind::TransactionNoMeta, 4_096);
    cache.index_map(&donor);
    assert!(!cache.is_empty());

    let root_wire = target_full
        .get_node_fat(&SHAMapNodeID::root(), 0, false)
        .unwrap();
    let mut syncing = SHAMap::new_syncing(SHAMapKind::TransactionNoMeta, target_full.root_hash());
    syncing.add_root_node_wire(&root_wire[0].1).unwrap();

    let missing_before = syncing.missing_nodes(64).len();
    let grafted = syncing.graft_from_cache(&cache);
    assert!(grafted > 0, "expected shared subtrees to graft from cache");
    let missing_after = syncing.missing_nodes(64).len();
    assert!(
        missing_after < missing_before,
        "missing count should shrink after cache graft ({missing_after} vs {missing_before})"
    );
    // Only the 2 branches containing key(999) and key(1000) should remain unloaded.
    assert!(
        missing_after <= 2,
        "expected at most 2 missing branches, got {missing_after}"
    );
}

#[test]
fn external_base_pruned_tree_keeps_is_complete_false() {
    use super::shard::ExternalBase;

    let full = filled(64);
    let detached = syncing_with_root(&full).detach_for_sync(None).unwrap();
    let DetachedSync { root, branches } = detached;

    let prune_deep: ExternalBase = Arc::new(|depth, _, _| depth >= 2);
    let mut sealed = Vec::new();
    let mut pruned_any = false;
    for entry in branches {
        match entry {
            DetachedBranch::Settled(s) => sealed.push(s),
            DetachedBranch::Owned(mut shard) => {
                shard.set_external_base(Some(Arc::clone(&prune_deep)));
                let first = shard.frontier(64, None);
                if !first.missing.is_empty() {
                    let mut batch = Vec::new();
                    for (id, _) in first.missing {
                        let fat = full.get_node_fat(&id, 0, true).unwrap();
                        batch.push((id, fat[0].1.clone()));
                    }
                    shard.apply(batch, NodeEncoding::Wire).unwrap();
                    let second = shard.frontier(64, None);
                    if second.grafted > 0 {
                        pruned_any = true;
                    }
                    assert!(second.missing.is_empty());
                }
                sealed.push(shard.seal().unwrap());
            }
        }
    }
    assert!(pruned_any, "expected at least one depth>=2 slot pruned");
    let map = root.attach_allow_pruned(sealed).unwrap();
    assert!(
        !map.is_complete(),
        "ExternalBase-pruned tree must not report is_complete() == true"
    );
}

#[test]
fn graft_from_cache_rejects_wrong_prefix_leaf() {
    use super::SHAMapNodeCache;
    use crate::node::{compute_inner_hash, LeafNode};

    // Index a leaf under branch 0x0.
    let mut donor = SHAMap::new(SHAMapKind::TransactionNoMeta);
    let leaf_key = [0x01u8; 32];
    let payload = vec![0xCC; 32];
    donor.insert(leaf_key, payload.clone()).unwrap();

    let mut cache = SHAMapNodeCache::new(SHAMapKind::TransactionNoMeta, 64);
    cache.index_map(&donor);

    // Build a forged root that places that leaf's hash under branch 0x1 (wrong prefix).
    let leaf = LeafNode::new(SHAMapKind::TransactionNoMeta, leaf_key, payload);
    let mut children = [[0u8; 32]; 16];
    children[1] = leaf.hash;
    let forged_root_hash = compute_inner_hash(&children);
    let mut wire = Vec::with_capacity(513);
    for h in &children {
        wire.extend_from_slice(h);
    }
    wire.push(crate::node::WIRE_TYPE_INNER);

    let mut syncing = SHAMap::new_syncing(SHAMapKind::TransactionNoMeta, forged_root_hash);
    syncing.add_root_node_wire(&wire).unwrap();

    assert_eq!(syncing.graft_from_cache(&cache), 0);
    assert!(!syncing.is_complete());
}
