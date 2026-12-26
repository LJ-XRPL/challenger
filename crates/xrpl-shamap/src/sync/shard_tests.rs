//! Shard ownership, ordering, duplicate and sealing rules.

use std::collections::HashMap;
use std::sync::Arc;

use super::shard::{
    DetachedBranch, DetachedSync, NodeEncoding, SealError, SealedBranch, ShardApply, SyncShard,
};
use crate::error::SHAMapError;
use crate::map::SHAMap;
use crate::node::{
    compute_inner_hash, BranchSlot, InnerNode, SHAMapKind, WIRE_TYPE_COMPRESSED_INNER,
};
use crate::node_id::{select_branch, SHAMapNodeID, BRANCH_FACTOR};

type Nodes = HashMap<SHAMapNodeID, Vec<u8>>;

fn key(branch: u8, n: u32) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[..4].copy_from_slice(&n.wrapping_mul(2_654_435_761).to_be_bytes());
    k[0] = (branch << 4) | (k[0] & 0x0F);
    k[4..8].copy_from_slice(&n.to_be_bytes());
    k[31] = 1;
    k
}

fn tree(keys: &[[u8; 32]]) -> SHAMap {
    let mut map = SHAMap::new(SHAMapKind::State);
    for (i, k) in keys.iter().enumerate() {
        map.insert(*k, vec![i as u8; 24]).unwrap();
    }
    map
}

/// Every node of `full` as a peer would send it.
fn wire_nodes(full: &SHAMap) -> Nodes {
    full.get_node_fat(&SHAMapNodeID::root(), 64, true)
        .unwrap()
        .into_iter()
        .collect()
}

fn detach(full: &SHAMap, nodes: &Nodes) -> DetachedSync {
    let mut sync = SHAMap::new_syncing(SHAMapKind::State, full.root_hash());
    sync.add_root_node_wire(&nodes[&SHAMapNodeID::root()])
        .unwrap();
    sync.detach_for_sync(None).unwrap()
}

fn of_branch(nodes: &Nodes, branch: u8) -> Vec<(SHAMapNodeID, Vec<u8>)> {
    nodes
        .iter()
        .filter(|(id, _)| !id.is_root() && select_branch(0, id.node_id()) == branch)
        .map(|(id, bytes)| (*id, bytes.clone()))
        .collect()
}

fn owned(detached: &mut DetachedSync, branch: u8) -> SyncShard {
    let idx = detached
        .branches
        .iter()
        .position(|b| matches!(b, DetachedBranch::Owned(s) if s.branch() == branch))
        .expect("branch is owned");
    let placeholder = DetachedBranch::Settled(empty_branch(branch));
    match std::mem::replace(&mut detached.branches[idx], placeholder) {
        DetachedBranch::Owned(shard) => shard,
        DetachedBranch::Settled(_) => unreachable!(),
    }
}

/// A sealed empty branch, taken from an empty map.
fn empty_branch(branch: u8) -> SealedBranch {
    let empty = SHAMap::new_syncing(SHAMapKind::State, [0u8; 32]);
    let detached = empty.detach_for_sync(None).unwrap();
    detached
        .branches
        .into_iter()
        .find_map(|b| match b {
            DetachedBranch::Settled(s) if s.branch() == branch => Some(s),
            _ => None,
        })
        .unwrap()
}

fn seal_all(detached: DetachedSync, nodes: &Nodes) -> SHAMap {
    let DetachedSync { root, branches } = detached;
    let mut sealed = Vec::new();
    for entry in branches {
        match entry {
            DetachedBranch::Settled(s) => sealed.push(s),
            DetachedBranch::Owned(mut shard) => {
                let batch = of_branch(nodes, shard.branch());
                shard.apply(batch, NodeEncoding::Wire).unwrap();
                sealed.push(shard.seal().unwrap());
            }
        }
    }
    root.attach(sealed).unwrap()
}

#[test]
fn two_disjoint_branches_keep_the_root_hash() {
    let keys: Vec<[u8; 32]> = (0..40)
        .map(|n| key(if n % 2 == 0 { 3 } else { 7 }, n))
        .collect();
    let full = tree(&keys);
    let header_hash = full.root_hash();
    let nodes = wire_nodes(&full);
    let mut detached = detach(&full, &nodes);
    assert_eq!(detached.root.root_hash(), header_hash);

    let three = owned(&mut detached, 3);
    let seven = owned(&mut detached, 7);
    let batch3 = of_branch(&nodes, 3);
    let batch7 = of_branch(&nodes, 7);
    // Each thread owns its branch. Neither can name the other branch or the root.
    let (sealed3, sealed7) = std::thread::scope(|scope| {
        let a = scope.spawn(move || {
            let mut shard = three;
            shard.apply(batch3, NodeEncoding::Wire).unwrap();
            shard.seal().unwrap()
        });
        let b = scope.spawn(move || {
            let mut shard = seven;
            shard.apply(batch7, NodeEncoding::Wire).unwrap();
            shard.seal().unwrap()
        });
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_eq!(
        detached.root.root_hash(),
        header_hash,
        "the commitment does not move while the branches are written"
    );

    let DetachedSync { root, branches } = detached;
    let mut sealed: Vec<SealedBranch> = branches
        .into_iter()
        .filter_map(|b| match b {
            DetachedBranch::Settled(s) if s.branch() != 3 && s.branch() != 7 => Some(s),
            _ => None,
        })
        .collect();
    sealed.push(sealed3);
    sealed.push(sealed7);
    let map = root.attach(sealed).unwrap();
    assert_eq!(map.root_hash(), header_hash);
    assert_eq!(map.verify_deep().unwrap(), header_hash);
    assert!(map.is_complete());
    assert!(map.iter().eq(full.iter()));
}

#[test]
fn a_node_stays_in_its_branch() {
    let full = tree(&[key(3, 1), key(3, 2), key(7, 3), key(7, 4)]);
    let nodes = wire_nodes(&full);
    let mut detached = detach(&full, &nodes);
    let mut seven = owned(&mut detached, 7);
    let before = seven.frontier(64, None).missing;

    let batch3 = of_branch(&nodes, 3);
    assert!(!batch3.is_empty());
    let err = seven.apply(batch3, NodeEncoding::Wire);
    assert!(matches!(err, Err(SHAMapError::InvalidState(_))));
    assert_eq!(
        seven.frontier(64, None).missing,
        before,
        "a refused node changes nothing"
    );
    for (id, _) in &before {
        assert_eq!(select_branch(0, id.node_id()), 7);
    }

    // The same nodes land under branch 3 and nowhere else.
    let mut three = owned(&mut detached, 3);
    three
        .apply(of_branch(&nodes, 3), NodeEncoding::Wire)
        .unwrap();
    for (id, _) in three.frontier(64, None).missing {
        assert_eq!(select_branch(0, id.node_id()), 3);
    }
    assert!(three.is_complete());
    assert!(!seven.is_complete());
}

#[test]
fn complete_is_false_while_any_shard_is_unloaded() {
    let full = tree(&[key(3, 1), key(3, 2), key(7, 3), key(7, 4)]);
    let header_hash = full.root_hash();
    let nodes = wire_nodes(&full);
    let mut detached = detach(&full, &nodes);
    assert_eq!(detached.root.root_hash(), header_hash);

    let mut three = owned(&mut detached, 3);
    three
        .apply(of_branch(&nodes, 3), NodeEncoding::Wire)
        .unwrap();
    let sealed3 = three.seal().unwrap();

    // Branch 7 is known to the root and not loaded.
    let seven = owned(&mut detached, 7);
    assert!(!seven.is_complete());
    let seven = match seven.seal() {
        Err(SealError::Incomplete(shard)) => *shard,
        other => panic!("an unloaded branch sealed: {other:?}"),
    };
    assert!(!seven.is_complete(), "the shard comes back as it was");

    // Without a sealed branch 7 there is no map to declare complete.
    let DetachedSync { root, branches } = detached;
    let mut sealed: Vec<SealedBranch> = branches
        .into_iter()
        .filter_map(|b| match b {
            DetachedBranch::Settled(s) if s.branch() != 3 && s.branch() != 7 => Some(s),
            _ => None,
        })
        .collect();
    sealed.push(sealed3);
    assert_eq!(sealed.len(), BRANCH_FACTOR - 1);
    assert!(root.attach(sealed).is_err());
}

#[test]
fn known_root_child_that_is_unloaded_names_itself_as_missing() {
    let full = tree(&[key(3, 1), key(3, 2), key(7, 3)]);
    let nodes = wire_nodes(&full);
    let mut detached = detach(&full, &nodes);
    let expected = detached.root.child_hash(3);
    assert_ne!(expected, [0u8; 32]);

    let mut three = owned(&mut detached, 3);
    assert_eq!(three.expected_hash(), expected);
    let frontier = three.frontier(8, None);
    assert!(!frontier.complete);
    assert_eq!(
        frontier.missing,
        vec![(SHAMapNodeID::root().child(3).unwrap(), expected)]
    );
    // A leaf directly under the root is owned too, and is just as unloaded.
    let mut seven = owned(&mut detached, 7);
    assert_eq!(seven.frontier(8, None).missing.len(), 1);
    assert!(matches!(seven.seal(), Err(SealError::Incomplete(_))));
}

#[test]
fn hash_mismatch_rejects_bad_peer_without_poisoning_shard() {
    let full = tree(&[key(3, 1), key(3, 2), key(7, 3)]);
    let other = tree(&[key(3, 9), key(3, 10), key(7, 3)]);
    let nodes = wire_nodes(&full);
    let wrong = wire_nodes(&other);
    let mut detached = detach(&full, &nodes);
    let mut three = owned(&mut detached, 3);

    let id = SHAMapNodeID::root().child(3).unwrap();
    let err = three.apply(vec![(id, wrong[&id].clone())], NodeEncoding::Wire);
    assert!(matches!(err, Err(SHAMapError::HashMismatch { .. })));
    assert!(!three.has_failed());
    assert!(!three.is_complete());

    // An honest peer supplying the valid node afterwards completes and seals the shard.
    let again = three.apply(of_branch(&nodes, 3), NodeEncoding::Wire);
    assert!(again.is_ok());
    assert!(three.is_complete());
    assert!(three.seal().is_ok());
}

#[test]
fn child_before_parent_is_queued_not_reasked() {
    let keys: Vec<[u8; 32]> = (0..30).map(|n| key(3, n)).collect();
    let full = tree(&keys);
    let nodes = wire_nodes(&full);
    let mut detached = detach(&full, &nodes);
    let mut three = owned(&mut detached, 3);

    // Deepest first: every child arrives before its parent.
    let mut batch = of_branch(&nodes, 3);
    batch.sort_by_key(|(id, _)| std::cmp::Reverse(id.depth()));
    let total = batch.len();
    assert!(batch.first().unwrap().0.depth() > batch.last().unwrap().0.depth());
    let done = three.apply(batch, NodeEncoding::Wire).unwrap();
    assert_eq!(done.applied, total);
    assert_eq!(done.orphaned, 0);
    assert!(three.is_complete());

    // A child whose parent is in no batch is dropped, and only the parent is asked for.
    let mut detached = detach(&full, &nodes);
    let mut three = owned(&mut detached, 3);
    let top = SHAMapNodeID::root().child(3).unwrap();
    let orphan: Vec<_> = of_branch(&nodes, 3)
        .into_iter()
        .filter(|(id, _)| id.depth() == 2)
        .take(1)
        .collect();
    assert_eq!(orphan.len(), 1);
    let done = three.apply(orphan, NodeEncoding::Wire).unwrap();
    assert_eq!(done.applied, 0, "an orphan is not progress");
    assert_eq!(done.orphaned, 1);
    let missing = three.frontier(64, None).missing;
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].0, top);
}

#[test]
fn worker_api_takes_a_branch_arc() {
    let full = tree(&[key(3, 1), key(3, 2)]);
    let header_hash = full.root_hash();
    let nodes = wire_nodes(&full);
    // `detach_for_sync` takes the map by value. From here the root is two
    // hashes in `DetachedRoot`; there is no root node for a worker to borrow.
    let mut detached = detach(&full, &nodes);
    let mut three = owned(&mut detached, 3);

    let root_id = SHAMapNodeID::root();
    let err = three.apply(vec![(root_id, nodes[&root_id].clone())], NodeEncoding::Wire);
    assert!(matches!(err, Err(SHAMapError::InvalidState(_))));

    three
        .apply(of_branch(&nodes, 3), NodeEncoding::Wire)
        .unwrap();
    assert_eq!(detached.root.root_hash(), header_hash);
    assert!(detached.root.check_root_wire(&nodes[&root_id]).is_ok());
}

#[test]
fn duplicate_branch_node_keeps_loaded_descendants() {
    let keys: Vec<[u8; 32]> = (0..30).map(|n| key(3, n)).collect();
    let full = tree(&keys);
    let nodes = wire_nodes(&full);
    let mut detached = detach(&full, &nodes);
    let mut three = owned(&mut detached, 3);
    let batch = of_branch(&nodes, 3);
    let total = batch.len();
    assert!(total > 3);
    three.apply(batch, NodeEncoding::Wire).unwrap();
    assert!(three.is_complete());

    // The branch root and an inner node below it arrive again.
    let top = SHAMapNodeID::root().child(3).unwrap();
    let inner = of_branch(&nodes, 3)
        .into_iter()
        .find(|(id, bytes)| id.depth() == 2 && *bytes.last().unwrap() >= 2)
        .expect("an inner node at depth 2");
    let again = three
        .apply(vec![(top, nodes[&top].clone()), inner], NodeEncoding::Wire)
        .unwrap();
    assert_eq!(again.duplicates, 2);
    assert_eq!(again.applied, 0);
    assert!(
        three.is_complete(),
        "a matching duplicate must not unload what is below it"
    );
    assert!(three.frontier(64, None).missing.is_empty());

    // The whole batch again is all duplicates, and the branch still seals.
    let again = three
        .apply(of_branch(&nodes, 3), NodeEncoding::Wire)
        .unwrap();
    assert_eq!(again.duplicates, total);
    let sealed = three.seal().unwrap();
    assert_eq!(sealed.hash(), detached.root.child_hash(3));
}

#[test]
fn duplicate_root_is_checked_and_not_reinstalled() {
    let full = tree(&[key(3, 1), key(7, 2)]);
    let other = tree(&[key(3, 1), key(7, 9)]);
    let nodes = wire_nodes(&full);
    let root_id = SHAMapNodeID::root();
    let detached = detach(&full, &nodes);
    assert!(detached.root.check_root_wire(&nodes[&root_id]).is_ok());
    let wrong = wire_nodes(&other);
    assert!(matches!(
        detached.root.check_root_wire(&wrong[&root_id]),
        Err(SHAMapError::HashMismatch { .. })
    ));
    let map = seal_all(detached, &nodes);
    assert_eq!(map.root_hash(), full.root_hash());
}

#[test]
fn root_that_does_not_hash_to_the_header_is_rejected() {
    let full = tree(&[key(3, 1), key(7, 2)]);
    let other = tree(&[key(3, 1), key(7, 9)]);
    let wrong = wire_nodes(&other);
    let mut sync = SHAMap::new_syncing(SHAMapKind::State, full.root_hash());
    let err = sync.add_root_node_wire(&wrong[&SHAMapNodeID::root()]);
    assert!(matches!(err, Err(SHAMapError::HashMismatch { .. })));
    // Nothing was installed, so there is nothing to hand out.
    assert!(sync.detach_for_sync(None).is_err());
}

#[test]
fn leaf_under_the_root_keeps_its_kind_and_prefix_checks() {
    let full = tree(&[key(3, 1), key(9, 2)]);
    let nodes = wire_nodes(&full);
    let leaf_id = SHAMapNodeID::root().child(3).unwrap();
    let leaf_wire = nodes[&leaf_id].clone();
    let leaf_hash = {
        let mut d = detach(&full, &nodes);
        owned(&mut d, 3).expected_hash()
    };

    // A root that holds the same leaf hash under branch 7, where the key does not belong.
    let mut child_hashes = [[0u8; 32]; BRANCH_FACTOR];
    child_hashes[7] = leaf_hash;
    let crafted_root = compute_inner_hash(&child_hashes);
    let mut root_wire = leaf_hash.to_vec();
    root_wire.push(7);
    root_wire.push(WIRE_TYPE_COMPRESSED_INNER);

    let mut sync = SHAMap::new_syncing(SHAMapKind::State, crafted_root);
    sync.add_root_node_wire(&root_wire).unwrap();
    let mut detached = sync.detach_for_sync(None).unwrap();
    let mut seven = owned(&mut detached, 7);
    let wrong_place = SHAMapNodeID::root().child(7).unwrap();
    let err = seven.apply(vec![(wrong_place, leaf_wire.clone())], NodeEncoding::Wire);
    assert!(
        matches!(err, Err(SHAMapError::InvalidState(msg)) if msg.contains("prefix")),
        "{err:?}"
    );
    assert!(seven.has_failed());

    // The same leaf hash under branch 3 of a transaction tree: right place, wrong kind.
    let mut child_hashes = [[0u8; 32]; BRANCH_FACTOR];
    child_hashes[3] = leaf_hash;
    let crafted_root = compute_inner_hash(&child_hashes);
    let mut root_wire = leaf_hash.to_vec();
    root_wire.push(3);
    root_wire.push(WIRE_TYPE_COMPRESSED_INNER);
    let mut sync = SHAMap::new_syncing(SHAMapKind::TransactionWithMeta, crafted_root);
    sync.add_root_node_wire(&root_wire).unwrap();
    let mut detached = sync.detach_for_sync(None).unwrap();
    let mut three = owned(&mut detached, 3);
    let err = three.apply(vec![(leaf_id, leaf_wire)], NodeEncoding::Wire);
    assert!(
        matches!(err, Err(SHAMapError::InvalidState(msg)) if msg.contains("kind")),
        "{err:?}"
    );
}

#[test]
fn empty_map_detaches_and_attaches_empty() {
    let empty = SHAMap::new_syncing(SHAMapKind::TransactionWithMeta, [0u8; 32]);
    assert!(empty.is_complete());
    let DetachedSync { root, branches } = empty.detach_for_sync(None).unwrap();
    assert_eq!(root.root_hash(), [0u8; 32]);
    let sealed: Vec<SealedBranch> = branches
        .into_iter()
        .map(|b| match b {
            DetachedBranch::Settled(s) => s,
            DetachedBranch::Owned(_) => panic!("an empty tree has no branch to own"),
        })
        .collect();
    let map = root.attach(sealed).unwrap();
    assert!(map.is_empty());
    assert!(map.is_complete());
    assert_eq!(map.root_hash(), [0u8; 32]);
    assert_eq!(map.kind(), SHAMapKind::TransactionWithMeta);
}

#[test]
fn attach_takes_only_the_committed_branches() {
    let a = tree(&[key(3, 1), key(3, 2), key(7, 3)]);
    let b = tree(&[key(3, 1), key(3, 5), key(7, 3)]);
    let nodes_a = wire_nodes(&a);
    let nodes_b = wire_nodes(&b);

    // Branch 3 sealed for tree B does not attach under tree A's root.
    let mut detached_b = detach(&b, &nodes_b);
    let mut foreign = owned(&mut detached_b, 3);
    foreign
        .apply(of_branch(&nodes_b, 3), NodeEncoding::Wire)
        .unwrap();
    let foreign = foreign.seal().unwrap();

    let mut detached_a = detach(&a, &nodes_a);
    let mut seven = owned(&mut detached_a, 7);
    seven
        .apply(of_branch(&nodes_a, 7), NodeEncoding::Wire)
        .unwrap();
    let seven = seven.seal().unwrap();
    let _ = owned(&mut detached_a, 3);
    let DetachedSync { root, branches } = detached_a;
    let mut sealed: Vec<SealedBranch> = branches
        .into_iter()
        .filter_map(|e| match e {
            DetachedBranch::Settled(s) if s.branch() != 3 && s.branch() != 7 => Some(s),
            _ => None,
        })
        .collect();
    sealed.push(foreign);
    sealed.push(seven);
    assert!(matches!(
        root.attach(sealed),
        Err(SHAMapError::HashMismatch { .. })
    ));

    // The same branch twice is not sixteen branches.
    let mut detached_a = detach(&a, &nodes_a);
    let _ = owned(&mut detached_a, 3);
    let _ = owned(&mut detached_a, 7);
    let DetachedSync { root, branches } = detached_a;
    let mut sealed: Vec<SealedBranch> = branches
        .into_iter()
        .filter_map(|e| match e {
            DetachedBranch::Settled(s) if s.branch() != 3 => Some(s),
            _ => None,
        })
        .collect();
    sealed.push(empty_branch(0));
    assert_eq!(sealed.len(), BRANCH_FACTOR);
    assert!(root.attach(sealed).is_err());
}

/// The failure this design exists to stop: a branch goes missing below a node
/// that kept its hash from before the write. Nothing is unloaded, so a
/// completeness flag says done. Only hashing the content again shows it.
#[test]
fn seal_hashes_the_content_and_catches_a_lost_branch() {
    let keys: Vec<[u8; 32]> = (0..30).map(|n| key(3, n)).collect();
    let full = tree(&keys);
    let nodes = wire_nodes(&full);
    let mut detached = detach(&full, &nodes);
    let mut three = owned(&mut detached, 3);
    three
        .apply(of_branch(&nodes, 3), NodeEncoding::Wire)
        .unwrap();
    assert!(three.is_complete());

    let BranchSlot::Inner(top) = three.slot_mut() else {
        panic!("branch 3 is an inner node");
    };
    let cached_before = top.hash();
    let inner = InnerNode::make_mut_preserve_hash(top);
    let lost = inner
        .branches
        .iter()
        .position(|slot| !slot.is_empty())
        .unwrap();
    inner.branches[lost] = BranchSlot::Empty;
    inner.refresh_has_unloaded();
    assert_eq!(top.hash(), cached_before, "the cached hash still matches");
    assert!(three.is_complete(), "and nothing is unloaded");
    assert_eq!(three.slot_mut().hash(), three.expected_hash());

    match three.seal() {
        Err(SealError::Corrupt(SHAMapError::HashMismatch { .. })) => {}
        other => panic!("a branch with a lost child sealed: {other:?}"),
    }
}

#[test]
fn verify_deep_agrees_with_a_map_built_by_insert() {
    let keys: Vec<[u8; 32]> = (0..200).map(|n| key((n % 16) as u8, n)).collect();
    let full = tree(&keys);
    assert_eq!(full.verify_deep().unwrap(), full.root_hash());
    let nodes = wire_nodes(&full);
    let map = seal_all(detach(&full, &nodes), &nodes);
    assert_eq!(map.verify_deep().unwrap(), full.root_hash());
    assert!(map.iter().eq(full.iter()));
    assert!(!Arc::ptr_eq(&map.root, &full.root));

    let mut partial = SHAMap::new_syncing(SHAMapKind::State, full.root_hash());
    partial
        .add_root_node_wire(&nodes[&SHAMapNodeID::root()])
        .unwrap();
    assert!(matches!(
        partial.verify_deep(),
        Err(SHAMapError::MissingNode { .. })
    ));
}

#[test]
fn apply_rolls_back_valid_node_when_later_node_has_hash_mismatch() {
    let full = tree(&[key(3, 1), key(7, 2)]);
    let other = tree(&[key(3, 9), key(7, 2)]);
    let nodes = wire_nodes(&full);
    let wrong = wire_nodes(&other);
    let mut detached = detach(&full, &nodes);
    let mut three = owned(&mut detached, 3);

    let id_1 = SHAMapNodeID::root().child(3).unwrap();
    let expected_hash = three.expected_hash();
    let valid_wire = nodes[&id_1].clone();
    let corrupt_wire = wrong[&id_1].clone();

    // Peer sends the valid missing node followed by a corrupt node in the same batch.
    let err = three.apply(
        vec![(id_1, valid_wire.clone()), (id_1, corrupt_wire)],
        NodeEncoding::Wire,
    );
    assert!(matches!(err, Err(SHAMapError::HashMismatch { .. })));
    assert!(!three.has_failed());
    assert!(!three.is_complete());
    assert_eq!(
        three.frontier(16, None).missing,
        vec![(id_1, expected_hash)],
        "failed apply must not leave earlier nodes from the batch linked"
    );

    // Subsequent honest retry must apply the node and allow sealing.
    let applied = three
        .apply(vec![(id_1, valid_wire)], NodeEncoding::Wire)
        .unwrap();
    assert_eq!(
        applied,
        ShardApply {
            applied: 1,
            duplicates: 0,
            orphaned: 0,
            rejected: 0,
        }
    );
    assert!(three.is_complete());
    assert!(three.seal().is_ok());
}

#[test]
fn apply_rolls_back_cow_inner_mutations_on_hash_mismatch() {
    let full = tree(&[key(3, 1), key(3, 2), key(7, 3)]);
    let other = tree(&[key(3, 9), key(3, 10), key(7, 3)]);
    let nodes = wire_nodes(&full);
    let wrong = wire_nodes(&other);
    let mut detached = detach(&full, &nodes);
    let mut three = owned(&mut detached, 3);

    let top = SHAMapNodeID::root().child(3).unwrap();
    three
        .apply(vec![(top, nodes[&top].clone())], NodeEncoding::Wire)
        .unwrap();
    let missing_before = three.frontier(16, None).missing;
    assert_eq!(missing_before.len(), 2);

    let (id_a, _) = missing_before[0];
    let (id_b, _) = missing_before[1];
    let valid_a = nodes[&id_a].clone();
    let valid_b = nodes[&id_b].clone();
    // Any well-formed wire node whose hash differs from id_b's expected hash.
    let corrupt_b = wrong[&top].clone();

    let err = three.apply(
        vec![(id_a, valid_a.clone()), (id_b, corrupt_b)],
        NodeEncoding::Wire,
    );
    assert!(matches!(err, Err(SHAMapError::HashMismatch { .. })));
    assert!(!three.has_failed());
    assert!(!three.is_complete());
    assert_eq!(
        three.frontier(16, None).missing,
        missing_before,
        "CoW inner-node mutation from id_a must be rolled back when id_b fails"
    );

    let applied = three
        .apply(vec![(id_a, valid_a), (id_b, valid_b)], NodeEncoding::Wire)
        .unwrap();
    assert_eq!(
        applied,
        ShardApply {
            applied: 2,
            duplicates: 0,
            orphaned: 0,
            rejected: 0,
        }
    );
    assert!(three.is_complete());
    assert!(three.seal().is_ok());
}

#[test]
fn apply_rolls_back_slot_but_preserves_failed_latch_on_structural_corruption() {
    let full = tree(&[key(3, 1), key(9, 2)]);
    let nodes = wire_nodes(&full);
    let leaf_id = SHAMapNodeID::root().child(3).unwrap();
    let leaf_wire = nodes[&leaf_id].clone();
    let leaf_hash = {
        let mut d = detach(&full, &nodes);
        owned(&mut d, 3).expected_hash()
    };
    let leaf_sub_branch = select_branch(1, &key(3, 1));
    let wrong_sub_branch = (leaf_sub_branch + 1) % 16;

    // Craft a depth-1 inner node under branch 3 that commits `leaf_hash` at both its
    // true sub-branch and a mismatched sub-branch.
    let mut inner_children = [[0u8; 32]; BRANCH_FACTOR];
    inner_children[leaf_sub_branch as usize] = leaf_hash;
    inner_children[wrong_sub_branch as usize] = leaf_hash;
    let inner_hash = compute_inner_hash(&inner_children);
    let mut inner_wire = Vec::new();
    for (idx, h) in inner_children.iter().enumerate() {
        if *h != [0u8; 32] {
            inner_wire.extend_from_slice(h);
            inner_wire.push(idx as u8);
        }
    }
    inner_wire.push(WIRE_TYPE_COMPRESSED_INNER);

    let mut root_children = [[0u8; 32]; BRANCH_FACTOR];
    root_children[3] = inner_hash;
    let root_hash = compute_inner_hash(&root_children);
    let mut root_wire = inner_hash.to_vec();
    root_wire.push(3);
    root_wire.push(WIRE_TYPE_COMPRESSED_INNER);

    let mut sync = SHAMap::new_syncing(SHAMapKind::State, root_hash);
    sync.add_root_node_wire(&root_wire).unwrap();
    let mut detached = sync.detach_for_sync(None).unwrap();
    let mut three = owned(&mut detached, 3);

    let top_id = SHAMapNodeID::root().child(3).unwrap();
    let good_child = top_id.child(leaf_sub_branch).unwrap();
    let bad_child = top_id.child(wrong_sub_branch).unwrap();

    // Valid inner + valid leaf followed by structurally corrupt (prefix-mismatched) leaf.
    let err = three.apply(
        vec![
            (top_id, inner_wire),
            (good_child, leaf_wire.clone()),
            (bad_child, leaf_wire),
        ],
        NodeEncoding::Wire,
    );
    assert!(
        matches!(err, Err(SHAMapError::InvalidState(msg)) if msg.contains("prefix")),
        "{err:?}"
    );
    assert!(
        three.has_failed(),
        "structural corruption must remain latched"
    );
    assert!(
        matches!(three.slot_mut(), BranchSlot::Unloaded(_)),
        "slot must be rolled back to unloaded"
    );
    assert!(matches!(
        three.apply(Vec::new(), NodeEncoding::Wire),
        Err(SHAMapError::InvalidState(_))
    ));
}
