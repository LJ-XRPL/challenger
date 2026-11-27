//! Comprehensive `rippled` differential parity and adversarial tests for `xrpl-shamap`.

use std::collections::HashMap;

use xrpl_crypto::{sha512_half, Hash256, HashPrefix};
use xrpl_shamap::{
    compute_inner_hash, compute_inner_hash_v2, compute_leaf_hash, compute_ledger_header_hash,
    select_branch, verify_proof, verify_proof_extract, DecodedNode, LedgerHeader, SHAMap,
    SHAMapDiffItem, SHAMapDiffKind, SHAMapError, SHAMapKind, SHAMapNodeID, SHAMapNodeType,
    SHAMapProof, SHAMapProofOutcome, LCF_NO_CONSENSUS_TIME, WIRE_TYPE_COMPRESSED_INNER,
    WIRE_TYPE_INNER,
};

fn decode_key(hex_str: &str) -> [u8; 32] {
    let bytes = hex::decode(hex_str).expect("valid 64-hex key");
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Helper matching `rippled`'s `intToVuc(int v)` (`SHAMap_test.cpp:249`: 32 bytes filled with `v as u8`).
fn int_to_vuc(v: u8) -> Vec<u8> {
    vec![v; 32]
}

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn test_shamap_is_send_and_sync() {
    assert_send_sync::<SHAMap>();
    assert_send_sync::<SHAMapProof>();
    assert_send_sync::<LedgerHeader>();
    assert_send_sync::<SHAMapNodeID>();
}

#[test]
fn test_rippled_cumulative_khashes_insert_and_delete() {
    let keys = [
        decode_key("b92891fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8"),
        decode_key("b92881fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8"),
        decode_key("b92691fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8"),
        decode_key("b92791fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8"),
        decode_key("b91891fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8"),
        decode_key("b99891fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8"),
        decode_key("f22891fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8"),
        decode_key("292891fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8"),
    ];
    let expected_hashes = [
        "B7387CFEA0465759ADC718E8C42B52D2309D179B326E239EB5075C64B6281F7F",
        "FBC195A9592A54AB44010274163CB6BA95F497EC5BA0A8831845467FB2ECE266",
        "4E7D2684B65DFD48937FFB775E20175C43AF0C94066F7D5679F51AE756795B75",
        "7A2F312EB203695FFD164E038E281839EEF06A1B99BFC263F3CECC6C74F93E07",
        "395A6691A372387A703FB0F2C6D2C405DAF307D0817F8F0E207596462B0E3A3E",
        "D044C0A696DE3169CC70AE216A1564D69DE96582865796142CE7D98A84D9DDE4",
        "76DCC77C4027309B5A91AD164083264D70B77B5E43E08AEDA5EBF94361143615",
        "DF4220E93ADC6F5569063A01B4DC79F8DB9553B6A3222ADE23DEA02BBE7230E5",
    ];

    let mut map = SHAMap::new(SHAMapKind::TransactionNoMeta);
    assert_eq!(map.root_hash(), [0u8; 32]);
    assert!(map.is_empty());

    for i in 0..keys.len() {
        map.insert(keys[i], int_to_vuc(i as u8)).unwrap();
        assert_eq!(hex::encode_upper(map.root_hash()), expected_hashes[i]);
        assert_eq!(map.len(), i + 1);
    }

    // Verify 1-leaf root invariant directly: root is InnerNode, NOT raw leaf hash
    let mut single = SHAMap::new(SHAMapKind::TransactionNoMeta);
    single.insert(keys[0], int_to_vuc(0)).unwrap();
    let leaf_hash = compute_leaf_hash(SHAMapKind::TransactionNoMeta, &keys[0], &int_to_vuc(0));
    assert_ne!(single.root_hash(), leaf_hash);
    let mut branches = [[0u8; 32]; 16];
    branches[select_branch(0, &keys[0]) as usize] = leaf_hash;
    assert_eq!(single.root_hash(), compute_inner_hash(&branches));
    assert_eq!(hex::encode_upper(single.root_hash()), expected_hashes[0]);

    // Verify sorted iteration order matches big-endian key order
    let iterated_keys: Vec<[u8; 32]> = map.iter().map(|(k, _)| *k).collect();
    let mut sorted_keys = keys.to_vec();
    sorted_keys.sort();
    assert_eq!(iterated_keys, sorted_keys);

    // Reverse delete reproduces all intermediate hashes and returns to [0; 32]
    for i in (1..keys.len()).rev() {
        assert!(map.delete(&keys[i]));
        assert_eq!(hex::encode_upper(map.root_hash()), expected_hashes[i - 1]);
    }
    assert!(map.delete(&keys[0]));
    assert!(!map.delete(&keys[0]));
    assert_eq!(map.root_hash(), [0u8; 32]);
    assert!(map.is_empty());
}

#[test]
fn test_leaf_hash_variants_and_insert_tx() {
    let key = decode_key("b92891fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8");
    let data = vec![0xAAu8; 16];

    assert_eq!(
        hex::encode_upper(compute_leaf_hash(SHAMapKind::State, &key, &data)),
        "ECCDCBDC28C29B7697FD6834880E6632096FD1A40137B83A2CF25D70CDB7C6BF"
    );
    assert_eq!(
        hex::encode_upper(compute_leaf_hash(
            SHAMapKind::TransactionWithMeta,
            &key,
            &data
        )),
        "5BFE6308482C779B81E4CBFB9114D75B651737D23958E06D3222E5620E2AB54F"
    );
    assert_eq!(
        hex::encode_upper(compute_leaf_hash(
            SHAMapKind::TransactionNoMeta,
            &key,
            &data
        )),
        "C63571763E57F6E3F7E8FE2025B4B5F1EA44594289E56049632B30D0AAEA19C6"
    );
    // 03-shamap.md: empty AccountState leaf hashes to [0; 32]
    assert_eq!(compute_leaf_hash(SHAMapKind::State, &key, &[]), [0u8; 32]);

    // insert_tx derives key from sha512_half(TXN\0 || data)
    let mut tx_map = SHAMap::new(SHAMapKind::TransactionNoMeta);
    let tx_bytes = b"sample-signed-tx-blob-bytes".to_vec();
    let expected_tx_id = xrpl_crypto::sha512_half_prefixed(HashPrefix::TransactionId, &[&tx_bytes]);
    let returned_id = tx_map.insert_tx(tx_bytes.clone()).unwrap();
    assert_eq!(returned_id, expected_tx_id);
    assert_eq!(tx_map.get(&returned_id), Some(tx_bytes.as_slice()));

    // insert_tx on State map must fail cleanly
    let mut state_map = SHAMap::new(SHAMapKind::State);
    assert!(matches!(
        state_map.insert_tx(tx_bytes),
        Err(SHAMapError::InvalidState(_))
    ));
}

#[test]
fn test_ledger_header_vectors_and_codecs() {
    let mut genesis = LedgerHeader {
        ledger_seq: 1,
        drops: 100_000_000_000_000_000,
        parent_hash: [0u8; 32],
        tx_hash: [0u8; 32],
        account_hash: [0u8; 32],
        parent_close_time: 0,
        close_time: 0,
        close_time_resolution: 10,
        close_flags: 0,
        hash: [0u8; 32],
        validated: false,
        accepted: false,
    };
    let h1 = genesis.update_hash();
    assert_eq!(
        hex::encode_upper(h1),
        "A6E882A1DCE662A38B1CC195D28B23B5BE3838C14E4EC1A8A05260FFFCFB911E"
    );
    assert_eq!(
        hex::encode_upper(genesis.encode_raw(false)),
        "00000001016345785D8A000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000A00"
    );
    assert!(genesis.close_agree());

    let h_non_consensus = LedgerHeader {
        ledger_seq: 32570,
        drops: 99_999_999_999_999_990,
        parent_hash: [0x11; 32],
        tx_hash: [0x22; 32],
        account_hash: [0x33; 32],
        parent_close_time: 400_000_000,
        close_time: 400_000_010,
        close_time_resolution: 10,
        close_flags: LCF_NO_CONSENSUS_TIME,
        hash: [0u8; 32],
        validated: false,
        accepted: false,
    };
    assert!(!h_non_consensus.close_agree());
    assert_eq!(
        hex::encode_upper(compute_ledger_header_hash(&h_non_consensus)),
        "450A9DD0838D89B2B5A94EA96700E48BC24E6CDAF21AAED91DB0AFBE73E9A2D5"
    );
    let prefixed = h_non_consensus.encode_prefixed();
    let decoded = LedgerHeader::decode_prefixed(&prefixed, false).unwrap();
    assert_eq!(
        hex::encode_upper(decoded.hash),
        "450A9DD0838D89B2B5A94EA96700E48BC24E6CDAF21AAED91DB0AFBE73E9A2D5"
    );
    assert!(LedgerHeader::decode_raw(&[0u8; 117], false).is_err());
}

#[test]
fn test_collapse_only_when_single_leaf_and_kh1_kh4_delta() {
    let kh1 = decode_key("092891fe4ef6cee585fdc6fda0e09eb4d386363158ec3321b8123e5a772c6ca7");
    let kh2 = decode_key("436ccbac3347baa1f1e53baeef1f43334da88f1f6d70d963b833afd6dfa289fe");
    let kh3 = decode_key("b92891fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8");
    let kh4 = decode_key("b92891fe4ef6cee585fdc6fda2e09eb4d386363158ec3321b8123e5a772c6ca8");

    // Two keys sharing prefix `b928...` (`kh3`, `kh4` diverge at nibble 18: 1 vs 2)
    // plus `kh1` at nibble 0 = `0`, and `kh5` at nibble 0 = `b` with nibble 1 = `0` (`b0...`).
    // Deleting `b0...` leaves an inner node at depth 1 whose sole child is an inner node
    // holding `kh3` and `kh4` (>= 2 leaves) -> MUST NOT collapse!
    let kh5 = decode_key("b02891fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8");
    let mut map = SHAMap::new(SHAMapKind::State);
    map.insert(kh1, vec![1; 16]).unwrap();
    map.insert(kh3, vec![3; 16]).unwrap();
    map.insert(kh4, vec![4; 16]).unwrap();
    map.insert(kh5, vec![5; 16]).unwrap();

    // Expected hash of map containing only {kh1, kh3, kh4} built from scratch:
    let mut ref_map = SHAMap::new(SHAMapKind::State);
    ref_map.insert(kh1, vec![1; 16]).unwrap();
    ref_map.insert(kh3, vec![3; 16]).unwrap();
    ref_map.insert(kh4, vec![4; 16]).unwrap();

    assert!(map.delete(&kh5));
    // Notice: ref_map collapsed `kh3`/`kh4` straight up to depth 0 branch `0xb` (since no `b0` existed);
    //Wait! Let's verify: in `ref_map`, `kh3` and `kh4` share nibbles 0..17 (`b92891fe4ef6cee585`), so
    // `ref_map` ALSO has the inner chain from depth 1..18! And `map` after deleting `kh5` has the
    // exact same inner chain from depth 1..18 (none collapsed because >= 2 leaves)!
    assert_eq!(map.root_hash(), ref_map.root_hash());

    // Now delete `kh4`: all single-child inner nodes 18..1 MUST collapse into `kh3` at depth 1!
    assert!(map.delete(&kh4));
    let mut two_leaf_ref = SHAMap::new(SHAMapKind::State);
    two_leaf_ref.insert(kh1, vec![1; 16]).unwrap();
    two_leaf_ref.insert(kh3, vec![3; 16]).unwrap();
    assert_eq!(map.root_hash(), two_leaf_ref.root_hash());

    // Verify diff between snapshots
    let snap = map.immutable_snapshot();
    map.insert(kh2, vec![2; 16]).unwrap();
    map.update(kh1, vec![9; 16]).unwrap();
    assert!(map.delete(&kh3));

    let diffs = snap.diff(&map);
    assert_eq!(
        diffs,
        vec![
            SHAMapDiffItem {
                key: kh1,
                kind: SHAMapDiffKind::Modified,
                old_data: Some(vec![1; 16]),
                new_data: Some(vec![9; 16]),
            },
            SHAMapDiffItem {
                key: kh2,
                kind: SHAMapDiffKind::Added,
                old_data: None,
                new_data: Some(vec![2; 16]),
            },
            SHAMapDiffItem {
                key: kh3,
                kind: SHAMapDiffKind::Deleted,
                old_data: Some(vec![3; 16]),
                new_data: None,
            },
        ]
    );
}

#[test]
fn test_depth_64_fanout_proof_and_collapse() {
    let mut map = SHAMap::new(SHAMapKind::State);
    let mut keys = Vec::new();
    for nib in 0u8..16 {
        let mut key = [0xAAu8; 32];
        key[31] = 0xA0 | nib;
        keys.push(key);
        map.insert(key, vec![nib + 10; 16]).unwrap();
    }
    assert_eq!(map.len(), 16);

    // Every leaf sits at depth 64 -> proof path length MUST be 65 (64 inners + 1 leaf)
    for (idx, key) in keys.iter().enumerate() {
        let path = map.get_proof_path(key).expect("key exists");
        assert_eq!(path.len(), 65);
        assert!(verify_proof(&map.root_hash(), key, &path));
        let extracted = verify_proof_extract(&map.root_hash(), key, &path).unwrap();
        assert_eq!(extracted, vec![idx as u8 + 10; 16]);
    }

    // Delete 15 of them; the 16th collapses all 63 intermediate inner nodes back to root
    for key in &keys[1..] {
        assert!(map.delete(key));
    }
    assert_eq!(map.len(), 1);
    let path_after = map.get_proof_path(&keys[0]).unwrap();
    assert_eq!(path_after.len(), 2); // root inner (depth 0) + leaf (depth 1)

    let mut fresh = SHAMap::new(SHAMapKind::State);
    fresh.insert(keys[0], vec![10; 16]).unwrap();
    assert_eq!(map.root_hash(), fresh.root_hash());
}

#[test]
fn test_cow_isolation_immutability_and_visit_new_nodes() {
    let mut base = SHAMap::new(SHAMapKind::State);
    for i in 0u8..20 {
        let mut k = [0u8; 32];
        k[0] = i.wrapping_mul(13);
        k[1] = i;
        base.insert(k, vec![i + 1; 20]).unwrap();
    }
    let base_hash = base.root_hash();
    let imm = base.immutable_snapshot();
    assert!(imm.is_immutable());

    // Immutable map rejects all mutations
    let mut imm_clone = imm.clone();
    assert!(imm_clone.is_immutable());
    assert_eq!(
        imm_clone.insert([0xFF; 32], vec![1; 16]),
        Err(SHAMapError::Immutable)
    );
    assert_eq!(
        imm_clone.update([0; 32], vec![1; 16]),
        Err(SHAMapError::Immutable)
    );
    assert!(!imm_clone.delete(&[0; 32]));
    assert_eq!(imm_clone.try_delete(&[0; 32]), Err(SHAMapError::Immutable));

    // Mutable snapshot mutates independently without affecting base or imm
    let mut fork = imm.snapshot();
    assert!(!fork.is_immutable());
    let new_key = [0xFE; 32];
    fork.insert(new_key, vec![0x77; 24]).unwrap();

    assert_eq!(base.root_hash(), base_hash);
    assert_eq!(imm.root_hash(), base_hash);
    assert!(imm.get(&new_key).is_none());
    assert_ne!(fork.root_hash(), base_hash);
    assert_eq!(fork.get(&new_key), Some(vec![0x77; 24].as_slice()));

    // visit_new_nodes skips unchanged branches
    let mut visited_all = 0usize;
    fork.visit_nodes(|_| {
        visited_all += 1;
        true
    })
    .unwrap();
    let mut visited_delta = Vec::new();
    fork.visit_new_nodes(Some(&imm), |info| {
        visited_delta.push(info);
        true
    })
    .unwrap();
    assert!(visited_delta.len() < visited_all);
    // Root + new leaf (or intermediate split inner) must be visited
    assert!(visited_delta
        .iter()
        .any(|n| n.node_type == SHAMapNodeType::AccountState));
}

#[test]
fn test_proof_forgeries_and_exclusion_proofs() {
    let mut map = SHAMap::new(SHAMapKind::State);
    let k1 = decode_key("1000000000000000000000000000000000000000000000000000000000000000");
    let k2 = decode_key("2000000000000000000000000000000000000000000000000000000000000000");
    let k_missing_empty =
        decode_key("3000000000000000000000000000000000000000000000000000000000000000");
    let k_missing_divergent =
        decode_key("1100000000000000000000000000000000000000000000000000000000000000");

    // Empty map exclusion proof
    let empty_map = SHAMap::new(SHAMapKind::State);
    let empty_proof = empty_map.prove(&k1).unwrap();
    assert_eq!(empty_proof.outcome, SHAMapProofOutcome::ExcludedEmptyBranch);
    assert_eq!(empty_proof.verify(&[0u8; 32]).unwrap(), None);
    assert!(empty_proof.verify(&[1u8; 32]).is_err());

    map.insert(k1, b"account-one-payload".to_vec()).unwrap();
    map.insert(k2, b"account-two-payload".to_vec()).unwrap();
    let root = map.root_hash();

    // Wire inclusion proof checks
    let path = map.get_proof_path(&k1).unwrap();
    assert!(verify_proof(&root, &k1, &path));
    assert!(!verify_proof(&root, &k2, &path));
    assert!(!verify_proof(&root, &k1, &[]));
    assert!(!verify_proof(&[0u8; 32], &k1, &path));

    // Trailing extra blob after leaf must fail
    let mut with_trailing = path.clone();
    with_trailing.insert(0, path[0].clone());
    assert!(!verify_proof(&root, &k1, &with_trailing));

    // Forged 65-inner-node chain ending at depth 64 must fail
    let mut forged_key = [0u8; 32];
    forged_key[0] = 0xAA;
    let mut forged_nodes: Vec<Vec<u8>> = Vec::new();
    let mut child_hash = sha512_half(b"leaf-dummy");
    // Build leaf-to-root 65 inner nodes
    for d in (0..=64u8).rev() {
        let mut children = [[0u8; 32]; 16];
        let b = if d < 64 {
            select_branch(d, &forged_key) as usize
        } else {
            0
        };
        children[b] = child_hash;
        child_hash = compute_inner_hash(&children);
        let mut wire = Vec::with_capacity(34);
        wire.extend_from_slice(&children[b]);
        wire.push(b as u8);
        wire.push(WIRE_TYPE_COMPRESSED_INNER);
        forged_nodes.push(wire);
    }
    assert_eq!(forged_nodes.len(), 65);
    assert!(!verify_proof(&child_hash, &forged_key, &forged_nodes));

    // Substituted leaf grafted at valid root slot for k_missing_empty must fail
    let fake_leaf_data = b"forged-leaf-payload-data".to_vec();
    let mut fake_leaf_wire = fake_leaf_data;
    fake_leaf_wire.extend_from_slice(&k2); // wrong key!
    fake_leaf_wire.push(1); // kWireTypeAccountState
    let fake_leaf_hash = DecodedNode::from_wire_bytes(&fake_leaf_wire)
        .unwrap()
        .hash();
    let mut forged_root_children = [[0u8; 32]; 16];
    forged_root_children[select_branch(0, &k_missing_empty) as usize] = fake_leaf_hash;
    let forged_root_hash = compute_inner_hash(&forged_root_children);
    let mut forged_root_wire = Vec::new();
    forged_root_wire.extend_from_slice(&fake_leaf_hash);
    forged_root_wire.push(select_branch(0, &k_missing_empty));
    forged_root_wire.push(WIRE_TYPE_COMPRESSED_INNER);
    assert!(!verify_proof(
        &forged_root_hash,
        &k_missing_empty,
        &[fake_leaf_wire, forged_root_wire]
    ));

    // Structured inclusion & exclusion proofs
    let inc = map.prove(&k1).unwrap();
    assert_eq!(inc.outcome, SHAMapProofOutcome::Included);
    assert_eq!(
        inc.verify(&root).unwrap(),
        Some(b"account-one-payload".to_vec())
    );

    let exc_empty = map.prove(&k_missing_empty).unwrap();
    assert_eq!(exc_empty.outcome, SHAMapProofOutcome::ExcludedEmptyBranch);
    assert_eq!(exc_empty.verify(&root).unwrap(), None);

    let exc_div = map.prove(&k_missing_divergent).unwrap();
    assert_eq!(
        exc_div.outcome,
        SHAMapProofOutcome::ExcludedDivergentLeaf { found_key: k1 }
    );
    assert_eq!(exc_div.verify(&root).unwrap(), None);

    // Tampered exclusion proof claiming inclusion must fail
    let mut tampered = exc_div.clone();
    tampered.outcome = SHAMapProofOutcome::Included;
    assert!(tampered.verify(&root).is_err());

    // Tampered proof claiming empty branch at non-empty root must fail
    let mut tampered2 = empty_proof;
    tampered2.key = k1;
    assert!(tampered2.verify(&root).is_err());
}

#[test]
fn test_syncing_wire_and_prefixed_reconstruction() {
    let mut source = SHAMap::new(SHAMapKind::TransactionWithMeta);
    for i in 0u8..30 {
        let mut key = [0u8; 32];
        key[0] = i / 2;
        key[1] = i.wrapping_mul(37);
        key[31] = i;
        let payload = vec![0x50 + i; 24];
        source.insert(key, payload).unwrap();
    }
    let root_hash = source.root_hash();

    // 1. Wire-based sync via get_node_fat
    let mut wire_synced = SHAMap::new_syncing(SHAMapKind::TransactionWithMeta, root_hash);
    assert!(wire_synced.is_syncing());
    assert!(!wire_synced.is_complete());

    let missing_root = wire_synced.missing_nodes(10);
    assert_eq!(missing_root, vec![(SHAMapNodeID::root(), root_hash)]);

    // Wrong root hash rejected
    let bogus_inner = vec![0x99u8; 512]
        .into_iter()
        .chain(std::iter::once(WIRE_TYPE_INNER))
        .collect::<Vec<_>>();
    assert!(matches!(
        wire_synced.add_root_node_wire(&bogus_inner),
        Err(SHAMapError::HashMismatch { .. })
    ));

    // Fetch root + depth 1 via get_node_fat
    let root_fat = source
        .get_node_fat(&SHAMapNodeID::root(), 0, false)
        .unwrap();
    assert_eq!(root_fat.len(), 1);
    wire_synced.add_root_node_wire(&root_fat[0].1).unwrap();

    while !wire_synced.is_complete() {
        let missing = wire_synced.missing_nodes(4);
        assert!(!missing.is_empty());
        for (nid, _hash) in missing {
            let fat = source.get_node_fat(&nid, 1, true).unwrap();
            assert!(!fat.is_empty());
            for (fat_id, wire_bytes) in fat {
                wire_synced
                    .add_known_node_wire(&fat_id, &wire_bytes)
                    .unwrap();
            }
        }
    }

    assert!(wire_synced.is_complete());
    assert!(!wire_synced.is_syncing());
    assert_eq!(wire_synced.root_hash(), root_hash);
    assert!(source.diff(&wire_synced).is_empty());
    assert_eq!(wire_synced.len(), 30);

    // 2. NodeStore-prefixed sync via visit_nodes
    let mut db: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
    source
        .visit_nodes(|info| {
            db.insert(info.hash, info.prefixed_bytes);
            true
        })
        .unwrap();

    let mut db_synced = SHAMap::new_syncing(SHAMapKind::TransactionWithMeta, root_hash);
    let root_blob = db.get(&root_hash).unwrap();
    db_synced.add_root_node_prefixed(root_blob).unwrap();

    while !db_synced.is_complete() {
        for (nid, hash) in db_synced.missing_nodes(16) {
            let blob = db.get(&hash).expect("node exists in NodeStore");
            db_synced.add_known_node_prefixed(&nid, blob).unwrap();
        }
    }
    assert_eq!(db_synced.root_hash(), root_hash);
    assert!(source.diff(&db_synced).is_empty());

    // Empty root syncing is immediately complete
    let empty_sync = SHAMap::new_syncing(SHAMapKind::State, [0u8; 32]);
    assert!(empty_sync.is_complete());
    assert!(empty_sync.missing_nodes(10).is_empty());
}

#[test]
fn test_compressed_vs_full_wire_inner_and_v2_hash() {
    let mut map = SHAMap::new(SHAMapKind::State);
    for b in 0u8..12 {
        let mut key = [0u8; 32];
        key[0] = b << 4;
        map.insert(key, vec![b + 1; 16]).unwrap();
    }
    let fat = map.get_node_fat(&SHAMapNodeID::root(), 0, false).unwrap();
    assert_eq!(*fat[0].1.last().unwrap(), WIRE_TYPE_INNER);
    assert_eq!(fat[0].1.len(), 513);

    // Delete 1 branch -> 11 branches -> compressed inner wire format
    let mut key11 = [0u8; 32];
    key11[0] = 11 << 4;
    assert!(map.delete(&key11));
    let fat_c = map.get_node_fat(&SHAMapNodeID::root(), 0, false).unwrap();
    assert_eq!(*fat_c[0].1.last().unwrap(), WIRE_TYPE_COMPRESSED_INNER);
    assert_eq!(fat_c[0].1.len(), 11 * 33 + 1);

    // Secondary v2 INR\0 hash differs from canonical MIN\0 hash when non-empty
    let DecodedNode::Inner { child_hashes, hash } =
        DecodedNode::from_wire_bytes(&fat_c[0].1).unwrap()
    else {
        panic!("expected inner");
    };
    assert_eq!(hash, map.root_hash());
    let v2 = compute_inner_hash_v2(&child_hashes);
    assert_ne!(v2, [0u8; 32]);
    assert_ne!(v2, hash);
    assert_eq!(
        Hash256(compute_inner_hash(&child_hashes)),
        map.root_hash256()
    );
}

#[test]
fn test_cached_hash_invalidation_and_crud_edge_cases() {
    let mut map = SHAMap::new(SHAMapKind::State);
    let k1 = [0x11u8; 32];
    let k2 = [0x12u8; 32];

    // Insert + hash + mutate while Arc::strong_count == 1
    assert!(map.upsert(k1, b"abcd".to_vec()).unwrap());
    let h1 = map.root_hash();
    assert_eq!(map.try_get(&k1).unwrap(), Some(b"abcd".as_slice()));
    assert!(map.contains_key(&k1));

    // Duplicate insert fails without modifying hash
    assert_eq!(
        map.insert(k1, b"zzzz".to_vec()),
        Err(SHAMapError::DuplicateKey(Hash256(k1)))
    );
    assert_eq!(map.root_hash(), h1);

    // Update existing key invalidates cached root hash
    assert!(!map.put(k1, b"efgh".to_vec()).unwrap());
    let h2 = map.root_hash();
    assert_ne!(h1, h2);

    // Update missing key returns KeyNotFound
    assert_eq!(
        map.update(k2, b"ijkl".to_vec()),
        Err(SHAMapError::KeyNotFound(Hash256(k2)))
    );

    // Synthetic short (< 12B) payload works with get_proof_path / verify_proof,
    // while strict wire decoding rejects < 12B items and zero AccountState keys.
    let path = map.get_proof_path(&k1).unwrap();
    assert!(verify_proof(&h2, &k1, &path));
    assert!(DecodedNode::from_wire_bytes(&path[0]).is_ok());
    assert!(DecodedNode::from_wire_bytes_strict(&path[0]).is_err());

    let mut zero_as_wire = vec![0xAAu8; 16];
    zero_as_wire.extend_from_slice(&[0u8; 32]);
    zero_as_wire.push(1);
    assert!(DecodedNode::from_wire_bytes(&zero_as_wire).is_ok());
    assert!(DecodedNode::from_wire_bytes_strict(&zero_as_wire).is_err());

    // Delete after root_hash invalidates cached hash back to [0; 32]
    assert!(map.try_delete(&k1).unwrap());
    assert_eq!(map.root_hash(), [0u8; 32]);
}
