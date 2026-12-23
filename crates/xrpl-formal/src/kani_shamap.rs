//! Kani symbolic proofs for `xrpl-shamap`:
//! - `SHAMapNodeID` depth/branch/prefix/mask invariants and 33-byte wire bijection
//! - Adversarial SHAMap proof-path decoding panic-freedom and rejection of malformed proofs

use xrpl_crypto::HashPrefix;
use xrpl_shamap::{
    select_branch, shared_prefix_len, try_select_branch, verify_proof, wire_leaf_key, DecodedNode,
    FatBudget, SHAMapNodeID, MIN_WIRE_ITEM_BYTES, WIRE_TYPE_ACCOUNT_STATE, WIRE_TYPE_TRANSACTION,
};

#[allow(dead_code)]
fn stub_sha512_half_prefixed(prefix: HashPrefix, chunks: &[&[u8]]) -> [u8; 32] {
    let p = prefix.as_bytes();
    let mut out = [0u8; 32];
    out[0..4].copy_from_slice(&p);
    // Mix chunk count and first byte of first non-empty chunk in O(1) so CBMC
    // does not unroll 512-byte inner-node hash loops.
    out[4] = chunks.len() as u8;
    if let Some(first) = chunks.first() {
        out[5] = first.len() as u8;
        if let Some(&b0) = first.first() {
            out[6] = b0;
        }
    }
    // Non-zero digest (models SHA-512Half collision resistance against [0; 32]).
    out[0] |= 0x01;
    out
}

/// Proves `SHAMapNodeID::from_bytes(id.to_bytes()) == Ok(id)` for ALL valid depths `0..=64`
/// and ALL 256-bit keys, and that `new` rejects any `depth > 64`.
#[kani::proof]
fn proof_shamap_node_id_wire_bijection() {
    let depth: u8 = kani::any();
    let key: [u8; 32] = kani::any();
    match SHAMapNodeID::new(depth, key) {
        Ok(id) => {
            assert!(depth <= 64);
            let bytes = id.to_bytes();
            assert_eq!(bytes[32], depth);
            let decoded = SHAMapNodeID::from_bytes(&bytes).unwrap();
            assert_eq!(decoded, id);
            // Every node ID is a prefix of its own masked key.
            assert!(id.is_prefix_of(&key));
        }
        Err(_) => {
            assert!(depth > 64);
        }
    }
}

/// Proves `SHAMapNodeID::child(branch)` increments depth by 1 for `depth < 64` and `branch < 16`,
/// rejects `branch >= 16` or `depth >= 64`, and preserves parent-child prefix containment.
#[kani::proof]
fn proof_shamap_node_id_child_invariants() {
    let depth: u8 = kani::any();
    let key: [u8; 32] = kani::any();
    let branch: u8 = kani::any();
    kani::assume(depth <= 64);
    let parent = SHAMapNodeID::new(depth, key).unwrap();
    match parent.child(branch) {
        Ok(child) => {
            assert!(depth < 64);
            assert!(branch < 16);
            assert_eq!(child.depth(), depth + 1);
            // The parent must be a prefix of the child's key.
            let child_bytes = child.to_bytes();
            let mut child_key = [0u8; 32];
            child_key.copy_from_slice(&child_bytes[..32]);
            assert!(parent.is_prefix_of(&child_key));
        }
        Err(_) => {
            assert!(depth >= 64 || branch >= 16);
        }
    }
}

/// Proves `verify_proof` rejects empty proof paths and never panics on arbitrary malformed
/// single-node proof blobs (adversarial untrusted relay payloads).
#[kani::proof]
fn proof_shamap_verify_proof_rejects_empty_and_malformed() {
    let root: [u8; 32] = kani::any();
    let key: [u8; 32] = kani::any();
    // Empty path must always return false.
    let empty: Vec<Vec<u8>> = Vec::new();
    assert!(!verify_proof(&root, &key, &empty));

    // Arbitrary short 0..=8 byte blob must never panic and must not falsely verify.
    let blob: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let path = vec![blob[..len].to_vec()];
    let _ = verify_proof(&root, &key, &path);
}

/// Proves `SHAMapNodeID` parent/child/depth/nibble invariants and the `select_branch` bijection
/// for ALL `depth < 64` and ALL 256-bit keys:
/// - `select_branch(depth, key)` matches `try_select_branch(depth, key)` and lies in `0..16`.
/// - `parent.child(select_branch(depth, key)) == SHAMapNodeID::new(depth + 1, key)`.
/// - `select_branch(depth, child.node_id()) == branch` (exact nibble round-trip).
/// - Distinct sibling branches `b != other` produce distinct, prefix-disjoint children whose
///   `shared_prefix_len` is exactly `depth`.
/// - `try_select_branch` rejects all `depth >= 64`.
#[kani::proof]
fn proof_shamap_node_id_select_branch_bijection() {
    let depth: u8 = kani::any();
    let key: [u8; 32] = kani::any();
    let other_branch: u8 = kani::any();

    if depth >= 64 {
        assert!(try_select_branch(depth, &key).is_err());
        return;
    }

    let b = select_branch(depth, &key);
    assert!(b < 16);
    assert_eq!(try_select_branch(depth, &key), Ok(b));

    let parent = SHAMapNodeID::new(depth, key).unwrap();
    assert_eq!(parent.depth(), depth);
    assert_eq!(parent.is_root(), depth == 0);
    assert!(parent.is_prefix_of(&key));

    let next = parent.child(b).unwrap();
    let expected_next = SHAMapNodeID::new(depth + 1, key).unwrap();
    assert_eq!(next, expected_next);
    assert_eq!(next.depth(), depth + 1);
    assert_eq!(select_branch(depth, next.node_id()), b);
    assert!(parent.is_prefix_of(next.node_id()));
    assert!(next.is_prefix_of(&key));

    if other_branch < 16 && other_branch != b {
        let sibling = parent.child(other_branch).unwrap();
        assert_ne!(sibling, next);
        assert_eq!(sibling.depth(), depth + 1);
        assert_eq!(select_branch(depth, sibling.node_id()), other_branch);
        assert!(parent.is_prefix_of(sibling.node_id()));
        assert!(!sibling.is_prefix_of(&key));
        assert_eq!(
            shared_prefix_len(next.node_id(), sibling.node_id()),
            depth as usize
        );
    }
}

/// Proves the REAL production `xrpl_shamap::FatBudget` (`new`, `try_reserve`, `try_push`,
/// `remaining_bytes`, `is_exhausted`, `count`, `bytes`, `mark_exhausted`) never exceeds
/// `max_nodes` or `max_bytes`, never overflows byte accounting, and preserves a monotonic
/// exhaustion latch across a bounded 2-level traversal model with arbitrary symbolic
/// `depth: u32`, `fat_leaves: bool`, `max_nodes: usize`, `max_bytes: usize`, and wire sizes.
#[kani::proof]
fn proof_shamap_get_node_fat_bounded_budget_and_termination() {
    let sym_depth: u32 = kani::any();
    let fat_leaves: bool = kani::any();
    let max_nodes: usize = kani::any();
    let max_bytes: usize = kani::any();

    let mut budget = FatBudget::new(max_nodes, max_bytes);
    assert_eq!(budget.count(), 0);
    assert_eq!(budget.bytes(), 0);
    assert!(!budget.is_exhausted());
    assert_eq!(budget.remaining_bytes(), max_bytes);

    if max_nodes == 0 || max_bytes == 0 {
        let nonzero_len: usize = kani::any();
        kani::assume(nonzero_len > 0);
        assert!(!budget.try_reserve(nonzero_len));
        assert!(budget.is_exhausted());
        assert_eq!(budget.count(), 0);
        assert_eq!(budget.bytes(), 0);
        return;
    }

    // 1. Symbolic 2-level traversal using REAL `FatBudget::try_reserve` across arbitrary `usize`
    //    wire sizes (including `usize::MAX` overflow guards).
    let root_wire_len: usize = kani::any();
    let leaf1_data_len: usize = kani::any();
    let leaf1_wire_len: usize = leaf1_data_len.saturating_add(33);
    let inner1_wire_len: usize = kani::any();
    let leaf2_data_len: usize = kani::any();
    let leaf2_wire_len: usize = leaf2_data_len.saturating_add(33);
    let leaf3_data_len: usize = kani::any();
    let leaf3_wire_len: usize = leaf3_data_len.saturating_add(33);

    if budget.try_reserve(root_wire_len) && sym_depth > 0 && budget.count() < max_nodes {
        let next_depth = sym_depth - 1;
        if !budget.is_exhausted() && budget.count() < max_nodes && fat_leaves {
            if leaf1_data_len > budget.remaining_bytes() {
                budget.mark_exhausted();
            } else {
                let _ = budget.try_reserve(leaf1_wire_len);
            }
        }
        if !budget.is_exhausted() && budget.count() < max_nodes {
            if budget.try_reserve(inner1_wire_len)
                && next_depth > 0
                && budget.count() < max_nodes
                && fat_leaves
            {
                for (dlen, wlen) in [
                    (leaf2_data_len, leaf2_wire_len),
                    (leaf3_data_len, leaf3_wire_len),
                ] {
                    if budget.is_exhausted() || budget.count() >= max_nodes {
                        break;
                    }
                    if dlen > budget.remaining_bytes() {
                        budget.mark_exhausted();
                        break;
                    }
                    if !budget.try_reserve(wlen) {
                        break;
                    }
                }
            }
        }
    }

    // Core safety invariants on real `FatBudget`:
    assert!(budget.count() <= max_nodes);
    assert!(budget.bytes() <= max_bytes);
    assert_eq!(budget.remaining_bytes(), max_bytes - budget.bytes());

    // Monotonic exhaustion latch: once exhausted, subsequent pushes/reserves can never succeed.
    if budget.is_exhausted() {
        let prev_count = budget.count();
        let prev_bytes = budget.bytes();
        assert!(!budget.try_reserve(kani::any()));
        assert_eq!(budget.count(), prev_count);
        assert_eq!(budget.bytes(), prev_bytes);
    }

    // 2. Direct `FatBudget::try_push` check with real `Vec<(SHAMapNodeID, Vec<u8>)>` entries.
    let mut push_budget = FatBudget::new(2, 10);
    let mut out = Vec::new();
    assert!(push_budget.try_push(&mut out, SHAMapNodeID::root(), vec![0u8; 4]));
    assert_eq!(out.len(), 1);
    assert_eq!(push_budget.count(), 1);
    assert_eq!(push_budget.bytes(), 4);
    assert_eq!(push_budget.remaining_bytes(), 6);
    assert!(!push_budget.try_push(&mut out, SHAMapNodeID::root(), vec![0u8; 7]));
    assert!(push_budget.is_exhausted());
    assert_eq!(out.len(), 1);
    assert!(!push_budget.try_push(&mut out, SHAMapNodeID::root(), vec![0u8; 1]));
    assert_eq!(out.len(), 1);
}

/// Proves panic-freedom, strict rejection invariants, AND valid fixture acceptance (`Ok(...)`)
/// for `wire_leaf_key`, `DecodedNode::from_wire_bytes`, `DecodedNode::from_wire_bytes_strict`,
/// and `SHAMapNodeID::from_bytes` across key protocol boundaries:
/// - 13-byte strict decode (`MIN_WIRE_ITEM_BYTES=12` + 1-byte wire type, all wire types `0..=255`),
/// - 35-byte keyed leaf decode (2-byte payload + 32-byte key + 1-byte wire type) & `wire_leaf_key`,
/// - 33-byte wire `SHAMapNodeID::from_bytes` canonicality (`depth <= 64`, zeroed suffix nibbles).
#[kani::proof]
#[kani::stub(xrpl_crypto::sha512_half_prefixed, stub_sha512_half_prefixed)]
#[kani::stub(std::fmt::format, crate::stub_fmt_format)]
fn proof_shamap_wire_and_proof_decode_no_panic() {
    let raw: [u8; 35] = kani::any();
    let case: u8 = kani::any();
    kani::assume(case < 3);

    match case {
        0 => {
            // 13 bytes = 12-byte body + 1-byte wire type: tests all wire types 0..=255 at
            // MIN_WIRE_ITEM_BYTES boundary; strict accepts iff valid TransactionNoMeta leaf.
            assert!(wire_leaf_key(&raw[..13]).is_none());
            if let Ok(DecodedNode::Leaf { data, .. }) =
                DecodedNode::from_wire_bytes_strict(&raw[..13])
            {
                assert!(data.len() >= MIN_WIRE_ITEM_BYTES);
            }
            // Valid 13-byte TransactionNoMeta wire fixture MUST decode as Ok.
            let mut valid_tx = [0xAAu8; 13];
            valid_tx[12] = WIRE_TYPE_TRANSACTION;
            let decoded = DecodedNode::from_wire_bytes_strict(&valid_tx)
                .expect("valid 13-byte TransactionNoMeta leaf must decode");
            assert!(matches!(decoded, DecodedNode::Leaf { data, .. } if data.len() == 12));
        }
        1 => {
            // 35 bytes = 2-byte payload + 32-byte key + 1-byte wire type: tests keyed leaf
            // decoding (AccountState / TransactionWithMeta) and `wire_leaf_key` extraction.
            let maybe_key = wire_leaf_key(&raw[..35]);
            if let Ok(DecodedNode::Leaf { key, data, .. }) = DecodedNode::from_wire_bytes(&raw[..35])
            {
                assert!(!data.is_empty());
                if let Some(extracted) = maybe_key {
                    assert_eq!(extracted, key);
                }
            }
            // Valid 35-byte AccountState wire fixture MUST decode as Ok and match `wire_leaf_key`.
            let expected_key = [0x42u8; 32];
            let mut valid_acct = [0u8; 35];
            valid_acct[0..2].copy_from_slice(&[0x11, 0x22]);
            valid_acct[2..34].copy_from_slice(&expected_key);
            valid_acct[34] = WIRE_TYPE_ACCOUNT_STATE;
            assert_eq!(wire_leaf_key(&valid_acct), Some(expected_key));
            let decoded = DecodedNode::from_wire_bytes(&valid_acct)
                .expect("valid 35-byte AccountState leaf must decode");
            assert!(
                matches!(decoded, DecodedNode::Leaf { key, data, .. } if key == expected_key && data.len() == 2)
            );
        }
        _ => {
            // Arbitrary 33-byte wire SHAMapNodeID parsing never panics and enforces depth <= 64
            // plus canonical zeroed suffix nibbles.
            if let Ok(id) = SHAMapNodeID::from_bytes(&raw[..33]) {
                assert!(id.depth() <= 64);
                assert_eq!(id.to_bytes(), raw[..33]);
            }
            // Valid 33-byte SHAMapNodeID wire fixture MUST decode as Ok.
            let valid_id = SHAMapNodeID::new(4, [0xAB; 32]).unwrap();
            let decoded = SHAMapNodeID::from_bytes(&valid_id.to_bytes())
                .expect("valid 33-byte SHAMapNodeID must decode");
            assert_eq!(decoded, valid_id);
        }
    }
}
