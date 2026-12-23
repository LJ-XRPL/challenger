//! Stateful and adversarial property-based tests for `xrpl-overlay`, `xrpl-shamap`,
//! and `challenger-archive`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use bytes::BytesMut;
use challenger_archive::binary::{
    decode_binary_ledger, encode_binary_ledger, lookup_nft_bitmap_in_raw, BinaryLedger,
};
use challenger_archive::blooms::{
    bloom_contains, bloom_contains_32, bloom_insert, bloom_insert_32, BLOOM_BYTES,
};
use challenger_archive::pack::{
    decode_footer, encode_pack, read_ledger_from_pack, PackEntry, PACK_MAGIC,
};
use proptest::prelude::*;
use xrpl_codec::{serialize, sf, STObject, VF_FULL_VALIDATION};
use xrpl_crypto::Hash256;
use xrpl_overlay::framing::{
    encode_frame, max_payload_len, try_decode_frame, try_decode_header, COMPRESSED_HEADER_LEN,
    HEADER_LEN, MAX_PING_MESSAGE_SIZE,
};
use xrpl_overlay::handshake::{short_tx_id, siphash_2_4};
use xrpl_overlay::messages::{
    ProtoMessage, TMGetShortTxs, TMHaveShortTxs, TMTransaction, TMValidation, TransactionStatus,
    MAX_GET_SHORT_TXS, MAX_HAVE_SHORT_TXS,
};
use xrpl_overlay::peer::{ConsensusDedupCache, PeerId, TxDedupFilter};
use xrpl_overlay::wire::{ProtoReader, ProtoWriter};
use xrpl_overlay::MessageType;
use xrpl_shamap::{
    DecodedNode, DetachedBranch, NodeEncoding, SHAMap, SHAMapError, SHAMapKind, SHAMapNodeID,
    MIN_WIRE_ITEM_BYTES,
};

// ============================================================================
// 1. xrpl-overlay dedup & shedding state machine
// ============================================================================

#[derive(Debug, Clone)]
enum TxDedupOp {
    /// Two-phase inbound receive that succeeds admission (check -> mark_seen_from).
    ReceiveAndAdmit { hash_idx: u8, peer: u64 },
    /// Two-phase inbound receive that is shed under lane backpressure (check only; no mark).
    ReceiveAndShed { hash_idx: u8, peer: u64 },
    /// Local broadcast marks the tx seen without incrementing dropped_duplicates.
    LocalBroadcast { hash_idx: u8 },
    /// Query known_peers for a tx hash.
    CheckKnownPeers { hash_idx: u8, peer: u64 },
}

fn arb_tx_dedup_op(pool_size: u8) -> impl Strategy<Value = TxDedupOp> {
    let hash_strat = 0..pool_size;
    let peer_strat = 1u64..=12;
    prop_oneof![
        3 => (hash_strat.clone(), peer_strat.clone())
            .prop_map(|(hash_idx, peer)| TxDedupOp::ReceiveAndAdmit { hash_idx, peer }),
        3 => (hash_strat.clone(), peer_strat.clone())
            .prop_map(|(hash_idx, peer)| TxDedupOp::ReceiveAndShed { hash_idx, peer }),
        1 => hash_strat.clone().prop_map(|hash_idx| TxDedupOp::LocalBroadcast { hash_idx }),
        1 => (hash_strat, peer_strat)
            .prop_map(|(hash_idx, peer)| TxDedupOp::CheckKnownPeers { hash_idx, peer }),
    ]
}

/// Reference model of a single shard of `TxDedupFilter` (two-generation rotating map).
#[derive(Debug, Default)]
struct ModelShard {
    current: HashMap<[u8; 32], Vec<u64>>,
    previous: HashMap<[u8; 32], Vec<u64>>,
    max_gen: usize,
}

impl ModelShard {
    fn new(shard_cap: usize) -> Self {
        Self {
            current: HashMap::new(),
            previous: HashMap::new(),
            max_gen: (shard_cap / 2).max(1),
        }
    }

    fn record_peer(peers: &mut Vec<u64>, peer: u64) {
        if !peers.contains(&peer) && peers.len() < 8 {
            peers.push(peer);
        }
    }

    fn contains_and_record_peer(&mut self, hash: &[u8; 32], peer: Option<u64>) -> bool {
        if let Some(peers) = self.current.get_mut(hash) {
            if let Some(p) = peer {
                Self::record_peer(peers, p);
            }
            return true;
        }
        if let Some(peers) = self.previous.get_mut(hash) {
            if let Some(p) = peer {
                Self::record_peer(peers, p);
            }
            return true;
        }
        false
    }

    fn insert(&mut self, hash: [u8; 32], peer: Option<u64>) -> bool {
        if let Some(peers) = self.current.get_mut(&hash) {
            if let Some(p) = peer {
                Self::record_peer(peers, p);
            }
            return false;
        }
        if let Some(peers) = self.previous.get_mut(&hash) {
            if let Some(p) = peer {
                Self::record_peer(peers, p);
            }
            return false;
        }
        if self.current.len() >= self.max_gen {
            self.previous = std::mem::take(&mut self.current);
        }
        let mut peers = Vec::new();
        if let Some(p) = peer {
            peers.push(p);
        }
        self.current.insert(hash, peers);
        true
    }

    fn known_peers(&self, hash: &[u8; 32]) -> Vec<u64> {
        self.current
            .get(hash)
            .or_else(|| self.previous.get(hash))
            .cloned()
            .unwrap_or_default()
    }

    fn len(&self) -> usize {
        self.current.len() + self.previous.len()
    }
}

fn make_tx_hash(idx: u8, shard_mask: u8) -> [u8; 32] {
    let mut h = [0u8; 32];
    // Concentrate keys into a small number of shards so rotations/evictions trigger often.
    h[0] = idx & shard_mask;
    h[1] = idx;
    h[31] = idx.wrapping_mul(37);
    h
}

#[derive(Debug, Clone)]
enum ConsensusDedupOp {
    CheckAndAdmit(u8),
    CheckAndShed(u8),
    Contains(u8),
}

fn arb_consensus_dedup_op(pool_size: u8) -> impl Strategy<Value = ConsensusDedupOp> {
    prop_oneof![
        3 => (0..pool_size).prop_map(ConsensusDedupOp::CheckAndAdmit),
        3 => (0..pool_size).prop_map(ConsensusDedupOp::CheckAndShed),
        1 => (0..pool_size).prop_map(ConsensusDedupOp::Contains),
    ]
}

fn arb_tx_status() -> impl Strategy<Value = TransactionStatus> {
    prop_oneof![
        Just(TransactionStatus::TsNew),
        Just(TransactionStatus::TsCurrent),
        Just(TransactionStatus::TsCommitted),
        Just(TransactionStatus::TsRejectConflict),
        Just(TransactionStatus::TsRejectInvalid),
        Just(TransactionStatus::TsRejectFunds),
        Just(TransactionStatus::TsHeldSeq),
        Just(TransactionStatus::TsHeldLedger),
    ]
}

// ============================================================================
// 3. xrpl-shamap strategies
// ============================================================================

#[derive(Debug, Clone)]
enum SHAMapOp {
    Insert { key: [u8; 32], val: Vec<u8> },
    Update { key: [u8; 32], val: Vec<u8> },
    Upsert { key: [u8; 32], val: Vec<u8> },
    TryDelete { key: [u8; 32] },
    Get { key: [u8; 32] },
    Succ { key: [u8; 32], limit: Option<[u8; 32]> },
}

/// Generates keys biased toward shared 1-to-4-nibble prefixes so inner-node
/// splits and collapses are exercised thoroughly.
fn arb_clustered_key() -> impl Strategy<Value = [u8; 32]> {
    prop_oneof![
        // Tight cluster: shared first byte (2 nibbles), varying second byte
        3 => (0u8..4u8, 0u8..16u8, any::<u8>()).prop_map(|(b0, b1, tail)| {
            let mut k = [0u8; 32];
            k[0] = b0;
            k[1] = b1;
            k[2] = tail & 0x03;
            k[31] = tail;
            k
        }),
        // Deep shared prefix (first 2 bytes fixed)
        2 => (0u8..2u8, 0u8..8u8).prop_map(|(b2, b3)| {
            let mut k = [0x12u8; 32];
            k[2] = b2;
            k[3] = b3;
            k
        }),
        // Uniform random 32-byte key
        1 => any::<[u8; 32]>(),
    ]
}

fn arb_shamap_op() -> impl Strategy<Value = SHAMapOp> {
    let val_strat = prop::collection::vec(any::<u8>(), 1..=64);
    prop_oneof![
        3 => (arb_clustered_key(), val_strat.clone())
            .prop_map(|(key, val)| SHAMapOp::Insert { key, val }),
        2 => (arb_clustered_key(), val_strat.clone())
            .prop_map(|(key, val)| SHAMapOp::Update { key, val }),
        3 => (arb_clustered_key(), val_strat)
            .prop_map(|(key, val)| SHAMapOp::Upsert { key, val }),
        3 => arb_clustered_key().prop_map(|key| SHAMapOp::TryDelete { key }),
        1 => arb_clustered_key().prop_map(|key| SHAMapOp::Get { key }),
        1 => (arb_clustered_key(), prop::option::of(arb_clustered_key()))
            .prop_map(|(key, limit)| SHAMapOp::Succ { key, limit }),
    ]
}

/// Builds a pruned mutable `SHAMap` from `full` where any subtree whose node ID is in
/// `pruned_ids` is left as `BranchSlot::Unloaded` (verified via `ExternalBase`), while
/// all other nodes are loaded from `full`.
fn build_pruned_mutable_shamap(
    full: &SHAMap,
    pruned_ids: &HashSet<SHAMapNodeID>,
) -> SHAMap {
    let root_hash = full.root_hash();
    let root_fat = full
        .get_node_fat(&SHAMapNodeID::root(), 0, false)
        .expect("root fat");
    assert_eq!(root_fat.len(), 1);

    let mut syncing = SHAMap::new_syncing(full.kind(), root_hash);
    syncing
        .add_root_node_wire(&root_fat[0].1)
        .expect("add_root_node_wire");

    let detached = syncing.detach_for_sync(None).expect("detach_for_sync");
    let pruned_set = Arc::new(pruned_ids.clone());

    let mut sealed = Vec::with_capacity(16);
    for branch in detached.branches {
        match branch {
            DetachedBranch::Settled(sb) => sealed.push(sb),
            DetachedBranch::Owned(mut shard) => {
                let b = shard.branch();
                let pruned_for_ext = Arc::clone(&pruned_set);
                shard.set_external_base(Some(Arc::new(move |depth, path, _hash| {
                    SHAMapNodeID::new(depth, *path)
                        .map(|id| pruned_for_ext.contains(&id))
                        .unwrap_or(false)
                })));

                // Iteratively hydrate the frontier using `full`'s wire bytes,
                // skipping any ID in `pruned_set`.
                loop {
                    let frontier = shard.frontier(64, None);
                    if frontier.missing.is_empty() {
                        break;
                    }
                    let mut batch = Vec::new();
                    for (id, _expected_hash) in frontier.missing {
                        if pruned_set.contains(&id) {
                            continue;
                        }
                        let wire = full
                            .get_node_fat(&id, 0, true)
                            .expect("get_node_fat for frontier");
                        for (wid, wbytes) in wire {
                            if wid == id {
                                batch.push((wid, wbytes));
                            }
                        }
                    }
                    if batch.is_empty() {
                        break;
                    }
                    shard
                        .apply(batch, NodeEncoding::Wire)
                        .expect("shard.apply");
                }
                let sb = shard.seal().expect("shard.seal with pruned external_base");
                assert_eq!(sb.branch(), b);
                sealed.push(sb);
            }
        }
    }

    let pruned_immutable = detached
        .root
        .attach_allow_pruned(sealed)
        .expect("attach_allow_pruned");
    pruned_immutable.snapshot()
}

// ============================================================================
// Property Tests
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Stateful model-checking of `TxDedupFilter` under arbitrary sequences of
    /// admit, shed (backpressure), local broadcast, and peer-suppression lookups.
    ///
    /// Proves:
    /// 1. Shedding an unseen transaction NEVER marks it seen — an immediate retransmit
    ///    is guaranteed to be admitted (`check_seen_from == false`).
    /// 2. Bounded memory: `filter.len() <= 16 * 2 * max_gen` at every step.
    /// 3. Exact equivalence with a two-generation rotating shard model (dedup hits,
    ///    `dropped_duplicates()`, `known_peers()` up to 8 peers).
    #[test]
    fn prop_tx_dedup_filter_shed_retransmit_and_bounded_memory(
        total_capacity in 32usize..=160,
        shard_mask in prop_oneof![Just(0x00u8), Just(0x01u8), Just(0x03u8), Just(0x0Fu8)],
        ops in prop::collection::vec(arb_tx_dedup_op(24), 1..=120),
    ) {
        let filter = TxDedupFilter::new(total_capacity);
        let shard_cap = (total_capacity / 16).max(2);
        let max_gen = (shard_cap / 2).max(1);
        let max_total_entries = 16 * 2 * max_gen;

        let mut model: [ModelShard; 16] = std::array::from_fn(|_| ModelShard::new(shard_cap));
        let mut model_dropped: u64 = 0;

        for op in ops {
            match op {
                TxDedupOp::ReceiveAndAdmit { hash_idx, peer } => {
                    let h = make_tx_hash(hash_idx, shard_mask);
                    let shard_idx = (h[0] as usize) & 15;
                    let pid = PeerId(peer);

                    let actual_seen = filter.check_seen_from(&h, pid);
                    let expected_seen = model[shard_idx].contains_and_record_peer(&h, Some(peer));
                    prop_assert_eq!(actual_seen, expected_seen);

                    if expected_seen {
                        model_dropped += 1;
                    } else {
                        // Admitted to event queue -> mark_seen_from
                        filter.mark_seen_from(h, pid);
                        let _ = model[shard_idx].insert(h, Some(peer));
                        // Immediately after admission, it MUST be known for this peer.
                        prop_assert!(filter.known_peers(&h).contains(pid));
                    }
                }
                TxDedupOp::ReceiveAndShed { hash_idx, peer } => {
                    let h = make_tx_hash(hash_idx, shard_mask);
                    let shard_idx = (h[0] as usize) & 15;
                    let pid = PeerId(peer);

                    let before_drops = filter.dropped_duplicates();
                    let actual_seen = filter.check_seen_from(&h, pid);
                    let expected_seen = model[shard_idx].contains_and_record_peer(&h, Some(peer));
                    prop_assert_eq!(actual_seen, expected_seen);

                    if expected_seen {
                        model_dropped += 1;
                        prop_assert_eq!(filter.dropped_duplicates(), before_drops + 1);
                    } else {
                        // Shed under backpressure: do NOT mark_seen_from!
                        // Verify retransmit safety: an immediate re-check MUST still return false
                        // and MUST NOT increment dropped_duplicates.
                        prop_assert_eq!(filter.dropped_duplicates(), before_drops);
                        prop_assert!(!filter.check_seen_from(&h, PeerId(peer + 100)));
                        prop_assert_eq!(filter.dropped_duplicates(), before_drops);
                    }
                }
                TxDedupOp::LocalBroadcast { hash_idx } => {
                    let h = make_tx_hash(hash_idx, shard_mask);
                    let shard_idx = (h[0] as usize) & 15;
                    let before_drops = filter.dropped_duplicates();

                    filter.mark_seen(h);
                    let _ = model[shard_idx].insert(h, None);

                    // Local broadcast never increments dropped_duplicates.
                    prop_assert_eq!(filter.dropped_duplicates(), before_drops);
                }
                TxDedupOp::CheckKnownPeers { hash_idx, peer } => {
                    let h = make_tx_hash(hash_idx, shard_mask);
                    let shard_idx = (h[0] as usize) & 15;
                    let actual = filter.known_peers(&h).contains(PeerId(peer));
                    let expected = model[shard_idx].known_peers(&h).contains(&peer);
                    prop_assert_eq!(actual, expected);
                }
            }

            let model_len: usize = model.iter().map(ModelShard::len).sum();
            prop_assert_eq!(filter.len(), model_len);
            prop_assert!(filter.len() <= max_total_entries);
            prop_assert_eq!(filter.dropped_duplicates(), model_dropped);
        }
    }

    /// Stateful model-checking of `ConsensusDedupCache` across arbitrary admit,
    /// shed, lookup, and generation-rotation sequences.
    #[test]
    fn prop_consensus_dedup_cache_state_machine_and_eviction(
        cap in 2usize..=32,
        ops in prop::collection::vec(arb_consensus_dedup_op(24), 1..=120),
    ) {
        let mut cache = ConsensusDedupCache::new(cap);
        let max_gen = (cap / 2).max(1);
        let max_entries = 2 * max_gen;

        let mut current: HashSet<[u8; 32]> = HashSet::new();
        let mut previous: HashSet<[u8; 32]> = HashSet::new();

        for op in ops {
            match op {
                ConsensusDedupOp::CheckAndAdmit(idx) => {
                    let mut k = [0u8; 32];
                    k[0] = idx;
                    k[31] = idx ^ 0xA5;

                    let actual_seen = cache.contains(&k);
                    let expected_seen = current.contains(&k) || previous.contains(&k);
                    prop_assert_eq!(actual_seen, expected_seen);

                    if !expected_seen {
                        cache.insert(k);
                        if current.len() >= max_gen {
                            previous = std::mem::take(&mut current);
                        }
                        current.insert(k);
                        prop_assert!(cache.contains(&k));
                    }
                }
                ConsensusDedupOp::CheckAndShed(idx) => {
                    let mut k = [0u8; 32];
                    k[0] = idx;
                    k[31] = idx ^ 0xA5;

                    let actual_seen = cache.contains(&k);
                    let expected_seen = current.contains(&k) || previous.contains(&k);
                    prop_assert_eq!(actual_seen, expected_seen);

                    // Shedding an unseen consensus message must leave it unseen for retransmit.
                    if !expected_seen {
                        prop_assert!(!cache.contains(&k));
                    }
                }
                ConsensusDedupOp::Contains(idx) => {
                    let mut k = [0u8; 32];
                    k[0] = idx;
                    k[31] = idx ^ 0xA5;
                    prop_assert_eq!(
                        cache.contains(&k),
                        current.contains(&k) || previous.contains(&k)
                    );
                }
            }

            prop_assert_eq!(cache.len(), current.len() + previous.len());
            prop_assert!(cache.len() <= max_entries);
            prop_assert_eq!(cache.is_empty(), current.is_empty() && previous.is_empty());
        }
    }

    /// Verifies `short_tx_id` and `siphash_2_4` determinism and equivalence.
    #[test]
    fn prop_siphash_short_tx_id_determinism(
        key in any::<[u8; 16]>(),
        tx_hash in any::<[u8; 32]>(),
        extra in prop::collection::vec(any::<u8>(), 0..=256),
    ) {
        let id1 = short_tx_id(&key, &Hash256(tx_hash));
        let id2 = short_tx_id(&key, &Hash256(tx_hash));
        prop_assert_eq!(id1, id2);
        prop_assert_eq!(id1, siphash_2_4(&key, &tx_hash));

        let s1 = siphash_2_4(&key, &extra);
        let s2 = siphash_2_4(&key, &extra);
        prop_assert_eq!(s1, s2);
    }

    // ========================================================================
    // 2. xrpl-overlay Protobuf & wire framing roundtrips + adversarial fuzzing
    // ========================================================================

    /// Encode/decode roundtrip for `TMHaveShortTxs` (both proto and wire frame)
    /// plus strict rejection when `short_ids.len() > MAX_HAVE_SHORT_TXS`.
    #[test]
    fn prop_tm_have_short_txs_proto_roundtrip_and_cap(
        short_ids in prop::collection::vec(any::<u64>(), 0..=MAX_HAVE_SHORT_TXS),
        overflow_extra in 1usize..=16,
    ) {
        let msg = TMHaveShortTxs { short_ids };
        let mut writer = ProtoWriter::new();
        msg.encode_proto(&mut writer);
        let payload = writer.into_bytes();

        let decoded = TMHaveShortTxs::decode_proto(&payload).expect("valid TMHaveShortTxs");
        prop_assert_eq!(&decoded, &msg);

        // Wire frame roundtrip
        let mut frame = BytesMut::new();
        encode_frame(MessageType::MtHaveShortTxs, &payload, &mut frame).expect("encode_frame");
        let hdr = try_decode_header(&frame).expect("header ok").expect("complete");
        prop_assert_eq!(hdr.message_type, MessageType::MtHaveShortTxs);
        prop_assert_eq!(hdr.payload_len, payload.len());
        let (msg_type, body) = try_decode_frame(&mut frame).expect("frame ok").expect("complete");
        prop_assert_eq!(msg_type, MessageType::MtHaveShortTxs);
        prop_assert_eq!(&body[..], &payload[..]);

        // Oversized short_ids (> MAX_HAVE_SHORT_TXS) must be rejected fail-closed.
        let oversized = TMHaveShortTxs {
            short_ids: vec![0xDEAD_BEEF_CAFE_BABEu64; MAX_HAVE_SHORT_TXS + overflow_extra],
        };
        let mut w_over = ProtoWriter::new();
        oversized.encode_proto(&mut w_over);
        prop_assert!(TMHaveShortTxs::decode_proto(&w_over.into_bytes()).is_err());
    }

    /// Encode/decode roundtrip for `TMGetShortTxs` (both proto and wire frame)
    /// plus strict rejection when `short_ids.len() > MAX_GET_SHORT_TXS`.
    #[test]
    fn prop_tm_get_short_txs_proto_roundtrip_and_cap(
        short_ids in prop::collection::vec(any::<u64>(), 0..=MAX_GET_SHORT_TXS),
        overflow_extra in 1usize..=16,
    ) {
        let msg = TMGetShortTxs { short_ids };
        let mut writer = ProtoWriter::new();
        msg.encode_proto(&mut writer);
        let payload = writer.into_bytes();

        let decoded = TMGetShortTxs::decode_proto(&payload).expect("valid TMGetShortTxs");
        prop_assert_eq!(&decoded, &msg);

        let mut frame = BytesMut::new();
        encode_frame(MessageType::MtGetShortTxs, &payload, &mut frame).expect("encode_frame");
        let (msg_type, body) = try_decode_frame(&mut frame).expect("frame ok").expect("complete");
        prop_assert_eq!(msg_type, MessageType::MtGetShortTxs);
        prop_assert_eq!(&body[..], &payload[..]);

        let oversized = TMGetShortTxs {
            short_ids: vec![0x1234_5678_9ABC_DEF0u64; MAX_GET_SHORT_TXS + overflow_extra],
        };
        let mut w_over = ProtoWriter::new();
        oversized.encode_proto(&mut w_over);
        prop_assert!(TMGetShortTxs::decode_proto(&w_over.into_bytes()).is_err());
    }

    /// Encode/decode roundtrip for `TMTransaction` and canonical `transaction_id()`
    /// invariance across non-signing envelope fields (`status`, `receive_timestamp`, `deferred`).
    #[test]
    fn prop_tm_transaction_proto_roundtrip_and_tx_id_invariance(
        raw_transaction in prop::collection::vec(any::<u8>(), 0..=2048),
        status in arb_tx_status(),
        status2 in arb_tx_status(),
        receive_timestamp in prop::option::of(any::<u64>()),
        receive_timestamp2 in prop::option::of(any::<u64>()),
        deferred in prop::option::of(any::<bool>()),
        deferred2 in prop::option::of(any::<bool>()),
    ) {
        let msg = TMTransaction {
            raw_transaction: raw_transaction.clone(),
            status,
            receive_timestamp,
            deferred,
        };
        let mut writer = ProtoWriter::new();
        msg.encode_proto(&mut writer);
        let payload = writer.into_bytes();

        let decoded = TMTransaction::decode_proto(&payload).expect("valid TMTransaction");
        prop_assert_eq!(&decoded, &msg);

        let altered = TMTransaction {
            raw_transaction,
            status: status2,
            receive_timestamp: receive_timestamp2,
            deferred: deferred2,
        };
        prop_assert_eq!(msg.transaction_id(), altered.transaction_id());
    }

    /// `TMValidation` proto roundtrip + non-signing field malleability invariance:
    /// mutating `sf::SIGNATURE`, `checked_signature`, `hops`, or injecting an unexpected
    /// non-signing field (`sf::TXN_SIGNATURE` / `sf::MASTER_SIGNATURE`) NEVER alters
    /// `TMValidation::signing_key()`, and unexpected non-signing fields are strictly
    /// rejected by `decode_strict_stobject()`.
    #[test]
    fn prop_tm_validation_proto_roundtrip_and_non_signing_malleability(
        ledger_seq in 1u32..=100_000_000,
        signing_time in 1u32..=u32::MAX,
        ledger_hash in any::<[u8; 32]>(),
        pub_key in prop::collection::vec(any::<u8>(), 33..=33),
        sig1 in prop::collection::vec(any::<u8>(), 1..=72),
        sig2 in prop::collection::vec(any::<u8>(), 1..=72),
        extra_non_signing in prop::collection::vec(any::<u8>(), 1..=64),
        checked_signature in prop::option::of(any::<bool>()),
        hops in prop::option::of(any::<u32>()),
    ) {
        let mut obj1 = STObject::new();
        obj1.set_u32(sf::FLAGS, VF_FULL_VALIDATION).unwrap();
        obj1.set_u32(sf::LEDGER_SEQUENCE, ledger_seq).unwrap();
        obj1.set_u32(sf::SIGNING_TIME, signing_time).unwrap();
        obj1.set_h256(sf::LEDGER_HASH, Hash256(ledger_hash)).unwrap();
        obj1.set_vl(sf::SIGNING_PUB_KEY, pub_key.clone()).unwrap();
        obj1.set_vl(sf::SIGNATURE, sig1.clone()).unwrap();
        let bytes1 = serialize(&obj1).expect("serialize STValidation");

        let v1 = TMValidation {
            validation: bytes1,
            checked_signature,
            hops,
            sig_preverified: true,
        };

        // Proto roundtrip preserves wire fields and resets local runtime hint `sig_preverified`.
        let mut writer = ProtoWriter::new();
        v1.encode_proto(&mut writer);
        let decoded = TMValidation::decode_proto(&writer.into_bytes()).expect("decode TMValidation");
        prop_assert_eq!(&decoded.validation, &v1.validation);
        prop_assert_eq!(decoded.checked_signature, v1.checked_signature);
        prop_assert_eq!(decoded.hops, v1.hops);
        prop_assert!(!decoded.sig_preverified);

        // Strict decode succeeds when only signing fields + sf::SIGNATURE are present.
        prop_assert!(decoded.decode_strict_stobject().is_ok());
        let sk1 = decoded.signing_key().expect("signing_key");

        // Mutate sf::SIGNATURE -> signing_key MUST stay identical; wire key changes when sig1 != sig2.
        let mut obj2 = obj1.clone();
        obj2.set_vl(sf::SIGNATURE, sig2.clone()).unwrap();
        let v2 = TMValidation {
            validation: serialize(&obj2).expect("serialize obj2"),
            checked_signature: Some(!checked_signature.unwrap_or(false)),
            hops: Some(hops.unwrap_or(0).wrapping_add(1)),
            sig_preverified: false,
        };
        prop_assert!(v2.decode_strict_stobject().is_ok());
        prop_assert_eq!(v2.signing_key().expect("signing_key v2"), sk1);
        if sig1 != sig2 {
            prop_assert_ne!(v1.key(), v2.key());
        }

        // Inject unexpected non-signing field sf::TXN_SIGNATURE ->
        // signing_key MUST still be identical, AND decode_strict_stobject MUST reject it!
        let mut obj3 = obj1;
        obj3.set_vl(sf::TXN_SIGNATURE, extra_non_signing).unwrap();
        let v3 = TMValidation {
            validation: serialize(&obj3).expect("serialize obj3"),
            checked_signature: None,
            hops: None,
            sig_preverified: false,
        };
        prop_assert_eq!(v3.signing_key().expect("signing_key v3"), sk1);
        prop_assert!(v3.decode_strict_stobject().is_err());
    }

    /// Adversarial fuzzing: arbitrary byte slices NEVER panic or loop infinitely in
    /// `try_decode_header`, `try_decode_frame`, `ProtoReader`, or any proto decoder.
    #[test]
    fn prop_overlay_wire_and_proto_decoders_arbitrary_bytes_no_panic(
        raw in prop::collection::vec(any::<u8>(), 0..=2048),
    ) {
        if let Ok(Some(hdr)) = try_decode_header(&raw) {
            if hdr.compressed {
                prop_assert_eq!(hdr.header_len, COMPRESSED_HEADER_LEN);
                prop_assert!(raw.len() >= COMPRESSED_HEADER_LEN);
                prop_assert!(hdr.uncompressed_len.is_some());
            } else {
                prop_assert_eq!(hdr.header_len, HEADER_LEN);
                prop_assert!(raw.len() >= HEADER_LEN);
                prop_assert!(hdr.uncompressed_len.is_none());
                let max = max_payload_len(hdr.message_type);
                if hdr.message_type == MessageType::MtPing {
                    prop_assert!(hdr.payload_len + HEADER_LEN <= MAX_PING_MESSAGE_SIZE);
                } else {
                    prop_assert!(hdr.payload_len <= max);
                }
            }
        }

        let mut buf = BytesMut::from(raw.as_slice());
        let _ = try_decode_frame(&mut buf);

        // Exhaustively walk ProtoReader ensuring strict forward progress (no infinite loop).
        let mut reader = ProtoReader::new(&raw);
        let mut steps = 0usize;
        while let Ok(Some((_field, wt))) = reader.read_tag() {
            let before = reader.remaining();
            if reader.skip_field(wt).is_err() {
                break;
            }
            let after = reader.remaining();
            prop_assert!(after <= before);
            steps += 1;
            prop_assert!(steps <= raw.len() + 1);
        }

        if let Ok(m) = TMHaveShortTxs::decode_proto(&raw) {
            prop_assert!(m.short_ids.len() <= MAX_HAVE_SHORT_TXS);
        }
        if let Ok(m) = TMGetShortTxs::decode_proto(&raw) {
            prop_assert!(m.short_ids.len() <= MAX_GET_SHORT_TXS);
        }
        let _ = TMTransaction::decode_proto(&raw);
        if let Ok(v) = TMValidation::decode_proto(&raw) {
            let _ = v.decode_strict_stobject();
            let _ = v.signing_key();
        }
    }

    // ========================================================================
    // 3. xrpl-shamap stateful CRUD, try_delete rollback & get_node_fat_bounded
    // ========================================================================

    /// Stateful insert/update/upsert/try_delete/get/succ against a `BTreeMap` oracle,
    /// plus root-hash order independence and `verify_deep()` consistency.
    #[test]
    fn prop_shamap_stateful_crud_matches_btreemap_and_order_independent(
        ops in prop::collection::vec(arb_shamap_op(), 1..=80),
    ) {
        let mut map = SHAMap::new(SHAMapKind::State);
        let mut oracle: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();

        for op in ops {
            match op {
                SHAMapOp::Insert { key, val } => {
                    let res = map.insert(key, val.clone());
                    if oracle.contains_key(&key) {
                        prop_assert!(matches!(res, Err(SHAMapError::DuplicateKey(_))));
                    } else {
                        prop_assert!(res.is_ok());
                        oracle.insert(key, val);
                    }
                }
                SHAMapOp::Update { key, val } => {
                    let res = map.update(key, val.clone());
                    if oracle.contains_key(&key) {
                        prop_assert!(res.is_ok());
                        oracle.insert(key, val);
                    } else {
                        prop_assert!(matches!(res, Err(SHAMapError::KeyNotFound(_))));
                    }
                }
                SHAMapOp::Upsert { key, val } => {
                    let inserted = map.upsert(key, val.clone()).expect("upsert ok");
                    let prev = oracle.insert(key, val);
                    prop_assert_eq!(inserted, prev.is_none());
                }
                SHAMapOp::TryDelete { key } => {
                    let removed = map.try_delete(&key).expect("try_delete on complete map ok");
                    let prev = oracle.remove(&key);
                    prop_assert_eq!(removed, prev.is_some());
                }
                SHAMapOp::Get { key } => {
                    prop_assert_eq!(map.get(&key), oracle.get(&key).map(Vec::as_slice));
                }
                SHAMapOp::Succ { key, limit } => {
                    let actual = map.succ(&key, limit.as_ref());
                    let expected = oracle
                        .keys()
                        .copied()
                        .find(|k| *k > key && limit.is_none_or(|lim| *k < lim));
                    prop_assert_eq!(actual, expected);
                }
            }

            prop_assert_eq!(map.len(), oracle.len());
            prop_assert_eq!(map.is_empty(), oracle.is_empty());
        }

        // Exact sorted iteration match
        let map_entries: Vec<([u8; 32], Vec<u8>)> =
            map.iter().map(|(k, v)| (*k, v.to_vec())).collect();
        let oracle_entries: Vec<([u8; 32], Vec<u8>)> =
            oracle.iter().map(|(k, v)| (*k, v.clone())).collect();
        prop_assert_eq!(&map_entries, &oracle_entries);

        // Deep verification matches root_hash
        let final_hash = map.root_hash();
        prop_assert_eq!(map.verify_deep().expect("verify_deep"), final_hash);

        // Order independence: inserting final entries in reverse order yields identical root_hash
        let mut rev_map = SHAMap::new(SHAMapKind::State);
        for (k, v) in oracle_entries.iter().rev() {
            rev_map.insert(*k, v.clone()).expect("rev insert");
        }
        prop_assert_eq!(rev_map.root_hash(), final_hash);
    }

    /// Proves `SHAMap::try_delete` performs an atomic rollback when deleting a leaf
    /// whose sole sibling in a non-root inner node is `BranchSlot::Unloaded`:
    /// - returns `Err(SHAMapError::MissingNode { .. })`
    /// - leaves `root_hash()` completely unchanged
    /// - leaves every loaded leaf intact.
    ///
    /// Also verifies that when >= 2 other siblings exist (so no collapse is needed),
    /// `try_delete` succeeds cleanly even with an `Unloaded` sibling in the same inner node.
    #[test]
    fn prop_shamap_try_delete_unloaded_sibling_atomic_rollback(
        prefix_byte in any::<u8>(),
        b_loaded in 0u8..16u8,
        b_unloaded_offset in 1u8..16u8,
        b_third_offset in 1u8..16u8,
        has_third_sibling in any::<bool>(),
        extra_keys in prop::collection::vec((any::<[u8; 32]>(), prop::collection::vec(any::<u8>(), 1..=32)), 0..=8),
        v_loaded in prop::collection::vec(any::<u8>(), 1..=32),
        v_unloaded in prop::collection::vec(any::<u8>(), 1..=32),
        v_third in prop::collection::vec(any::<u8>(), 1..=32),
    ) {
        let b_unloaded = (b_loaded + b_unloaded_offset) % 16;
        let b_third = (b_unloaded + b_third_offset) % 16;

        // Place k_loaded and k_unloaded under the same depth-2 inner node (sharing prefix_byte).
        let mut k_loaded = [0u8; 32];
        k_loaded[0] = prefix_byte;
        k_loaded[1] = b_loaded << 4;
        k_loaded[31] = 0x11;

        let mut k_unloaded = [0u8; 32];
        k_unloaded[0] = prefix_byte;
        k_unloaded[1] = b_unloaded << 4;
        k_unloaded[31] = 0x22;

        let mut full = SHAMap::new(SHAMapKind::State);
        full.insert(k_loaded, v_loaded.clone()).unwrap();
        full.insert(k_unloaded, v_unloaded).unwrap();

        let third_distinct = has_third_sibling && b_third != b_loaded && b_third != b_unloaded;
        let mut k_third = [0u8; 32];
        if third_distinct {
            k_third[0] = prefix_byte;
            k_third[1] = b_third << 4;
            k_third[31] = 0x33;
            full.insert(k_third, v_third).unwrap();
        }

        // Insert extra keys strictly outside `prefix_byte` so they don't alter the target inner node.
        let mut kept_extras = Vec::new();
        for (mut ek, ev) in extra_keys {
            if ek[0] == prefix_byte {
                ek[0] = prefix_byte.wrapping_add(1);
            }
            if full.insert(ek, ev.clone()).is_ok() {
                kept_extras.push((ek, ev));
            }
        }

        // Compute the SHAMapNodeID of `k_unloaded`'s slot at depth 3 (root -> hi nibble -> lo nibble -> b_unloaded).
        let hi = (prefix_byte >> 4) & 0x0F;
        let lo = prefix_byte & 0x0F;
        let unloaded_node_id = SHAMapNodeID::root()
            .child(hi).unwrap()
            .child(lo).unwrap()
            .child(b_unloaded).unwrap();

        let mut pruned_ids = HashSet::new();
        pruned_ids.insert(unloaded_node_id);

        let mut fork = build_pruned_mutable_shamap(&full, &pruned_ids);
        let before_hash = fork.root_hash();
        prop_assert_eq!(before_hash, full.root_hash());

        if !third_distinct {
            // Sole remaining sibling is Unloaded -> try_delete MUST fail with MissingNode
            // and roll back atomically!
            let err = fork.try_delete(&k_loaded).unwrap_err();
            let is_missing = matches!(err, SHAMapError::MissingNode { .. });
            prop_assert!(is_missing, "expected MissingNode, got {:?}", err);
            prop_assert_eq!(fork.root_hash(), before_hash);
            prop_assert_eq!(fork.get(&k_loaded), Some(v_loaded.as_slice()));
            for (ek, ev) in &kept_extras {
                prop_assert_eq!(fork.get(ek), Some(ev.as_slice()));
            }
        } else {
            // Another loaded sibling exists alongside the Unloaded sibling -> no collapse needed,
            // so try_delete MUST succeed, preserve all other loaded leaves, and match the
            // complete-map reference oracle's root hash.
            let removed = fork.try_delete(&k_loaded).expect("delete without collapse ok");
            prop_assert!(removed);
            prop_assert_eq!(fork.get(&k_loaded), None);
            prop_assert!(fork.get(&k_third).is_some());
            for (ek, ev) in &kept_extras {
                prop_assert_eq!(fork.get(ek), Some(ev.as_slice()));
            }
            let oracle_removed = full.try_delete(&k_loaded).expect("oracle delete ok");
            prop_assert!(oracle_removed);
            prop_assert_eq!(fork.root_hash(), full.root_hash());
        }
    }

    /// Proves `get_node_fat_bounded` strictly obeys `max_nodes` and `max_bytes` across
    /// arbitrary tree topologies, depths, `fat_leaves` modes, and query targets, returns
    /// the requested node with valid hash/ID whenever `max_nodes >= 1` and `max_bytes`
    /// is sufficient, and every returned wire blob passes `DecodedNode::from_wire_bytes_strict`.
    #[test]
    fn prop_shamap_get_node_fat_bounded_respects_budgets(
        entries in prop::collection::vec(
            (arb_clustered_key(), prop::collection::vec(any::<u8>(), MIN_WIRE_ITEM_BYTES..=192)),
            0..=32,
        ),
        depth in 0u32..=6,
        fat_leaves in any::<bool>(),
        max_nodes in 0usize..=24,
        max_bytes in 0usize..=2048,
        query_branch in prop::option::of(0u8..16u8),
    ) {
        let mut map = SHAMap::new(SHAMapKind::State);
        let mut seen_keys = HashSet::new();
        for (k, v) in entries {
            let inserted = map.upsert(k, v).expect("upsert on complete SHAMap must succeed");
            prop_assert_eq!(inserted, seen_keys.insert(k));
        }

        let target = match query_branch {
            None => SHAMapNodeID::root(),
            Some(b) => SHAMapNodeID::root().child(b).unwrap(),
        };

        let target_only = map
            .get_node_fat(&target, 0, false)
            .expect("get_node_fat(depth=0) on complete map");

        let nodes = map
            .get_node_fat_bounded(&target, depth, fat_leaves, max_nodes, max_bytes)
            .expect("get_node_fat_bounded on complete map");

        prop_assert!(nodes.len() <= max_nodes);
        let total_bytes: usize = nodes.iter().map(|(_, wire)| wire.len()).sum();
        prop_assert!(total_bytes <= max_bytes);

        if max_nodes == 0 || max_bytes == 0 || map.is_empty() {
            prop_assert!(nodes.is_empty());
        }

        if let [(req_id, req_wire)] = target_only.as_slice() {
            prop_assert_eq!(*req_id, target);
            if max_nodes >= 1 && max_bytes >= req_wire.len() {
                prop_assert!(
                    !nodes.is_empty(),
                    "get_node_fat_bounded returned empty despite sufficient budget (max_nodes={max_nodes}, max_bytes={max_bytes}, req_wire_len={})",
                    req_wire.len()
                );
                let (first_id, first_wire) = &nodes[0];
                prop_assert_eq!(*first_id, target);
                prop_assert_eq!(first_wire, req_wire);
                let first_decoded = DecodedNode::from_wire_bytes_strict(first_wire)
                    .expect("requested node wire bytes must decode strictly");
                prop_assert_ne!(first_decoded.hash(), [0u8; 32]);
                if target.is_root() {
                    prop_assert_eq!(first_decoded.hash(), map.root_hash());
                }
            }
        }

        for (id, wire) in &nodes {
            prop_assert!(id.depth() >= target.depth());
            let decoded = DecodedNode::from_wire_bytes_strict(wire)
                .expect("wire bytes from get_node_fat_bounded must decode strictly");
            prop_assert_ne!(decoded.hash(), [0u8; 32]);
        }
    }

    /// Adversarial fuzzing for `DecodedNode::from_wire_bytes_strict` and
    /// `SHAMapNodeID` wire bijection.
    #[test]
    fn prop_shamap_wire_decode_and_node_id_invariants(
        raw in prop::collection::vec(any::<u8>(), 0..=1024),
        depth in 0u8..=64u8,
        raw_id in any::<[u8; 32]>(),
    ) {
        if let Ok(decoded) = DecodedNode::from_wire_bytes_strict(&raw) {
            prop_assert_ne!(decoded.hash(), [0u8; 32]);
        }

        let nid = SHAMapNodeID::new(depth, raw_id).expect("valid depth <= 64");
        let wire = nid.to_bytes();
        let roundtrip = SHAMapNodeID::from_bytes(&wire).expect("valid SHAMapNodeID");
        prop_assert_eq!(roundtrip, nid);
    }

    // ========================================================================
    // 4. challenger-archive CHALBLOOM & archive parsing
    // ========================================================================

    /// Proves fail-closed rejection of arbitrary wrong-sized slices in `bloom_contains`
    /// and `bloom_contains_32` (even all-0xFF slices that would otherwise match every bit).
    #[test]
    fn prop_archive_bloom_fail_closed_wrong_sized_slices(
        slice in prop::collection::vec(any::<u8>(), 0..=4096),
        acct in any::<[u8; 20]>(),
        nft_id in any::<[u8; 32]>(),
        all_ones_len in 0usize..=4096,
    ) {
        prop_assert_ne!(slice.len(), BLOOM_BYTES);
        prop_assert!(!bloom_contains(&slice, &acct));
        prop_assert!(!bloom_contains_32(&slice, &nft_id));

        let ones = vec![0xFFu8; all_ones_len];
        prop_assert!(!bloom_contains(&ones, &acct));
        prop_assert!(!bloom_contains_32(&ones, &nft_id));
    }

    /// Roundtrip for `BinaryLedger` and `CHALPACK` v1 encode/decode plus adversarial
    /// fuzzing of `decode_footer`, `read_ledger_from_pack`, `decode_binary_ledger`,
    /// and `lookup_nft_bitmap_in_raw`.
    #[test]
    fn prop_archive_binary_ledger_chalpack_roundtrip_and_fuzz(
        base_seq in 1u32..=100_000_000,
        count in 1u32..=6,
        header in prop::collection::vec(any::<u8>(), 0..=128),
        txs in prop::collection::vec(
            (
                prop::collection::vec(any::<u8>(), 0..=64),
                prop::collection::vec(any::<u8>(), 0..=64),
            ),
            0..=8,
        ),
        fuzz_bytes in prop::collection::vec(any::<u8>(), 0..=512),
        query_seq in any::<u32>(),
        query_nft in any::<[u8; 32]>(),
    ) {
        // BinaryLedger encode/decode roundtrip
        let bl = BinaryLedger {
            seq: base_seq,
            header: header.clone(),
            txs: txs.clone(),
        };
        let encoded_bl = encode_binary_ledger(&bl);
        let decoded_bl = decode_binary_ledger(&encoded_bl).expect("valid BinaryLedger");
        prop_assert_eq!(decoded_bl.seq, bl.seq);
        prop_assert_eq!(decoded_bl.header, bl.header);
        prop_assert_eq!(decoded_bl.txs, bl.txs);

        // CHALPACK encode/decode roundtrip with sparse entries
        let mut entries = Vec::new();
        for offset in 0..count {
            if offset % 2 == 0 {
                entries.push(PackEntry {
                    seq: base_seq + offset,
                    json_bytes: encoded_bl.clone(),
                });
            }
        }
        let pack = encode_pack(base_seq, count, &entries, 1).expect("encode_pack");
        let footer = decode_footer(&pack).expect("decode_footer");
        prop_assert_eq!(footer.base_seq, base_seq);
        prop_assert_eq!(footer.count, count);
        prop_assert_eq!(footer.slots.len(), count as usize);

        for offset in 0..count {
            let got = read_ledger_from_pack(&pack, base_seq + offset).expect("read_ledger");
            if offset % 2 == 0 {
                prop_assert_eq!(got.as_deref(), Some(encoded_bl.as_slice()));
            } else {
                prop_assert!(got.is_none());
            }
        }
        // Out-of-range seq returns Ok(None)
        if let Some(after) = base_seq.checked_add(count) {
            prop_assert!(read_ledger_from_pack(&pack, after).expect("oob").is_none());
        }

        // Adversarial fuzzing: arbitrary slices (and slices with CHALPACK magic) never panic.
        let _ = decode_binary_ledger(&fuzz_bytes);
        let _ = decode_footer(&fuzz_bytes);
        let _ = read_ledger_from_pack(&fuzz_bytes, query_seq);
        let _ = lookup_nft_bitmap_in_raw(&fuzz_bytes, &query_nft);

        if fuzz_bytes.len() >= 20 {
            let mut magic_buf = fuzz_bytes;
            let start = magic_buf.len() - 20;
            magic_buf[start..start + 8].copy_from_slice(PACK_MAGIC);
            let _ = decode_footer(&magic_buf);
            let _ = read_ledger_from_pack(&magic_buf, query_seq);
        }
    }
}

// Separate proptest block with 32 cases for the 2 MiB Bloom filter so allocations stay fast.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Zero-false-negative and insertion-order-invariance properties for `CHALBLOOM`
    /// (`bloom_insert`/`bloom_contains` for 20-byte accounts and `bloom_insert_32`/
    /// `bloom_contains_32` for 32-byte NFT IDs).
    #[test]
    fn prop_archive_bloom_zero_false_negatives_and_order_invariance(
        accounts in prop::collection::vec(any::<[u8; 20]>(), 1..=64),
        nfts in prop::collection::vec(any::<[u8; 32]>(), 1..=64),
        probe_acct in any::<[u8; 20]>(),
        probe_nft in any::<[u8; 32]>(),
    ) {
        let mut bits = vec![0u8; BLOOM_BYTES];

        // Empty filter must reject any probe.
        prop_assert!(!bloom_contains(&bits, &probe_acct));
        prop_assert!(!bloom_contains_32(&bits, &probe_nft));

        for acct in &accounts {
            bloom_insert(&mut bits, acct);
        }
        for nft in &nfts {
            bloom_insert_32(&mut bits, nft);
        }

        // Zero-false-negative invariant: every inserted account and NFT MUST be found.
        for acct in &accounts {
            prop_assert!(bloom_contains(&bits, acct));
        }
        for nft in &nfts {
            prop_assert!(bloom_contains_32(&bits, nft));
        }

        // Order invariance: inserting the same sets in reverse order yields the identical bitset.
        let mut bits_rev = vec![0u8; BLOOM_BYTES];
        for nft in nfts.iter().rev() {
            bloom_insert_32(&mut bits_rev, nft);
        }
        for acct in accounts.iter().rev() {
            bloom_insert(&mut bits_rev, acct);
        }
        prop_assert_eq!(bits, bits_rev);
    }
}

/// Small-capacity constructor boundary tests (`cap = 0, 1, 2`) for
/// `ConsensusDedupCache::new` and `TxDedupFilter::new`, verifying minimum-capacity
/// clamping (`max_gen >= 1`, `shard_cap >= 2`), rotation/eviction bounds, and
/// panic-freedom.
#[test]
fn test_dedup_small_capacity_boundaries() {
    for cap in [0usize, 1, 2] {
        // --- ConsensusDedupCache: max_gen = (cap / 2).max(1) == 1 -> max 2 entries ---
        let mut cache = ConsensusDedupCache::new(cap);
        assert!(cache.is_empty());
        assert_eq!(cache.len(), 0);

        let k0 = [0x10u8; 32];
        let k1 = [0x20u8; 32];
        let k2 = [0x30u8; 32];

        assert!(!cache.contains(&k0));
        cache.insert(k0);
        assert!(cache.contains(&k0));
        assert_eq!(cache.len(), 1);
        assert!(!cache.is_empty());

        // Duplicate insert must not grow or rotate.
        cache.insert(k0);
        assert_eq!(cache.len(), 1);

        // Second distinct key rotates k0 to previous; both k0 and k1 are retained.
        cache.insert(k1);
        assert!(cache.contains(&k0));
        assert!(cache.contains(&k1));
        assert_eq!(cache.len(), 2);

        // Third distinct key rotates k1 to previous and evicts k0; len stays <= 2.
        cache.insert(k2);
        assert!(!cache.contains(&k0));
        assert!(cache.contains(&k1));
        assert!(cache.contains(&k2));
        assert_eq!(cache.len(), 2);

        // Repeated churn never panics and stays bounded by 2 * max_gen == 2.
        for i in 0u8..32 {
            let mut k = [0u8; 32];
            k[0] = i;
            k[31] = i.wrapping_mul(13);
            cache.insert(k);
            assert!(cache.contains(&k));
            assert!(cache.len() <= 2);
        }

        // --- TxDedupFilter: shard_cap = (cap / 16).max(2) == 2 -> max 2 entries/shard ---
        let filter = TxDedupFilter::new(cap);
        assert_eq!(filter.len(), 0);
        assert_eq!(filter.dropped_duplicates(), 0);

        // Keys all mapped to shard 0 (h[0] == 0).
        let mut h0 = [0u8; 32];
        h0[1] = 1;
        let mut h1 = [0u8; 32];
        h1[1] = 2;
        let mut h2 = [0u8; 32];
        h2[1] = 3;

        assert!(!filter.check_seen_from(&h0, PeerId(1)));
        assert_eq!(filter.dropped_duplicates(), 0);
        filter.mark_seen_from(h0, PeerId(1));
        assert_eq!(filter.len(), 1);
        assert!(filter.known_peers(&h0).contains(PeerId(1)));

        // Duplicate hit increments dropped_duplicates and records peer.
        assert!(filter.check_seen_from(&h0, PeerId(2)));
        assert_eq!(filter.dropped_duplicates(), 1);
        assert!(filter.known_peers(&h0).contains(PeerId(2)));

        // Second distinct key in shard 0 rotates h0 to previous; both retained.
        assert!(!filter.check_seen_from(&h1, PeerId(1)));
        filter.mark_seen_from(h1, PeerId(1));
        assert_eq!(filter.len(), 2);
        assert!(filter.check_seen_from(&h0, PeerId(3)));
        assert!(filter.check_seen_from(&h1, PeerId(3)));

        // Third distinct key in shard 0 evicts h0; shard length stays <= 2.
        assert!(!filter.check_seen_from(&h2, PeerId(1)));
        filter.mark_seen_from(h2, PeerId(1));
        assert_eq!(filter.len(), 2);
        assert!(!filter.check_seen_from(&h0, PeerId(4)));
        assert!(filter.check_seen_from(&h1, PeerId(4)));
        assert!(filter.check_seen_from(&h2, PeerId(4)));

        // Multi-shard churn across all 16 shards: panic-free and bounded by 16 * 2 == 32.
        for shard in 0u8..16 {
            for seq in 0u8..5 {
                let mut h = [0u8; 32];
                h[0] = shard;
                h[1] = seq.wrapping_add(10);
                filter.mark_seen_from(h, PeerId(u64::from(seq) + 1));
                assert!(filter.len() <= 32);
            }
        }
    }
}
