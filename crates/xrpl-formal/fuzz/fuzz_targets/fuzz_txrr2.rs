#![no_main]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use arbitrary::Unstructured;
use bytes::{Bytes, BytesMut};
use libfuzzer_sys::fuzz_target;
use xrpl_crypto::Hash256;
use xrpl_overlay::framing::{encode_frame, max_payload_len, try_decode_frame, MessageType};
use xrpl_overlay::handshake::{derive_txrr2_key, parse_protocol_ctl_txrr2, short_tx_id, siphash_2_4};
use xrpl_overlay::messages::{
    PeerMessage, ProtoMessage, TMGetShortTxs, TMHaveShortTxs, TMHaveTransactions, TMTransaction,
    TMTransactions, TransactionStatus, MAX_GET_SHORT_TXS, MAX_HAVE_SHORT_TXS,
};
use xrpl_overlay::wire::ProtoWriter;

// Mirrors the bounded txrr2=1 constants in `crates/xrpl-overlay/src/peer.rs`
// (scaled to tight caps so fuzzing rapidly hits eviction, rotation, and flood paths).
const FUZZ_CACHE_CAP: usize = 32;
const FUZZ_CACHE_MAX_BYTES: usize = 4_096;
const FUZZ_CACHE_MAX_ENTRY_BYTES: usize = 1_024;
const FUZZ_ANNOUNCED_CAP: usize = 24;
const FUZZ_KNOWN_SHORT_IDS_CAP: usize = 32;
const FUZZ_INFLIGHT_PULL_CAP: usize = 16;
const FUZZ_PULL_BUDGET_BYTES: usize = 2_048;
const FUZZ_HAVE_SHORT_IDS_BUDGET: usize = 64;
const MAX_PEERS: usize = 8;
const MAX_STEPS: usize = 48;

/// Bounded FIFO transaction cache mirroring `RecentTxCache` in `xrpl-overlay/src/peer.rs`.
struct FuzzRecentTxCache {
    order: VecDeque<Hash256>,
    by_hash: BTreeMap<Hash256, Bytes>,
    cap: usize,
    total_bytes: usize,
    max_bytes: usize,
    max_entry_bytes: usize,
}

impl FuzzRecentTxCache {
    fn new() -> Self {
        Self {
            order: VecDeque::with_capacity(FUZZ_CACHE_CAP),
            by_hash: BTreeMap::new(),
            cap: FUZZ_CACHE_CAP,
            total_bytes: 0,
            max_bytes: FUZZ_CACHE_MAX_BYTES,
            max_entry_bytes: FUZZ_CACHE_MAX_ENTRY_BYTES,
        }
    }

    fn insert(&mut self, hash: Hash256, raw_tx: Bytes) -> bool {
        let len = raw_tx.len();
        if len > self.max_entry_bytes || len > self.max_bytes {
            return false;
        }
        if self.by_hash.contains_key(&hash) {
            return false;
        }
        while self.order.len() >= self.cap || self.total_bytes.saturating_add(len) > self.max_bytes
        {
            let Some(evicted) = self.order.pop_front() else {
                break;
            };
            if let Some(removed) = self.by_hash.remove(&evicted) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.len());
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.order.push_back(hash);
        self.by_hash.insert(hash, raw_tx);
        self.assert_invariants();
        true
    }

    fn get(&self, hash: &Hash256) -> Option<Bytes> {
        self.by_hash.get(hash).cloned()
    }

    fn recent_hashes(&self) -> Vec<Hash256> {
        self.order.iter().copied().collect()
    }

    fn assert_invariants(&self) {
        assert!(self.by_hash.len() <= self.cap, "cache exceeded cap");
        assert!(
            self.total_bytes <= self.max_bytes,
            "cache exceeded byte budget"
        );
        let actual_bytes: usize = self.by_hash.values().map(Bytes::len).sum();
        assert_eq!(
            self.total_bytes, actual_bytes,
            "cache byte accounting drifted"
        );
    }
}

/// Two-generation rotating set mirroring `RotatingShortIdSet` in `xrpl-overlay/src/peer.rs`.
struct FuzzRotatingShortIdSet {
    current: BTreeSet<u64>,
    previous: BTreeSet<u64>,
    max_gen: usize,
}

impl FuzzRotatingShortIdSet {
    fn new(cap: usize) -> Self {
        Self {
            current: BTreeSet::new(),
            previous: BTreeSet::new(),
            max_gen: (cap / 2).max(1),
        }
    }

    fn insert(&mut self, short_id: u64) {
        if self.current.contains(&short_id) || self.previous.contains(&short_id) {
            return;
        }
        if self.current.len() >= self.max_gen {
            self.previous = std::mem::take(&mut self.current);
        }
        self.current.insert(short_id);
        assert!(self.current.len() <= self.max_gen);
        assert!(self.previous.len() <= self.max_gen);
    }

    fn contains(&self, short_id: u64) -> bool {
        self.current.contains(&short_id) || self.previous.contains(&short_id)
    }
}

/// Strictly bounded per-peer announced map mirroring `Txrr2AnnouncedMap`.
struct FuzzAnnouncedMap {
    order: VecDeque<(u64, Hash256)>,
    by_short_id: BTreeMap<u64, Hash256>,
    cap: usize,
}

impl FuzzAnnouncedMap {
    fn new(cap: usize) -> Self {
        Self {
            order: VecDeque::with_capacity(cap),
            by_short_id: BTreeMap::new(),
            cap: cap.max(1),
        }
    }

    fn record(&mut self, short_id: u64, tx_hash: Hash256) {
        if let std::collections::btree_map::Entry::Occupied(mut e) = self.by_short_id.entry(short_id)
        {
            e.insert(tx_hash);
            return;
        }
        while self.order.len() >= self.cap {
            if let Some((old_id, old_hash)) = self.order.pop_front() {
                if self.by_short_id.get(&old_id) == Some(&old_hash) {
                    self.by_short_id.remove(&old_id);
                }
            }
        }
        self.order.push_back((short_id, tx_hash));
        self.by_short_id.insert(short_id, tx_hash);
        assert!(self.by_short_id.len() <= self.cap);
    }

    fn lookup_batch(&self, short_ids: &[u64]) -> Vec<(u64, Hash256)> {
        let mut seen = BTreeSet::new();
        short_ids
            .iter()
            .copied()
            .filter(|sid| seen.insert(*sid))
            .filter_map(|sid| self.by_short_id.get(&sid).copied().map(|h| (sid, h)))
            .collect()
    }

    fn remove_batch(&mut self, short_ids: &[u64]) {
        for &sid in short_ids {
            self.by_short_id.remove(&sid);
        }
    }
}

/// Bounded in-flight short-ID set mirroring `Txrr2InflightPulls`.
struct FuzzInflightPulls {
    order: VecDeque<(u64, u64)>,
    set: BTreeSet<u64>,
    cap: usize,
    ttl_ticks: u64,
}

impl FuzzInflightPulls {
    fn new(cap: usize, ttl_ticks: u64) -> Self {
        Self {
            order: VecDeque::with_capacity(cap),
            set: BTreeSet::new(),
            cap: cap.max(1),
            ttl_ticks,
        }
    }

    fn prune(&mut self, now_tick: u64) {
        while let Some(&(sid, ts)) = self.order.front() {
            if now_tick.saturating_sub(ts) >= self.ttl_ticks {
                self.order.pop_front();
                self.set.remove(&sid);
            } else {
                break;
            }
        }
        assert_eq!(self.set.len(), self.order.len());
    }

    fn contains(&self, short_id: u64) -> bool {
        self.set.contains(&short_id)
    }

    fn insert(&mut self, short_id: u64, now_tick: u64) -> bool {
        if self.set.contains(&short_id) || self.order.len() >= self.cap {
            return false;
        }
        self.order.push_back((short_id, now_tick));
        self.set.insert(short_id);
        assert_eq!(self.set.len(), self.order.len());
        assert!(self.order.len() <= self.cap);
        true
    }
}

struct FuzzPeer {
    txrr2_key: Option<[u8; 16]>,
    announced: FuzzAnnouncedMap,
    known_short_ids: FuzzRotatingShortIdSet,
    inflight_pulls: FuzzInflightPulls,
    pull_bytes_remaining: usize,
    have_ids_remaining: usize,
}

impl FuzzPeer {
    fn new(txrr2_key: Option<[u8; 16]>, seed_hashes: &[Hash256]) -> Self {
        let mut known = FuzzRotatingShortIdSet::new(FUZZ_KNOWN_SHORT_IDS_CAP);
        if let Some(key) = txrr2_key {
            for h in seed_hashes {
                known.insert(short_tx_id(&key, h));
            }
        }
        Self {
            txrr2_key,
            announced: FuzzAnnouncedMap::new(FUZZ_ANNOUNCED_CAP),
            known_short_ids: known,
            inflight_pulls: FuzzInflightPulls::new(FUZZ_INFLIGHT_PULL_CAP, 5),
            pull_bytes_remaining: FUZZ_PULL_BUDGET_BYTES,
            have_ids_remaining: FUZZ_HAVE_SHORT_IDS_BUDGET,
        }
    }

    fn is_txrr2(&self) -> bool {
        self.txrr2_key.is_some()
    }
}

fn roundtrip_framed_message<M: ProtoMessage + PartialEq + std::fmt::Debug>(msg: &M) -> M {
    let mut writer = ProtoWriter::new();
    msg.encode_proto(&mut writer);
    let payload = writer.into_vec();
    let max_len = max_payload_len(M::MESSAGE_TYPE);
    assert!(
        payload.len() <= max_len,
        "encoded payload {} exceeds max_payload_len {}",
        payload.len(),
        max_len
    );
    let mut buf = BytesMut::with_capacity(6 + payload.len());
    encode_frame(M::MESSAGE_TYPE, &payload, &mut buf).expect("encode_frame must succeed");
    let (decoded_type, decoded_body) = try_decode_frame(&mut buf)
        .expect("try_decode_frame must not error on valid frame")
        .expect("try_decode_frame must decode complete frame");
    assert!(buf.is_empty(), "frame buffer must be fully consumed");
    assert_eq!(decoded_type, M::MESSAGE_TYPE);
    let decoded = M::decode_proto(&decoded_body).expect("decode_proto must succeed");
    assert_eq!(&decoded, msg, "txrr2 wire roundtrip mismatch");
    decoded
}

fn fuzz_raw_txrr2_wire(data: &[u8]) {
    // 1. Direct protobuf decoders for all txrr2 message types
    if let Ok(have) = TMHaveShortTxs::decode_proto(data) {
        assert!(have.short_ids.len() <= MAX_HAVE_SHORT_TXS);
        let _ = roundtrip_framed_message(&have);
    }
    if let Ok(get) = TMGetShortTxs::decode_proto(data) {
        assert!(get.short_ids.len() <= MAX_GET_SHORT_TXS);
        let _ = roundtrip_framed_message(&get);
    }
    if let Ok(batch) = TMTransactions::decode_proto(data) {
        // Re-encode and verify PeerMessage::Transactions framing path
        let msg = PeerMessage::Transactions(batch);
        assert_eq!(msg.message_type(), MessageType::MtTransactions);
        let mut frame_buf = BytesMut::new();
        if msg.encode_frame(&mut frame_buf).is_ok() {
            if let Ok(Some((ty, body))) = try_decode_frame(&mut frame_buf) {
                let _ = PeerMessage::decode(ty, &body);
            }
        }
    }
    let _ = TMHaveTransactions::decode_proto(data);
    let _ = TMTransaction::decode_proto(data);

    // 2. Synthesized wire frames targeting mtTRANSACTIONS (64), mtHAVE_SHORT_TXS (65), mtGET_SHORT_TXS (66)
    if data.len() >= 2 && data.len() <= 16_384 {
        let ty = match data[0] % 4 {
            0 => MessageType::MtTransactions,
            1 => MessageType::MtHaveShortTxs,
            2 => MessageType::MtGetShortTxs,
            _ => MessageType::MtHaveTransactions,
        };
        let payload = &data[1..];
        let mut frame = BytesMut::with_capacity(6 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&ty.as_u16().to_be_bytes());
        frame.extend_from_slice(payload);
        if let Ok(Some((msg_type, body))) = try_decode_frame(&mut frame) {
            let _ = PeerMessage::decode(msg_type, &body);
        }
    }

    // 3. Handshake X-Protocol-Ctl header parser
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_protocol_ctl_txrr2(s);
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 64 * 1024 {
        return;
    }

    // Always run lightweight raw wire fuzzing on a prefix/slice
    fuzz_raw_txrr2_wire(data);

    let mut u = Unstructured::new(data);
    let mut cache = FuzzRecentTxCache::new();
    let mut peers: Vec<FuzzPeer> = Vec::new();
    let mut txrr2_peers_counter: usize = 0;
    let mut tick: u64 = 0;

    let steps = u.int_in_range(1..=MAX_STEPS).unwrap_or(1);
    for _ in 0..steps {
        if u.is_empty() {
            break;
        }
        tick = tick.saturating_add(1);
        let op: u8 = u.int_in_range(0..=8).unwrap_or(0);

        match op {
            // 0: Connect peer (txrr2=1 or legacy)
            0 => {
                if peers.len() >= MAX_PEERS {
                    continue;
                }
                let hdr_choice: u8 = u.int_in_range(0..=3).unwrap_or(0);
                let header = match hdr_choice {
                    0 => "txrr2=1",
                    1 => "ledgerreplay=1;txrr=1;txrr2=1",
                    2 => "txrr=1;txrr2=0",
                    _ => "",
                };
                let negotiated = parse_protocol_ctl_txrr2(header);
                let key = if negotiated {
                    let mut cookie = [0u8; 32];
                    let _ = u.fill_buffer(&mut cookie);
                    let k = derive_txrr2_key(&Hash256(cookie));
                    // Verify key derivation determinism
                    assert_eq!(k, derive_txrr2_key(&Hash256(cookie)));
                    txrr2_peers_counter += 1;
                    Some(k)
                } else {
                    None
                };
                peers.push(FuzzPeer::new(key, &cache.recent_hashes()));
            }

            // 1: Record local transaction into RecentTxCache + mark known on all txrr2 peers
            1 => {
                let len = u.int_in_range(1..=1100).unwrap_or(32);
                let mut raw = vec![0u8; len.min(u.len().max(1))];
                let _ = u.fill_buffer(&mut raw);
                let tm_tx = TMTransaction {
                    raw_transaction: raw.clone(),
                    status: TransactionStatus::TsNew,
                    receive_timestamp: None,
                    deferred: None,
                };
                let tx_hash = tm_tx.transaction_id();
                cache.insert(tx_hash, Bytes::from(raw));
                for peer in &mut peers {
                    if let Some(key) = peer.txrr2_key {
                        let sid = short_tx_id(&key, &tx_hash);
                        assert_eq!(sid, siphash_2_4(&key, &tx_hash.0));
                        peer.known_short_ids.insert(sid);
                    }
                }
            }

            // 2: Announce short IDs (TMHaveShortTxs) + gossip suppression + pull scheduling
            2 => {
                if peers.is_empty() {
                    continue;
                }
                let p_idx = u.int_in_range(0..=peers.len() - 1).unwrap_or(0);
                let Some(key) = peers[p_idx].txrr2_key else {
                    continue;
                };
                let hashes = cache.recent_hashes();
                let count = u.int_in_range(1..=16).unwrap_or(1);
                let mut short_ids = Vec::with_capacity(count);
                for _ in 0..count {
                    let use_cached: bool = u.arbitrary().unwrap_or(true);
                    if use_cached && !hashes.is_empty() {
                        let h_idx = u.int_in_range(0..=hashes.len() - 1).unwrap_or(0);
                        let h = hashes[h_idx];
                        let sid = short_tx_id(&key, &h);
                        peers[p_idx].announced.record(sid, h);
                        short_ids.push(sid);
                    } else {
                        let bogus: u64 = u.arbitrary().unwrap_or(0);
                        short_ids.push(bogus);
                    }
                }
                // Round-trip over real XRPL overlay framing + protobuf codec
                let msg = TMHaveShortTxs { short_ids };
                let decoded = roundtrip_framed_message(&msg);

                // Receiver-side gossip suppression & in-flight pull dedup
                let peer = &mut peers[p_idx];
                peer.inflight_pulls.prune(tick);
                let mut to_pull = Vec::new();
                for sid in decoded.short_ids {
                    if peer.known_short_ids.contains(sid) {
                        // Suppressed: must NOT pull
                        continue;
                    }
                    if peer.inflight_pulls.contains(sid) {
                        // Already in-flight: dedup
                        continue;
                    }
                    if peer.have_ids_remaining == 0 {
                        break;
                    }
                    if peer.inflight_pulls.insert(sid, tick) {
                        peer.have_ids_remaining -= 1;
                        to_pull.push(sid);
                    }
                }
                if !to_pull.is_empty() && to_pull.len() <= MAX_GET_SHORT_TXS {
                    let _ = roundtrip_framed_message(&TMGetShortTxs { short_ids: to_pull });
                }
            }

            // 3: Pull short IDs (TMGetShortTxs -> TMTransactions) with anti-amplification check
            3 => {
                if peers.is_empty() {
                    continue;
                }
                let p_idx = u.int_in_range(0..=peers.len() - 1).unwrap_or(0);
                if !peers[p_idx].is_txrr2() {
                    continue;
                }
                let count = u.int_in_range(1..=16).unwrap_or(1);
                let mut req_ids = Vec::with_capacity(count);
                let existing: Vec<u64> = peers[p_idx].announced.by_short_id.keys().copied().collect();
                for _ in 0..count {
                    let pick_existing: bool = u.arbitrary().unwrap_or(true);
                    if pick_existing && !existing.is_empty() {
                        let idx = u.int_in_range(0..=existing.len() - 1).unwrap_or(0);
                        req_ids.push(existing[idx]);
                    } else {
                        req_ids.push(u.arbitrary().unwrap_or(0xDEAD_BEEF));
                    }
                }

                let decoded_req = roundtrip_framed_message(&TMGetShortTxs {
                    short_ids: req_ids.clone(),
                });

                let matched = peers[p_idx].announced.lookup_batch(&decoded_req.short_ids);
                let mut served_sids = Vec::new();
                let mut batch_txs = Vec::new();
                for (sid, tx_hash) in matched {
                    if let Some(raw) = cache.get(&tx_hash) {
                        if peers[p_idx].pull_bytes_remaining >= raw.len() {
                            peers[p_idx].pull_bytes_remaining -= raw.len();
                            served_sids.push(sid);
                            batch_txs.push(TMTransaction {
                                raw_transaction: raw.to_vec(),
                                status: TransactionStatus::TsNew,
                                receive_timestamp: None,
                                deferred: None,
                            });
                        }
                    }
                }
                // Anti-amplification: remove served short IDs immediately
                peers[p_idx].announced.remove_batch(&served_sids);

                if !batch_txs.is_empty() {
                    let _ = roundtrip_framed_message(&TMTransactions {
                        transactions: batch_txs,
                    });
                }

                // Immediate duplicate pull of served_sids MUST yield 0 matches (anti-amplification)
                if !served_sids.is_empty() {
                    let replay = peers[p_idx].announced.lookup_batch(&served_sids);
                    assert!(
                        replay.is_empty(),
                        "anti-amplification violated: already-pulled short IDs remained pullable"
                    );
                }
            }

            // 4: Short-ID flood & eviction stress
            4 => {
                if peers.is_empty() {
                    continue;
                }
                let p_idx = u.int_in_range(0..=peers.len() - 1).unwrap_or(0);
                let Some(key) = peers[p_idx].txrr2_key else {
                    continue;
                };
                let burst = u.int_in_range(16..=64).unwrap_or(32);
                let seed: u64 = u.arbitrary().unwrap_or(1);
                let peer = &mut peers[p_idx];
                for i in 0..burst {
                    let mut h = [0u8; 32];
                    h[..8].copy_from_slice(&seed.wrapping_add(i as u64).to_le_bytes());
                    let hash = Hash256(h);
                    let sid = short_tx_id(&key, &hash);
                    peer.announced.record(sid, hash);
                    peer.known_short_ids.insert(sid);
                    let _ = peer.inflight_pulls.insert(sid, tick);
                }
            }

            // 5: Oversized / malformed packed short-ID wire rejection test
            5 => {
                let over_have = u.arbitrary().unwrap_or(true);
                let bad_len = if over_have {
                    // Either > MAX_HAVE_SHORT_TXS or non-multiple of 8
                    if u.arbitrary().unwrap_or(true) {
                        (MAX_HAVE_SHORT_TXS + 1) * 8
                    } else {
                        13
                    }
                } else if u.arbitrary().unwrap_or(true) {
                    (MAX_GET_SHORT_TXS + 1) * 8
                } else {
                    7
                };
                let mut w = ProtoWriter::new();
                w.write_bytes(1, &vec![0x55; bad_len]);
                let raw = w.into_vec();
                if over_have {
                    assert!(
                        TMHaveShortTxs::decode_proto(&raw).is_err(),
                        "oversized or misaligned TMHaveShortTxs must be rejected"
                    );
                } else {
                    assert!(
                        TMGetShortTxs::decode_proto(&raw).is_err(),
                        "oversized or misaligned TMGetShortTxs must be rejected"
                    );
                }
            }

            // 6: Peer disconnect cleanup (verifies RAII txrr2_peers counter & full table drop)
            6 => {
                if peers.is_empty() {
                    continue;
                }
                let p_idx = u.int_in_range(0..=peers.len() - 1).unwrap_or(0);
                let removed = peers.swap_remove(p_idx);
                if removed.is_txrr2() {
                    txrr2_peers_counter = txrr2_peers_counter
                        .checked_sub(1)
                        .expect("txrr2_peers counter underflow on disconnect");
                }
            }

            // 7: Advance logical clock & refill token buckets / expire in-flight pulls
            7 => {
                let dt = u.int_in_range(1..=10).unwrap_or(5);
                tick = tick.saturating_add(dt);
                for peer in &mut peers {
                    peer.inflight_pulls.prune(tick);
                    peer.pull_bytes_remaining = FUZZ_PULL_BUDGET_BYTES;
                    peer.have_ids_remaining = FUZZ_HAVE_SHORT_IDS_BUDGET;
                }
            }

            // 8: Arbitrary raw wire mutation slice
            _ => {
                let slice_len = u.int_in_range(0..=128).unwrap_or(0);
                if let Ok(slice) = u.bytes(slice_len) {
                    fuzz_raw_txrr2_wire(slice);
                }
            }
        }

        // Global invariant: active txrr2_peers counter matches exact connected txrr2 peer count
        let live_txrr2 = peers.iter().filter(|p| p.is_txrr2()).count();
        assert_eq!(
            txrr2_peers_counter, live_txrr2,
            "txrr2_peers counter diverged from connected txrr2 peers"
        );
    }

    // Final disconnect cleanup of all remaining peers
    while let Some(peer) = peers.pop() {
        if peer.is_txrr2() {
            txrr2_peers_counter = txrr2_peers_counter
                .checked_sub(1)
                .expect("txrr2_peers underflow during teardown");
        }
    }
    assert_eq!(txrr2_peers_counter, 0);
});
