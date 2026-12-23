//! Transaction sets (`TxSet`), `DisputedTx` avalanche voting, and `CanonicalTXSet` ordering.

use std::collections::BTreeMap;
use std::sync::Arc;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use xrpl_codec::{deserialize_with_options, sf, STObject};
use xrpl_crypto::{sha512_half_prefixed, Hash256, HashPrefix};
use xrpl_shamap::{SHAMap, SHAMapDiffKind, SHAMapKind};

use crate::error::ConsensusError;
use crate::parms::{AvalancheState, ConsensusParms};

/// Transaction sequence proxy ordering regular `Sequence` strictly before `TicketSequence`
/// (`rippled::SeqProxy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SeqProxy {
    /// `false` for regular `Sequence`, `true` for `TicketSequence`.
    pub is_ticket: bool,
    /// Sequence or ticket number.
    pub value: u32,
}

impl SeqProxy {
    /// Creates a regular account sequence proxy.
    #[must_use]
    pub const fn seq(value: u32) -> Self {
        Self {
            is_ticket: false,
            value,
        }
    }

    /// Creates a ticket sequence proxy.
    #[must_use]
    pub const fn ticket(value: u32) -> Self {
        Self {
            is_ticket: true,
            value,
        }
    }
}

/// Deterministically ordered transaction entry produced by [`canonical_tx_order`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderedTx {
    /// Canonical `TXN\0` transaction ID.
    pub tx_id: Hash256,
    /// `[account_id_20B || 0u8; 12] XOR tx_set_hash`.
    pub account_key: [u8; 32],
    /// Regular `Sequence` (prioritized) or `TicketSequence`.
    pub seq_proxy: SeqProxy,
    /// Raw serialized transaction bytes.
    pub raw_tx: Vec<u8>,
    /// Pre-decoded [`STObject`] preserved from [`canonical_tx_order`] to avoid
    /// deserializing the transaction a second time during ledger close.
    #[serde(skip)]
    pub decoded_tx: Option<Arc<STObject>>,
}

/// Consensus candidate transaction set backed by `SHAMap(TransactionNoMeta)`.
#[derive(Debug, Clone)]
pub struct TxSet {
    map: SHAMap,
}

impl Default for TxSet {
    fn default() -> Self {
        Self::new()
    }
}

impl TxSet {
    /// Creates an empty transaction set (`SHAMapKind::TransactionNoMeta`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            map: SHAMap::new(SHAMapKind::TransactionNoMeta),
        }
    }

    /// Wraps an existing [`SHAMap`], requiring [`SHAMapKind::TransactionNoMeta`].
    pub fn from_shamap(map: SHAMap) -> Result<Self, ConsensusError> {
        if map.kind() != SHAMapKind::TransactionNoMeta {
            return Err(ConsensusError::InvalidTxSet(format!(
                "expected TransactionNoMeta SHAMap, got {:?}",
                map.kind()
            )));
        }
        Ok(Self { map })
    }

    /// Returns a reference to the underlying [`SHAMap`].
    #[must_use]
    pub const fn shamap(&self) -> &SHAMap {
        &self.map
    }

    /// Inserts a serialized transaction, computing its `TXN\0` ID (ignoring duplicate keys).
    pub fn insert_raw(&mut self, raw_tx: Vec<u8>) -> Result<Hash256, ConsensusError> {
        let tx_id = Hash256(sha512_half_prefixed(HashPrefix::TransactionId, &[&raw_tx]));
        if !self.map.contains_key(&tx_id.0) {
            self.map.insert_tx(raw_tx)?;
        }
        Ok(tx_id)
    }

    /// Inserts a `(tx_id, raw_tx)` entry into the transaction set.
    pub fn insert(&mut self, tx_id: Hash256, raw_tx: Vec<u8>) -> Result<(), ConsensusError> {
        self.map.upsert(tx_id.0, raw_tx)?;
        Ok(())
    }

    /// Removes `tx_id` from the transaction set, returning `true` if it existed.
    pub fn remove(&mut self, tx_id: &Hash256) -> bool {
        self.map.delete(&tx_id.0)
    }

    /// Returns `true` if `tx_id` is in this transaction set.
    #[must_use]
    pub fn exists(&self, tx_id: &Hash256) -> bool {
        self.map.contains_key(&tx_id.0)
    }

    /// Returns the raw transaction bytes for `tx_id`, if present.
    #[must_use]
    pub fn get(&self, tx_id: &Hash256) -> Option<&[u8]> {
        self.map.get(&tx_id.0)
    }

    /// Returns the canonical root hash of this transaction set (`[0; 32]` when empty).
    #[must_use]
    pub fn id(&self) -> Hash256 {
        self.map.root_hash256()
    }

    /// Returns the number of transactions in this set.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Returns `true` if this transaction set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Returns an `O(1)` Copy-on-Write mutable fork of this transaction set.
    #[must_use]
    pub fn snapshot(&self) -> Self {
        Self {
            map: self.map.snapshot(),
        }
    }

    /// Iterates over `(tx_id, raw_tx)` pairs in canonical 256-bit key order.
    pub fn iter(&self) -> impl Iterator<Item = (Hash256, &[u8])> {
        self.map.iter().map(|(k, v)| (Hash256(*k), v))
    }

    /// Compares `self` against `other` using `SHAMap::try_diff`, returning
    /// `(tx_id, in_self)` for every transaction present in one set and absent in the other.
    pub fn compare(&self, other: &Self) -> Result<Vec<(Hash256, bool)>, ConsensusError> {
        let items = self.map.try_diff(&other.map)?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let in_self = match item.kind {
                SHAMapDiffKind::Deleted => true,
                SHAMapDiffKind::Added => false,
                SHAMapDiffKind::Modified => true,
            };
            out.push((Hash256(item.key), in_self));
        }
        Ok(out)
    }

    /// Computes the deterministic `CanonicalTXSet` application order for this transaction set.
    pub fn canonical_tx_order(&self) -> Result<Vec<OrderedTx>, ConsensusError> {
        canonical_tx_order(self)
    }
}

impl PartialEq for TxSet {
    fn eq(&self, other: &Self) -> bool {
        self.id() == other.id()
    }
}

impl Eq for TxSet {}

/// Minimum transaction count in a [`TxSet`] at which [`canonical_tx_order`]
/// switches to parallel Rayon deserialization and sorting.
const PARALLEL_CANONICAL_ORDER_THRESHOLD: usize = 32;

fn decode_ordered_tx(tx_id: Hash256, raw_slice: &[u8], salt: &[u8; 32]) -> Option<OrderedTx> {
    // rippled inserts undecodable txs into a failed set and keeps canonical
    // order for the rest (RCLConsensus.cpp). Failing the whole set makes the
    // engine fall back to a different order and forks the ledger.
    let obj = deserialize_with_options(raw_slice, false).ok()?;
    let account = obj.get_account(&sf::ACCOUNT)?;

    let seq = obj.get_u32(&sf::SEQUENCE).unwrap_or(0);
    let seq_proxy = if seq == 0 {
        if let Some(ticket) = obj.get_u32(&sf::TICKET_SEQUENCE) {
            SeqProxy::ticket(ticket)
        } else {
            SeqProxy::seq(0)
        }
    } else {
        SeqProxy::seq(seq)
    };

    let mut account_key = [0u8; 32];
    account_key[..20].copy_from_slice(account.as_bytes());
    for (dst, s) in account_key.iter_mut().zip(salt.iter()) {
        *dst ^= *s;
    }

    Some(OrderedTx {
        tx_id,
        account_key,
        seq_proxy,
        raw_tx: raw_slice.to_vec(),
        decoded_tx: Some(Arc::new(obj)),
    })
}

/// Computes the deterministic `rippled::CanonicalTXSet` execution order for `tx_set`:
/// `(account_id_20B || 0..0) XOR tx_set_hash`, then `SeqProxy` (`Sequence` before `Ticket`),
/// then `tx_id`.
pub fn canonical_tx_order(tx_set: &TxSet) -> Result<Vec<OrderedTx>, ConsensusError> {
    let salt = tx_set.id().0;
    let entries: Vec<(Hash256, &[u8])> = tx_set.iter().collect();

    let ordered: Vec<OrderedTx> = if entries.len() >= PARALLEL_CANONICAL_ORDER_THRESHOLD {
        let mut v: Vec<OrderedTx> = entries
            .par_iter()
            .filter_map(|&(tx_id, raw_slice)| decode_ordered_tx(tx_id, raw_slice, &salt))
            .collect();
        v.par_sort_unstable_by(|a, b| {
            (a.account_key, a.seq_proxy, a.tx_id).cmp(&(b.account_key, b.seq_proxy, b.tx_id))
        });
        v
    } else {
        let mut v: Vec<OrderedTx> = entries
            .iter()
            .filter_map(|&(tx_id, raw_slice)| decode_ordered_tx(tx_id, raw_slice, &salt))
            .collect();
        v.sort_unstable_by(|a, b| {
            (a.account_key, a.seq_proxy, a.tx_id).cmp(&(b.account_key, b.seq_proxy, b.tx_id))
        });
        v
    };

    Ok(ordered)
}

/// Applies a single peer vote transition (`prev -> next`) to `(yays, nays)` counters.
///
/// Returns `true` iff the peer's recorded vote changed.
pub fn apply_peer_vote_delta(
    yays: &mut usize,
    nays: &mut usize,
    prev: Option<bool>,
    next: Option<bool>,
) -> bool {
    match (prev, next) {
        (None, Some(true)) => {
            *yays += 1;
            true
        }
        (None, Some(false)) => {
            *nays += 1;
            true
        }
        (Some(true), Some(false)) => {
            *yays -= 1;
            *nays += 1;
            true
        }
        (Some(false), Some(true)) => {
            *nays -= 1;
            *yays += 1;
            true
        }
        (Some(true), None) => {
            *yays -= 1;
            true
        }
        (Some(false), None) => {
            *nays -= 1;
            true
        }
        (None, None) | (Some(true), Some(true)) | (Some(false), Some(false)) => false,
    }
}

/// Evaluates one round of `rippled::DisputedTx::updateVote` over the dispute's vote
/// counters and avalanche state.
///
/// Returns `true` iff `our_vote` changed.
#[allow(clippy::too_many_arguments)]
pub fn update_dispute_vote(
    our_vote: &mut bool,
    yays: usize,
    nays: usize,
    current_vote_counter: &mut usize,
    avalanche_state: &mut AvalancheState,
    avalanche_counter: &mut usize,
    percent_time: i32,
    proposing: bool,
    parms: &ConsensusParms,
) -> bool {
    if *our_vote && nays == 0 {
        return false;
    }
    if !*our_vote && yays == 0 {
        return false;
    }

    *avalanche_counter += 1;
    let (required_pct, new_state) = parms.get_needed_weight(
        *avalanche_state,
        percent_time,
        *avalanche_counter,
        parms.av_min_rounds,
    );
    if let Some(next_state) = new_state {
        *avalanche_state = next_state;
        *avalanche_counter = 0;
    }

    let new_position = if proposing {
        let weight = ((yays * 100) + if *our_vote { 100 } else { 0 }) / (nays + yays + 1);
        weight > required_pct
    } else {
        yays > nays
    };

    if new_position == *our_vote {
        *current_vote_counter += 1;
        false
    } else {
        *current_vote_counter = 0;
        *our_vote = new_position;
        true
    }
}

/// Avalanche voting state for a single disputed transaction (`rippled::DisputedTx`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisputedTx {
    tx_id: Hash256,
    raw_tx: Vec<u8>,
    our_vote: bool,
    yays: usize,
    nays: usize,
    votes: BTreeMap<[u8; 20], bool>,
    current_vote_counter: usize,
    avalanche_state: AvalancheState,
    avalanche_counter: usize,
}

impl DisputedTx {
    /// Creates a new [`DisputedTx`] with our initial vote.
    #[must_use]
    pub fn new(tx_id: Hash256, raw_tx: Vec<u8>, our_vote: bool) -> Self {
        Self {
            tx_id,
            raw_tx,
            our_vote,
            yays: 0,
            nays: 0,
            votes: BTreeMap::new(),
            current_vote_counter: 0,
            avalanche_state: AvalancheState::Init,
            avalanche_counter: 0,
        }
    }

    /// Returns the transaction ID.
    #[must_use]
    pub const fn id(&self) -> Hash256 {
        self.tx_id
    }

    /// Returns the raw transaction bytes.
    #[must_use]
    pub fn raw_tx(&self) -> &[u8] {
        &self.raw_tx
    }

    /// Returns our current vote (`true` = include).
    #[must_use]
    pub const fn our_vote(&self) -> bool {
        self.our_vote
    }

    /// Sets our vote directly.
    pub fn set_our_vote(&mut self, vote: bool) {
        self.our_vote = vote;
    }

    /// Number of peers voting `YES`.
    #[must_use]
    pub const fn yays(&self) -> usize {
        self.yays
    }

    /// Number of peers voting `NO`.
    #[must_use]
    pub const fn nays(&self) -> usize {
        self.nays
    }

    /// Current avalanche stage (`Init`, `Mid`, `Late`, or `Stuck`).
    #[must_use]
    pub const fn avalanche_state(&self) -> AvalancheState {
        self.avalanche_state
    }

    /// Number of `update_vote` rounds completed at the current vote.
    #[must_use]
    pub const fn current_vote_counter(&self) -> usize {
        self.current_vote_counter
    }

    /// Records or updates a peer's vote (`rippled::DisputedTx::setVote`).
    ///
    /// Returns `true` iff the peer is newly inserted or flipped its vote.
    pub fn set_vote(&mut self, peer: [u8; 20], votes_yes: bool) -> bool {
        let prev = self.votes.insert(peer, votes_yes);
        apply_peer_vote_delta(&mut self.yays, &mut self.nays, prev, Some(votes_yes))
    }

    /// Removes a peer's vote from this dispute (`rippled::DisputedTx::unVote`).
    pub fn un_vote(&mut self, peer: &[u8; 20]) {
        let prev = self.votes.remove(peer);
        let _ = apply_peer_vote_delta(&mut self.yays, &mut self.nays, prev, None);
    }

    /// Updates our vote based on peer votes and round progress (`rippled::DisputedTx::updateVote`).
    ///
    /// Returns `true` iff our vote changed.
    pub fn update_vote(
        &mut self,
        percent_time: i32,
        proposing: bool,
        parms: &ConsensusParms,
    ) -> bool {
        update_dispute_vote(
            &mut self.our_vote,
            self.yays,
            self.nays,
            &mut self.current_vote_counter,
            &mut self.avalanche_state,
            &mut self.avalanche_counter,
            percent_time,
            proposing,
            parms,
        )
    }

    /// Returns `true` if voting on this disputed transaction has stalled in the final
    /// avalanche state with `> min_consensus_pct` (`> 80%`) or `< (100 - min_consensus_pct)` (`< 20%`)
    /// agreement (`rippled::DisputedTx::stalled`).
    #[must_use]
    pub fn stalled(&self, parms: &ConsensusParms, proposing: bool, peers_unchanged: usize) -> bool {
        let current_cutoff = parms.cutoff(self.avalanche_state);
        let next_cutoff = parms.cutoff(current_cutoff.next);

        if next_cutoff.consensus_time_pct > current_cutoff.consensus_time_pct
            || self.avalanche_counter < parms.av_min_rounds
        {
            return false;
        }

        if proposing && self.current_vote_counter < parms.av_min_rounds {
            return false;
        }

        // Match `rippled::DisputedTx::stalled` (`DisputedTx.h:106-108`):
        // when observing (`!proposing`), RHS is `false` so stall is allowed once `av_min_rounds`
        // is met instead of waiting for `peers_unchanged >= av_stalled_rounds`.
        if peers_unchanged < parms.av_stalled_rounds
            && (proposing && self.current_vote_counter < parms.av_stalled_rounds)
        {
            return false;
        }

        let self_yes = usize::from(proposing && self.our_vote);
        let self_total = usize::from(proposing);
        let support = (self.yays + self_yes) * 100;
        let total = self.nays + self.yays + self_total;
        if total == 0 {
            return false;
        }

        let weight = support / total;
        weight > parms.min_consensus_pct || weight < (100 - parms.min_consensus_pct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::{serialize, STObject, TransactionType};
    use xrpl_crypto::AccountId;

    fn make_tx(acct_byte: u8, seq: u32, ticket: Option<u32>) -> Vec<u8> {
        let mut obj = STObject::new();
        obj.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
            .unwrap();
        obj.set_account(sf::ACCOUNT, AccountId([acct_byte; 20]))
            .unwrap();
        obj.set_u32(sf::SEQUENCE, seq).unwrap();
        if let Some(t) = ticket {
            obj.set_u32(sf::TICKET_SEQUENCE, t).unwrap();
        }
        serialize(&obj).unwrap()
    }

    #[test]
    fn canonical_tx_order_sorts_salted_account_then_seq_before_ticket() {
        let mut set = TxSet::new();
        let tx_ticket = make_tx(0x11, 0, Some(5));
        let tx_seq_2 = make_tx(0x11, 2, None);
        let tx_seq_1 = make_tx(0x11, 1, None);
        let tx_other = make_tx(0x22, 1, None);

        let id_ticket = set.insert_raw(tx_ticket).unwrap();
        let id_seq_2 = set.insert_raw(tx_seq_2).unwrap();
        let id_seq_1 = set.insert_raw(tx_seq_1).unwrap();
        let id_other = set.insert_raw(tx_other).unwrap();

        let ordered = canonical_tx_order(&set).unwrap();
        assert_eq!(ordered.len(), 4);

        // For account 0x11, all 3 entries share identical account_key, so they MUST appear
        // consecutively in order: seq 1, seq 2, ticket 5.
        let acct_11_ids: Vec<Hash256> = ordered
            .iter()
            .filter(|o| o.tx_id != id_other)
            .map(|o| o.tx_id)
            .collect();
        assert_eq!(acct_11_ids, vec![id_seq_1, id_seq_2, id_ticket]);
    }

    #[test]
    fn canonical_tx_order_parallel_matches_sequential_and_preserves_decoded_tx() {
        let mut set = TxSet::new();
        // Insert >= 32 valid transactions across multiple accounts, regular sequences,
        // and ticket sequences, plus undecodable and missing-Account entries.
        for acct in 1u8..=16u8 {
            for seq in 1u32..=3u32 {
                set.insert_raw(make_tx(acct, seq, None)).unwrap();
            }
            set.insert_raw(make_tx(acct, 0, Some(u32::from(acct) + 100)))
                .unwrap();
        }
        // Undecodable payload should be skipped cleanly in parallel mode too.
        set.insert_raw(vec![0xFF, 0xFE, 0xFD]).unwrap();
        // Valid STObject without an Account field should also be skipped cleanly.
        let mut no_acct = STObject::new();
        no_acct
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
            .unwrap();
        no_acct.set_u32(sf::SEQUENCE, 1).unwrap();
        set.insert_raw(serialize(&no_acct).unwrap()).unwrap();

        assert!(set.len() >= PARALLEL_CANONICAL_ORDER_THRESHOLD);

        let parallel = canonical_tx_order(&set).unwrap();

        // Compute sequential reference order.
        let salt = set.id().0;
        let mut sequential: Vec<OrderedTx> = set
            .iter()
            .filter_map(|(tx_id, raw_slice)| decode_ordered_tx(tx_id, raw_slice, &salt))
            .collect();
        sequential.sort_by(|a, b| {
            (a.account_key, a.seq_proxy, a.tx_id).cmp(&(b.account_key, b.seq_proxy, b.tx_id))
        });

        assert_eq!(parallel.len(), 64);
        assert_eq!(parallel, sequential);
        for otx in &parallel {
            let decoded = otx
                .decoded_tx
                .as_ref()
                .expect("canonical_tx_order must populate decoded_tx");
            let reparsed = deserialize_with_options(&otx.raw_tx, false).unwrap();
            assert_eq!(decoded.as_ref(), &reparsed);
        }
    }

    #[test]
    fn disputed_tx_avalanche_thresholds_short_circuit_and_stall() {
        let parms = ConsensusParms::default();
        let tx_id = Hash256([0xAA; 32]);

        // Short-circuit: our_vote = true, nays = 0 -> does NOT advance state even at 250%
        let mut d = DisputedTx::new(tx_id, vec![1, 2, 3], true);
        d.set_vote([1; 20], true);
        assert!(!d.update_vote(250, true, &parms));
        assert_eq!(d.avalanche_state(), AvalancheState::Init);

        // 50 yes peers + self yes (51/101 = 50%) vs 50 no peers -> 50 > 50 is false -> flips to NO
        let mut d2 = DisputedTx::new(tx_id, vec![1, 2, 3], true);
        for i in 0..50u8 {
            assert!(d2.set_vote([i; 20], true));
        }
        for i in 50..100u8 {
            assert!(d2.set_vote([i; 20], false));
        }
        // Duplicate vote returns false
        assert!(!d2.set_vote([0; 20], true));
        assert!(d2.update_vote(0, true, &parms));
        assert!(!d2.our_vote());

        // Advance through Init -> Mid (65%) -> Late (75%) -> Stuck (85%) with 85% yes peers (86/101 = 85%)
        let mut d3 = DisputedTx::new(tx_id, vec![1, 2, 3], false);
        for i in 0..86u8 {
            assert!(d3.set_vote([i; 20], true));
        }
        for i in 86..100u8 {
            assert!(d3.set_vote([i; 20], false));
        }
        // At 0% time: 86/101 = 85% > 50% -> flips to YES
        assert!(d3.update_vote(0, true, &parms));
        assert!(d3.our_vote());
        // With 86/101 (85%), at Stuck cutoff (85%), 85 > 85 is false -> flips to NO once Stuck reached
        // First reach Mid (2 rounds at >=50%)
        assert!(!d3.update_vote(50, true, &parms)); // round 1 in Init (avalanche_counter=2 -> wait: previous was counter=1)
        assert!(!d3.update_vote(50, true, &parms)); // now Mid (65%)
        assert_eq!(d3.avalanche_state(), AvalancheState::Mid);
        assert!(!d3.update_vote(85, true, &parms));
        assert!(!d3.update_vote(85, true, &parms)); // now Late (75%)
        assert_eq!(d3.avalanche_state(), AvalancheState::Late);
        assert!(!d3.update_vote(200, true, &parms));
        assert!(!d3.update_vote(200, true, &parms)); // now Stuck (85%), weight = 87/101 = 86% > 85% -> stays YES
        assert_eq!(d3.avalanche_state(), AvalancheState::Stuck);
        assert!(d3.our_vote());

        // Stalled check: need >= av_min_rounds in Stuck and >= av_stalled_rounds unchanged
        assert!(!d3.stalled(&parms, true, 0));
        assert!(!d3.update_vote(250, true, &parms));
        assert!(!d3.update_vote(250, true, &parms));
        assert!(d3.stalled(&parms, true, 4));

        // Flip one peer from YES to NO (85 yes + 1 self = 86/101 = 85%, 85 > 85 is false -> flips NO)
        assert!(d3.set_vote([0; 20], false));
        assert!(d3.update_vote(250, true, &parms));
        assert!(!d3.our_vote());
    }

    #[test]
    fn disputed_tx_stalled_when_observing_matches_rippled() {
        let parms = ConsensusParms::default();
        let mut d = DisputedTx::new(Hash256([0xBB; 32]), vec![1, 2, 3], false);
        for i in 0..9u8 {
            d.set_vote([i; 20], true);
        }
        d.set_vote([9; 20], false);
        // Advance through Init -> Mid -> Late -> Stuck while observing (proposing = false)
        for pct in [50, 50, 85, 85, 200, 200, 250, 250] {
            let _ = d.update_vote(pct, false, &parms);
        }
        assert_eq!(d.avalanche_state(), AvalancheState::Stuck);
        // Matches `rippled::DisputedTx::stalled` (`DisputedTx.h:106-108`): when observing
        // (`!proposing`), stall is allowed once `av_min_rounds` is met without waiting for
        // `peers_unchanged >= av_stalled_rounds`.
        assert!(d.stalled(&parms, false, 0));
        assert!(d.stalled(&parms, false, parms.av_stalled_rounds));
    }
}
