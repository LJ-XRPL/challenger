//! Local fee admission and bounded transaction queue. Consensus replay is not fee-scaled.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use xrpl_codec::{deserialize, sf, STAmount, STObject};
use xrpl_consensus::SeqProxy;
use xrpl_crypto::{AccountId, Hash256};
use xrpl_tx_engine::{calculate_base_fee_tx, feature_ids, ApplyFlags, OpenView, ReadView, TER};

use crate::config::TransactionQueueConfig;

const BASE_LEVEL: u128 = 256;
const MIN_CAPACITY: usize = 1024;
const RETRIES: u8 = 6;

#[derive(Debug)]
pub(crate) struct QueuedTx {
    pub(crate) raw: Vec<u8>,
    pub(crate) ttl: u8,
    identity: (AccountId, SeqProxy),
    level: u128,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FeeQueueMetrics {
    pub(crate) current_ledger_size: usize,
    pub(crate) current_queue_size: usize,
    pub(crate) expected_ledger_size: usize,
    pub(crate) max_queue_size: usize,
    pub(crate) base_fee: u64,
    pub(crate) minimum_fee: u64,
    pub(crate) median_fee: u64,
    pub(crate) open_ledger_fee: u64,
    pub(crate) reference_level: u128,
    pub(crate) minimum_level: u128,
    pub(crate) median_level: u128,
    pub(crate) open_ledger_level: u128,
}

pub(crate) struct TxQueue {
    txs: BTreeMap<Hash256, QueuedTx>,
    target: usize,
    floor: usize,
    target_cap: usize,
    min_escalation: u128,
    max_per_account: usize,
    ledgers_in_queue: usize,
    median_level: u128,
}

impl TxQueue {
    #[allow(dead_code)]
    pub(crate) fn new(standalone: bool) -> Self {
        Self::with_config(standalone, &TransactionQueueConfig::default())
    }

    pub(crate) fn with_config(standalone: bool, cfg: &TransactionQueueConfig) -> Self {
        let floor = if standalone {
            cfg.minimum_txn_in_ledger_standalone.max(1)
        } else {
            cfg.minimum_txn_in_ledger.max(1)
        };
        let min_escalation = BASE_LEVEL.saturating_mul(cfg.minimum_escalation_multiplier.max(1));
        Self {
            txs: BTreeMap::new(),
            target: floor,
            floor,
            target_cap: cfg.target_txn_in_ledger,
            min_escalation,
            max_per_account: cfg.maximum_txn_per_account.max(1),
            ledgers_in_queue: cfg.ledgers_in_queue.max(1),
            median_level: min_escalation,
        }
    }

    fn capacity(&self) -> usize {
        self.target
            .saturating_mul(self.ledgers_in_queue)
            .max(MIN_CAPACITY)
    }

    pub(crate) fn update_from_closed_ledger(&mut self, count: usize, mut fee_levels: Vec<u128>) {
        let mut next = count.max(self.floor);
        if self.target_cap > 0 {
            next = next.min(self.target_cap.max(self.floor));
        }
        self.target = next;
        if fee_levels.is_empty() {
            self.median_level = self.min_escalation;
        } else {
            fee_levels.sort_unstable();
            self.median_level = fee_levels[fee_levels.len() / 2].max(self.min_escalation);
        }
        let cap = self.capacity();
        if self.txs.len() > cap {
            // Evict in O(n log n) while respecting per-account sequence dependencies
            // (matching rippled TxQ.cpp:762-773): only an account's highest-sequence
            // tail (or independent ticket transactions) is eligible for eviction so
            // shrinking never orphans higher-sequence successors.
            let mut per_account_seqs: BTreeMap<AccountId, Vec<(u32, u128, Hash256)>> =
                BTreeMap::new();
            let mut heap: BinaryHeap<Reverse<(u128, Hash256, Option<AccountId>)>> =
                BinaryHeap::new();
            for (&id, q) in &self.txs {
                if q.identity.1.is_ticket {
                    heap.push(Reverse((q.level, id, None)));
                } else {
                    per_account_seqs.entry(q.identity.0).or_default().push((
                        q.identity.1.value,
                        q.level,
                        id,
                    ));
                }
            }
            for (acct, chain) in &mut per_account_seqs {
                chain.sort_unstable_by_key(|&(seq, _, _)| seq);
                if let Some((_, level, id)) = chain.pop() {
                    heap.push(Reverse((level, id, Some(*acct))));
                }
            }
            while self.txs.len() > cap {
                let Some(Reverse((_, id, acct_opt))) = heap.pop() else {
                    break;
                };
                self.txs.remove(&id);
                if let Some(acct) = acct_opt {
                    if let Some(chain) = per_account_seqs.get_mut(&acct) {
                        if let Some((_, level, next_id)) = chain.pop() {
                            heap.push(Reverse((level, next_id, Some(acct))));
                        }
                    }
                }
            }
        }
    }

    /// Computes live `rippled`-compatible `fee` RPC metrics for the current open ledger.
    pub(crate) fn metrics(&self, view: &OpenView) -> FeeQueueMetrics {
        let current = view.tx_count() as usize;
        let base_fee = view.fees().base_drops.max(1);
        let open_ledger_level = self.open_ledger_level(view);
        let level_to_drops = |lvl: u128| -> u64 {
            let scaled = lvl
                .saturating_mul(u128::from(base_fee))
                .saturating_add(BASE_LEVEL - 1)
                / BASE_LEVEL;
            u64::try_from(scaled).unwrap_or(u64::MAX).max(base_fee)
        };
        FeeQueueMetrics {
            current_ledger_size: current,
            current_queue_size: self.txs.len(),
            expected_ledger_size: self.target,
            max_queue_size: self.capacity(),
            base_fee,
            minimum_fee: base_fee,
            median_fee: level_to_drops(self.median_level),
            open_ledger_fee: level_to_drops(open_ledger_level),
            reference_level: BASE_LEVEL,
            minimum_level: BASE_LEVEL,
            median_level: self.median_level,
            open_ledger_level,
        }
    }

    fn compute_open_ledger_level(&self, current: usize, fee_escalation_enabled: bool) -> u128 {
        if current <= self.target || !fee_escalation_enabled {
            return BASE_LEVEL;
        }
        let n = current as u128;
        let target = self.target as u128;
        (self.median_level.saturating_mul(n).saturating_mul(n) / (target * target))
            .max(self.median_level)
            .max(BASE_LEVEL)
    }

    pub(crate) fn open_ledger_level(&self, view: &OpenView) -> u128 {
        self.compute_open_ledger_level(
            view.tx_count() as usize,
            view.rules().enabled(&feature_ids::FEE_ESCALATION),
        )
    }

    pub(crate) fn fee_level(view: &OpenView, tx: &STObject) -> Option<u128> {
        let STAmount::Xrp {
            drops,
            negative: false,
        } = tx.get_amount(&sf::FEE)?
        else {
            return None;
        };
        let base = calculate_base_fee_tx(view, tx, ApplyFlags::NONE, None);
        let free_adjustment = if base == 0 {
            view.fees().base_drops.max(1)
        } else {
            0
        };
        Some(
            (u128::from(drops) + u128::from(free_adjustment)) * BASE_LEVEL
                / u128::from(base + free_adjustment),
        )
    }

    pub(crate) fn escalated(&self, view: &OpenView, tx: &STObject) -> bool {
        let required = self.open_ledger_level(view);
        if required <= BASE_LEVEL {
            return false;
        }
        Self::fee_level(view, tx).is_some_and(|level| level < required)
    }

    fn identity(tx: &STObject) -> Option<(AccountId, SeqProxy)> {
        let account = tx.get_account(&sf::ACCOUNT)?;
        let sequence = match tx.get_u32(&sf::SEQUENCE)? {
            0 => SeqProxy::ticket(tx.get_u32(&sf::TICKET_SEQUENCE)?),
            n => SeqProxy::seq(n),
        };
        Some((account, sequence))
    }

    pub(crate) fn enqueue(
        &mut self,
        view: &OpenView,
        id: Hash256,
        tx: &STObject,
        raw: Vec<u8>,
    ) -> TER {
        if self.txs.contains_key(&id) {
            return TER::TerQueued;
        }
        let Some((identity, level)) = Self::identity(tx).zip(Self::fee_level(view, tx)) else {
            return TER::TelCanNotQueue;
        };
        if tx
            .get_u32(&sf::LAST_LEDGER_SEQUENCE)
            .is_some_and(|seq| seq <= view.seq())
        {
            return TER::TelCanNotQueue;
        }
        let mut replaced = false;
        if let Some((&old_id, old)) = self.txs.iter().find(|(_, old)| old.identity == identity) {
            if level <= old.level.saturating_mul(125) / 100 {
                return TER::TelCanNotQueueFee;
            }
            self.txs.remove(&old_id);
            replaced = true;
        }
        if !replaced {
            let acct_count = self
                .txs
                .values()
                .filter(|old| old.identity.0 == identity.0)
                .count();
            if acct_count >= self.max_per_account {
                return TER::TelCanNotQueueFull;
            }
        }
        if self.txs.len() >= self.capacity() {
            let Some((min_id, min_level)) = self
                .txs
                .iter()
                .min_by_key(|(&h, q)| (q.level, h))
                .map(|(&h, q)| (h, q.level))
            else {
                return TER::TelCanNotQueueFull;
            };
            if level <= min_level.saturating_mul(125) / 100 {
                return TER::TelCanNotQueueFull;
            }
            self.txs.remove(&min_id);
        }
        self.txs.insert(
            id,
            QueuedTx {
                raw,
                ttl: RETRIES,
                identity,
                level,
            },
        );
        TER::TerQueued
    }

    pub(crate) fn remove_applied(&mut self, tx: &STObject) {
        if let Some(identity) = Self::identity(tx) {
            self.txs.retain(|_, old| old.identity != identity);
        }
    }

    pub(crate) fn drain(&mut self, view: &OpenView) -> Vec<(Hash256, QueuedTx, STObject)> {
        let mut by_account: BTreeMap<AccountId, Vec<(Hash256, QueuedTx, STObject)>> =
            BTreeMap::new();
        let mut tickets: Vec<(Hash256, QueuedTx, STObject)> = Vec::new();
        let mut total = 0usize;

        for (id, mut item) in std::mem::take(&mut self.txs) {
            let Ok(tx) = deserialize(&item.raw) else {
                continue;
            };
            if tx
                .get_u32(&sf::LAST_LEDGER_SEQUENCE)
                .is_some_and(|seq| seq < view.seq())
            {
                continue;
            }
            let Some(level) = Self::fee_level(view, &tx) else {
                continue;
            };
            item.level = level;
            total += 1;
            if item.identity.1.is_ticket {
                tickets.push((id, item, tx));
            } else {
                by_account
                    .entry(item.identity.0)
                    .or_default()
                    .push((id, item, tx));
            }
        }

        // Preserve strict per-account ascending Sequence order while selecting the
        // highest fee-level eligible transaction across accounts and tickets.
        let mut acct_queues: Vec<std::vec::IntoIter<(Hash256, QueuedTx, STObject)>> =
            Vec::with_capacity(by_account.len());
        let mut heads: Vec<Option<(Hash256, QueuedTx, STObject)>> =
            Vec::with_capacity(by_account.len() + tickets.len());
        let mut heap: BinaryHeap<(u128, Reverse<Hash256>, usize)> =
            BinaryHeap::with_capacity(by_account.len() + tickets.len());

        for mut txs in by_account.into_values() {
            txs.sort_unstable_by_key(|(id, item, _)| (item.identity.1.value, *id));
            let mut iter = txs.into_iter();
            if let Some(first) = iter.next() {
                let slot = heads.len();
                heap.push((first.1.level, Reverse(first.0), slot));
                heads.push(Some(first));
                acct_queues.push(iter);
            }
        }
        let acct_slot_count = acct_queues.len();
        for ticket in tickets {
            let slot = heads.len();
            heap.push((ticket.1.level, Reverse(ticket.0), slot));
            heads.push(Some(ticket));
        }

        let mut ready = Vec::with_capacity(total);
        while let Some((_, _, slot)) = heap.pop() {
            if let Some(entry) = heads[slot].take() {
                ready.push(entry);
            }
            if slot < acct_slot_count {
                if let Some(next_entry) = acct_queues[slot].next() {
                    heap.push((next_entry.1.level, Reverse(next_entry.0), slot));
                    heads[slot] = Some(next_entry);
                }
            }
        }
        ready
    }

    pub(crate) fn retry(&mut self, id: Hash256, mut tx: QueuedTx) {
        if tx.ttl > 1 && (self.txs.len() < self.capacity() || self.txs.contains_key(&id)) {
            tx.ttl -= 1;
            self.txs.insert(id, tx);
        }
    }

    pub(crate) fn requeue_unattempted(&mut self, id: Hash256, tx: QueuedTx) {
        if self.txs.len() < self.capacity() {
            self.txs.insert(id, tx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::{serialize, TransactionType};
    use xrpl_tx_engine::{FeeSettings, Rules};

    fn make_tx(acct: u8, seq: u32, fee_drops: u64) -> (Hash256, STObject, Vec<u8>) {
        let mut obj = STObject::new();
        obj.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
            .unwrap();
        obj.set_account(sf::ACCOUNT, AccountId([acct; 20])).unwrap();
        obj.set_u32(sf::SEQUENCE, seq).unwrap();
        obj.set_amount(sf::FEE, STAmount::xrp(fee_drops).unwrap())
            .unwrap();
        let raw = serialize(&obj).unwrap();
        let mut id = [0u8; 32];
        id[0] = acct;
        id[1..5].copy_from_slice(&seq.to_be_bytes());
        id[5..13].copy_from_slice(&fee_drops.to_be_bytes());
        (Hash256(id), obj, raw)
    }

    #[test]
    fn tx_queue_evicts_lowest_fee_when_full_and_preserves_ttl_on_requeue_unattempted() {
        let view = OpenView::genesis(Rules::default(), FeeSettings::default(), false);
        let mut q = TxQueue::new(false);

        let cap = q.capacity();
        let max_per_acct = q.max_per_account;
        // Fill queue to capacity across distinct accounts (respecting max_per_account)
        for i in 0..cap {
            let acct = (i / max_per_acct) as u8;
            let seq = (i % max_per_acct) as u32 + 1;
            let fee = if i == 0 { 100 } else { 200 };
            let (id, obj, raw) = make_tx(acct, seq, fee);
            assert_eq!(q.enqueue(&view, id, &obj, raw), TER::TerQueued);
        }
        assert_eq!(q.txs.len(), cap);

        // Fee <= 125% of min (100 * 125 / 100 = 125) is rejected when full
        let (low_id, low_obj, low_raw) = make_tx(0xFE, 1, 125);
        assert_eq!(
            q.enqueue(&view, low_id, &low_obj, low_raw),
            TER::TelCanNotQueueFull
        );

        // Fee > 125% of min (126 > 125) evicts the lowest-fee entry
        let (hi_id, hi_obj, hi_raw) = make_tx(0xFF, 1, 126);
        assert_eq!(q.enqueue(&view, hi_id, &hi_obj, hi_raw), TER::TerQueued);
        assert_eq!(q.txs.len(), cap);
        assert!(q.txs.contains_key(&hi_id));

        // requeue_unattempted preserves ttl while retry decrements it
        let drained = q.drain(&view);
        let (id_a, item_a, _) = drained.into_iter().next().unwrap();
        let orig_ttl = item_a.ttl;
        q.requeue_unattempted(id_a, item_a);
        assert_eq!(q.txs.get(&id_a).unwrap().ttl, orig_ttl);

        let item_b = q.txs.remove(&id_a).unwrap();
        q.retry(id_a, item_b);
        assert_eq!(q.txs.get(&id_a).unwrap().ttl, orig_ttl - 1);
    }

    fn make_tx_with_lls(
        acct: u8,
        seq: u32,
        fee_drops: u64,
        last_ledger_seq: Option<u32>,
    ) -> (Hash256, STObject, Vec<u8>) {
        let mut obj = STObject::new();
        obj.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
            .unwrap();
        obj.set_account(sf::ACCOUNT, AccountId([acct; 20])).unwrap();
        obj.set_u32(sf::SEQUENCE, seq).unwrap();
        obj.set_amount(sf::FEE, STAmount::xrp(fee_drops).unwrap())
            .unwrap();
        if let Some(lls) = last_ledger_seq {
            obj.set_u32(sf::LAST_LEDGER_SEQUENCE, lls).unwrap();
        }
        let raw = serialize(&obj).unwrap();
        let mut id = [0u8; 32];
        id[0] = acct;
        id[1..5].copy_from_slice(&seq.to_be_bytes());
        id[5..13].copy_from_slice(&fee_drops.to_be_bytes());
        if let Some(lls) = last_ledger_seq {
            id[13..17].copy_from_slice(&lls.to_be_bytes());
        }
        (Hash256(id), obj, raw)
    }

    #[test]
    fn fee_level_calculation_monotonicity_and_overflow_freedom() {
        // Test fee_level across normal and extreme fee/base values including u64::MAX.
        for base_drops in [0u64, 1, 10, 1_000, u64::MAX / 2, u64::MAX] {
            let fees = FeeSettings {
                base_drops,
                ..FeeSettings::default()
            };
            let view = OpenView::genesis(Rules::default(), fees, false);
            let mut prev_level = 0u128;
            for drops in [0u64, 1, 10, 100, 10_000, 1_000_000, u64::MAX / 2, u64::MAX] {
                let mut tx = STObject::new();
                tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
                    .unwrap();
                tx.set_account(sf::ACCOUNT, AccountId([1u8; 20])).unwrap();
                tx.set_u32(sf::SEQUENCE, 1).unwrap();
                tx.set_amount(
                    sf::FEE,
                    STAmount::Xrp {
                        drops,
                        negative: false,
                    },
                )
                .unwrap();
                let level = TxQueue::fee_level(&view, &tx).expect("non-negative XRP fee");
                assert!(
                    level >= prev_level,
                    "fee_level must be monotonic in drops: base={base_drops}, drops={drops}, level={level}, prev={prev_level}"
                );
                prev_level = level;
            }
        }

        // Negative XRP fee must be rejected (None).
        let view = OpenView::genesis(Rules::default(), FeeSettings::default(), false);
        let mut neg_tx = STObject::new();
        neg_tx
            .set_amount(
                sf::FEE,
                STAmount::Xrp {
                    drops: 10,
                    negative: true,
                },
            )
            .unwrap();
        assert_eq!(TxQueue::fee_level(&view, &neg_tx), None);
    }

    #[test]
    fn escalation_monotonicity_and_overflow_freedom_extreme_ranges() {
        let mut q = TxQueue::new(false);

        // 1. Exhaustive monotonicity across contiguous count = 0..=5000 for representative targets in 1..=1000
        //    and extreme median levels including u64::MAX and u128::MAX.
        for &median in &[
            BASE_LEVEL,
            BASE_LEVEL * 500,
            u128::from(u64::MAX),
            u128::MAX / 2,
            u128::MAX,
        ] {
            q.median_level = median;
            for &target in &[1usize, 2, 5, 10, 50, 100, 250, 500, 999, 1000] {
                q.target = target;
                let mut prev = 0u128;
                for count in 0..=5000 {
                    // Disabled escalation always yields BASE_LEVEL.
                    assert_eq!(q.compute_open_ledger_level(count, false), BASE_LEVEL);

                    let lvl = q.compute_open_ledger_level(count, true);
                    if count <= target {
                        assert_eq!(lvl, BASE_LEVEL);
                    } else {
                        assert!(
                            lvl >= BASE_LEVEL,
                            "escalated level fell below BASE_LEVEL: median={median}, target={target}, count={count}, lvl={lvl}"
                        );
                    }
                    assert!(
                        lvl >= prev,
                        "open_ledger_level non-monotonic: median={median}, target={target}, count={count}, lvl={lvl}, prev={prev}"
                    );
                    prev = lvl;
                }
            }
        }

        // 2. Every target in 1..=1000 with boundary and high counts up to 5000 under u128::MAX median.
        q.median_level = u128::MAX;
        for target in 1..=1000 {
            q.target = target;
            let sample_counts = [
                0,
                target.saturating_sub(1),
                target,
                target + 1,
                target.saturating_mul(2).min(5000),
                5000,
            ];
            let mut prev = 0u128;
            for count in sample_counts {
                let lvl = q.compute_open_ledger_level(count, true);
                assert!(lvl >= prev);
                prev = lvl;
            }
        }

        // 3. metrics() must never overflow even with base_drops = u64::MAX and median_level = u128::MAX.
        let extreme_view = OpenView::genesis(
            Rules::default(),
            FeeSettings {
                base_drops: u64::MAX,
                ..FeeSettings::default()
            },
            false,
        );
        q.median_level = u128::MAX;
        let m = q.metrics(&extreme_view);
        assert_eq!(m.base_fee, u64::MAX);
        assert_eq!(m.median_fee, u64::MAX);
        assert_eq!(m.open_ledger_fee, u64::MAX);

        // 4. update_from_closed_ledger respects floor, target_cap, and extreme fee_levels without panic.
        q.update_from_closed_ledger(usize::MAX, vec![u128::MAX, 0, u128::MAX]);
        assert!(q.target >= q.floor);
        assert_eq!(q.median_level, u128::MAX);
        assert!(q.capacity() >= MIN_CAPACITY);
    }

    #[test]
    fn queue_capacity_cap_and_lowest_fee_eviction_preserves_per_account_sequence_order() {
        let view = OpenView::genesis(Rules::default(), FeeSettings::default(), false);
        let mut q = TxQueue::new(false);
        let cap = q.capacity();
        let max_per_acct = q.max_per_account;

        // Account 0 has 3 sequential txs with decreasing fees (seq 1 highest, seq 3 lowest).
        let (a0_s1_id, a0_s1_obj, a0_s1_raw) = make_tx(0, 1, 500);
        let (a0_s2_id, a0_s2_obj, a0_s2_raw) = make_tx(0, 2, 300);
        let (a0_s3_id, a0_s3_obj, a0_s3_raw) = make_tx(0, 3, 100);
        assert_eq!(
            q.enqueue(&view, a0_s1_id, &a0_s1_obj, a0_s1_raw),
            TER::TerQueued
        );
        assert_eq!(
            q.enqueue(&view, a0_s2_id, &a0_s2_obj, a0_s2_raw),
            TER::TerQueued
        );
        assert_eq!(
            q.enqueue(&view, a0_s3_id, &a0_s3_obj, a0_s3_raw),
            TER::TerQueued
        );

        // Fill remaining capacity with distinct accounts at fee = 200.
        let mut idx = 0usize;
        while q.txs.len() < cap {
            let acct = ((idx / max_per_acct) + 1) as u8;
            let seq = (idx % max_per_acct) as u32 + 1;
            let (id, obj, raw) = make_tx(acct, seq, 200);
            assert_eq!(q.enqueue(&view, id, &obj, raw), TER::TerQueued);
            assert!(q.txs.len() <= cap);
            idx += 1;
        }
        assert_eq!(q.txs.len(), cap);

        // Enforce max_per_account: account 1 already has max_per_account entries if cap >= max_per_acct + 3.
        let acct1_count = q
            .txs
            .values()
            .filter(|t| t.identity.0 == AccountId([1u8; 20]))
            .count();
        assert_eq!(acct1_count, max_per_acct);
        let (over_id, over_obj, over_raw) = make_tx(1, (max_per_acct + 1) as u32, 10_000);
        assert_eq!(
            q.enqueue(&view, over_id, &over_obj, over_raw),
            TER::TelCanNotQueueFull
        );
        assert_eq!(q.txs.len(), cap);

        // Enqueueing a higher-fee tx from a fresh account evicts the global lowest-fee entry (a0_s3, fee=100),
        // leaving account 0's earlier sequences (seq 1, seq 2) intact.
        let (hi_id, hi_obj, hi_raw) = make_tx(0xFE, 1, 1_000);
        assert_eq!(q.enqueue(&view, hi_id, &hi_obj, hi_raw), TER::TerQueued);
        assert_eq!(q.txs.len(), cap);
        assert!(
            !q.txs.contains_key(&a0_s3_id),
            "lowest-fee tx must be evicted"
        );
        assert!(q.txs.contains_key(&a0_s1_id), "earlier seq 1 must remain");
        assert!(q.txs.contains_key(&a0_s2_id), "earlier seq 2 must remain");

        // Same-account same-sequence fee bump (>125%) replaces seq 2 without disturbing seq 1.
        let (a0_s2_low_id, a0_s2_low_obj, a0_s2_low_raw) = make_tx(0, 2, 375);
        assert_eq!(
            q.enqueue(&view, a0_s2_low_id, &a0_s2_low_obj, a0_s2_low_raw),
            TER::TelCanNotQueueFee
        );
        let (a0_s2_hi_id, a0_s2_hi_obj, a0_s2_hi_raw) = make_tx(0, 2, 400);
        assert_eq!(
            q.enqueue(&view, a0_s2_hi_id, &a0_s2_hi_obj, a0_s2_hi_raw),
            TER::TerQueued
        );
        assert!(!q.txs.contains_key(&a0_s2_id));
        assert!(q.txs.contains_key(&a0_s2_hi_id));
        assert_eq!(q.txs.len(), cap);

        // Drain returns account 0's remaining transactions in sequence order (seq 1 fee=500 before seq 2 fee=400).
        let drained = q.drain(&view);
        assert_eq!(drained.len(), cap);
        let acct0_seqs: Vec<u32> = drained
            .iter()
            .filter(|(_, item, _)| item.identity.0 == AccountId([0u8; 20]))
            .map(|(_, _, tx)| tx.get_u32(&sf::SEQUENCE).unwrap())
            .collect();
        assert_eq!(acct0_seqs, vec![1, 2]);
    }

    #[test]
    fn duplicate_tx_hash_and_ttl_and_last_ledger_sequence_expiration() {
        let view = OpenView::genesis(Rules::default(), FeeSettings::default(), false);
        let mut q = TxQueue::new(false);

        let (id, obj, raw) = make_tx_with_lls(7, 1, 100, Some(view.seq() + 5));
        assert_eq!(q.enqueue(&view, id, &obj, raw.clone()), TER::TerQueued);
        assert_eq!(q.txs.len(), 1);
        let initial_level = q.txs.get(&id).unwrap().level;

        // Duplicate tx hash is idempotent: returns TerQueued without duplicating or mutating existing entry.
        let (_, diff_obj, diff_raw) = make_tx_with_lls(7, 1, 9_999, Some(view.seq() + 5));
        assert_eq!(q.enqueue(&view, id, &diff_obj, diff_raw), TER::TerQueued);
        assert_eq!(q.txs.len(), 1);
        assert_eq!(q.txs.get(&id).unwrap().level, initial_level);
        assert_eq!(q.txs.get(&id).unwrap().ttl, RETRIES);

        // LastLedgerSequence <= current view.seq() is rejected at enqueue.
        let (exp_id, exp_obj, exp_raw) = make_tx_with_lls(8, 1, 100, Some(view.seq()));
        assert_eq!(
            q.enqueue(&view, exp_id, &exp_obj, exp_raw),
            TER::TelCanNotQueue
        );
        assert_eq!(q.txs.len(), 1);

        // TTL expiration: starts at RETRIES (6); RETRIES - 1 retries decrement ttl down to 1 while keeping entry,
        // and the final retry at ttl == 1 drops the entry permanently.
        for expected_remaining in (1..RETRIES).rev() {
            let item = q.txs.remove(&id).unwrap();
            q.retry(id, item);
            let stored = q.txs.get(&id).expect("entry should remain while ttl > 1");
            assert_eq!(stored.ttl, expected_remaining);
        }
        let last_item = q.txs.remove(&id).unwrap();
        assert_eq!(last_item.ttl, 1);
        q.retry(id, last_item);
        assert!(
            !q.txs.contains_key(&id),
            "entry with ttl == 1 must expire and be dropped on retry"
        );
        assert!(q.txs.is_empty());
    }

    #[test]
    fn drain_preserves_per_account_sequence_order_even_when_later_seq_has_higher_fee() {
        let view = OpenView::genesis(Rules::default(), FeeSettings::default(), false);
        let mut q = TxQueue::new(false);

        // Account 1: seq 1 has a LOWER fee (100) than seq 2 (1_000) and seq 3 (2_000).
        let (a1_s1_id, a1_s1_obj, a1_s1_raw) = make_tx(1, 1, 100);
        let (a1_s2_id, a1_s2_obj, a1_s2_raw) = make_tx(1, 2, 1_000);
        let (a1_s3_id, a1_s3_obj, a1_s3_raw) = make_tx(1, 3, 2_000);
        // Account 2: seq 1 has a medium fee (500).
        let (a2_s1_id, a2_s1_obj, a2_s1_raw) = make_tx(2, 1, 500);

        assert_eq!(
            q.enqueue(&view, a1_s2_id, &a1_s2_obj, a1_s2_raw),
            TER::TerQueued
        );
        assert_eq!(
            q.enqueue(&view, a1_s3_id, &a1_s3_obj, a1_s3_raw),
            TER::TerQueued
        );
        assert_eq!(
            q.enqueue(&view, a1_s1_id, &a1_s1_obj, a1_s1_raw),
            TER::TerQueued
        );
        assert_eq!(
            q.enqueue(&view, a2_s1_id, &a2_s1_obj, a2_s1_raw),
            TER::TerQueued
        );

        let drained = q.drain(&view);
        assert_eq!(drained.len(), 4);

        // Account 2 (head fee 500) precedes Account 1 (head fee 100); once Account 1's seq 1
        // is drained, its higher-fee seq 2 and seq 3 unlock in strict ascending sequence order.
        let order: Vec<(u8, u32)> = drained
            .iter()
            .map(|(_, item, _)| (item.identity.0 .0[0], item.identity.1.value))
            .collect();
        assert_eq!(order, vec![(2, 1), (1, 1), (1, 2), (1, 3)]);
    }

    #[test]
    fn capacity_shrink_trims_lowest_fee_and_retry_respects_capacity_and_huge_target_escalation() {
        let view = OpenView::genesis(Rules::default(), FeeSettings::default(), false);
        let mut q = TxQueue::new(false);

        // Huge target saturation must never drop open_ledger_level below median_level / BASE_LEVEL.
        q.target = 1usize << 61;
        q.median_level = BASE_LEVEL * 500;
        let escalated = q.compute_open_ledger_level(q.target + 1, true);
        assert!(
            escalated >= q.median_level && escalated >= BASE_LEVEL,
            "escalated level underflowed on huge target: {escalated}"
        );

        // Reset to normal queue, expand target so capacity > MIN_CAPACITY, fill past MIN_CAPACITY.
        let mut q = TxQueue::new(false);
        q.target_cap = 0;
        q.ledgers_in_queue = 2;
        q.update_from_closed_ledger(600, vec![BASE_LEVEL]);
        let expanded_cap = q.capacity();
        assert_eq!(expanded_cap, 1200);
        let max_per_acct = q.max_per_account;
        for i in 0..expanded_cap {
            let acct = (i / max_per_acct) as u8;
            let seq = (i % max_per_acct) as u32 + 1;
            let fee = if i < 200 { 100 } else { 500 };
            let (id, obj, raw) = make_tx(acct, seq, fee);
            assert_eq!(q.enqueue(&view, id, &obj, raw), TER::TerQueued);
        }
        assert_eq!(q.txs.len(), expanded_cap);

        // Shrinking target trims lowest-fee entries immediately so len <= capacity().
        q.update_from_closed_ledger(10, vec![BASE_LEVEL]);
        assert_eq!(q.capacity(), MIN_CAPACITY);
        assert_eq!(q.txs.len(), MIN_CAPACITY);

        // retry() must also respect capacity() and never push len past capacity().
        let (extra_id, extra_obj, extra_raw) = make_tx(0xFE, 1, 999);
        let extra_item = QueuedTx {
            raw: extra_raw,
            ttl: RETRIES,
            identity: TxQueue::identity(&extra_obj).unwrap(),
            level: TxQueue::fee_level(&view, &extra_obj).unwrap(),
        };
        q.retry(extra_id, extra_item);
        assert_eq!(q.txs.len(), MIN_CAPACITY);
        assert!(!q.txs.contains_key(&extra_id));
    }
}
