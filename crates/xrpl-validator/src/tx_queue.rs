//! Local fee admission and bounded transaction queue. Consensus replay is not fee-scaled.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use xrpl_codec::{deserialize, sf, STAmount, STObject};
use xrpl_consensus::SeqProxy;
use xrpl_crypto::{AccountId, Hash256};
use xrpl_tx_engine::{calculate_base_fee_tx, feature_ids, ApplyFlags, OpenView, ReadView, TER};

use crate::config::TransactionQueueConfig;

const BASE_LEVEL: u128 = 256;
const MIN_CAPACITY: usize = 1024;
const RETRIES: u8 = 6;
/// Hard entry cap for `TxQueue` on Mainnet.
pub(crate) const MAINNET_MAX_QUEUE_ENTRIES: usize = 16_384;
/// Hard entry cap for `TxQueue` in sub-second high-TPS mode.
pub(crate) const SUBSECOND_MAX_QUEUE_ENTRIES: usize = 32_768;
/// Hard raw-byte cap for `TxQueue` on Mainnet (16 MiB).
pub(crate) const MAINNET_MAX_QUEUE_BYTES: usize = 16 * 1024 * 1024;
/// Hard raw-byte cap for `TxQueue` in sub-second high-TPS mode (64 MiB).
pub(crate) const SUBSECOND_MAX_QUEUE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct QueuedTx {
    pub(crate) raw: Vec<u8>,
    pub(crate) ttl: u8,
    identity: (AccountId, SeqProxy),
    level: u128,
}

impl QueuedTx {
    pub(crate) fn account(&self) -> AccountId {
        self.identity.0
    }

    pub(crate) fn is_ticket(&self) -> bool {
        self.identity.1.is_ticket
    }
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
    by_identity: BTreeMap<(AccountId, SeqProxy), Hash256>,
    acct_seqs: BTreeMap<AccountId, BTreeMap<u32, Hash256>>,
    eligible_tails: BTreeSet<(u128, Hash256)>,
    eligible_heads: BTreeSet<(u128, Reverse<Hash256>)>,
    per_account: BTreeMap<AccountId, usize>,
    total_bytes: usize,
    target: usize,
    floor: usize,
    target_cap: usize,
    max_entries: usize,
    max_bytes: usize,
    min_escalation: u128,
    max_per_account: usize,
    ledgers_in_queue: usize,
    median_level: u128,
    last_fees: Option<(u64, u64, u64, u32)>,
}

impl TxQueue {
    #[allow(dead_code)]
    pub(crate) fn new(standalone: bool) -> Self {
        Self::with_config_and_mode(standalone, &TransactionQueueConfig::default(), false)
    }

    #[allow(dead_code)]
    pub(crate) fn with_config(standalone: bool, cfg: &TransactionQueueConfig) -> Self {
        Self::with_config_and_mode(standalone, cfg, false)
    }

    pub(crate) fn with_config_and_mode(
        standalone: bool,
        cfg: &TransactionQueueConfig,
        is_subsecond: bool,
    ) -> Self {
        let floor = if standalone {
            cfg.minimum_txn_in_ledger_standalone.max(1)
        } else {
            cfg.minimum_txn_in_ledger.max(1)
        };
        let min_escalation = BASE_LEVEL.saturating_mul(cfg.minimum_escalation_multiplier.max(1));
        let (max_entries, max_bytes) = if is_subsecond {
            (SUBSECOND_MAX_QUEUE_ENTRIES, SUBSECOND_MAX_QUEUE_BYTES)
        } else {
            (MAINNET_MAX_QUEUE_ENTRIES, MAINNET_MAX_QUEUE_BYTES)
        };
        Self {
            txs: BTreeMap::new(),
            by_identity: BTreeMap::new(),
            acct_seqs: BTreeMap::new(),
            eligible_tails: BTreeSet::new(),
            eligible_heads: BTreeSet::new(),
            per_account: BTreeMap::new(),
            total_bytes: 0,
            target: floor,
            floor,
            target_cap: cfg.target_txn_in_ledger,
            max_entries,
            max_bytes,
            min_escalation,
            max_per_account: cfg.maximum_txn_per_account.max(1),
            ledgers_in_queue: cfg.ledgers_in_queue.max(1),
            median_level: min_escalation,
            last_fees: None,
        }
    }

    fn fees_key(view: &OpenView) -> (u64, u64, u64, u32) {
        let f = view.fees();
        (
            f.base_drops,
            f.reserve_base_drops,
            f.reserve_increment_drops,
            f.reference_fee_units,
        )
    }

    /// Recomputes stored fee levels and rebuilds `eligible_heads`/`eligible_tails` only when
    /// the open view's fee settings have changed since the last queue operation.
    pub(crate) fn refresh_fee_levels_if_changed(&mut self, view: &OpenView) {
        let key = Self::fees_key(view);
        if self.last_fees == Some(key) {
            return;
        }
        self.last_fees = Some(key);
        if self.txs.is_empty() {
            return;
        }
        self.eligible_heads.clear();
        self.eligible_tails.clear();
        for (&id, item) in &mut self.txs {
            if let Ok(tx) = deserialize(&item.raw) {
                if let Some(level) = Self::fee_level(view, &tx) {
                    item.level = level;
                }
            }
            if item.identity.1.is_ticket {
                self.eligible_heads.insert((item.level, Reverse(id)));
                self.eligible_tails.insert((item.level, id));
            }
        }
        for seqs in self.acct_seqs.values() {
            if let Some((_, &head_id)) = seqs.first_key_value() {
                if let Some(head_tx) = self.txs.get(&head_id) {
                    self.eligible_heads
                        .insert((head_tx.level, Reverse(head_id)));
                }
            }
            if let Some((_, &tail_id)) = seqs.last_key_value() {
                if let Some(tail_tx) = self.txs.get(&tail_id) {
                    self.eligible_tails.insert((tail_tx.level, tail_id));
                }
            }
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    fn capacity(&self) -> usize {
        self.target
            .saturating_mul(self.ledgers_in_queue)
            .max(MIN_CAPACITY)
            .min(self.max_entries)
    }

    fn insert_indexed(&mut self, id: Hash256, item: QueuedTx) {
        if self.txs.contains_key(&id) {
            let _ = self.remove_indexed(&id);
        }
        if let Some(old_id) = self.by_identity.get(&item.identity).copied() {
            if old_id != id {
                let _ = self.remove_indexed(&old_id);
            }
        }
        let identity = item.identity;
        let level = item.level;
        let raw_len = item.raw.len();
        self.txs.insert(id, item);
        self.by_identity.insert(identity, id);
        *self.per_account.entry(identity.0).or_insert(0) += 1;
        self.total_bytes = self.total_bytes.saturating_add(raw_len);
        if identity.1.is_ticket {
            self.eligible_tails.insert((level, id));
            self.eligible_heads.insert((level, Reverse(id)));
        } else {
            let seq = identity.1.value;
            let seqs = self.acct_seqs.entry(identity.0).or_default();
            let old_head = seqs.first_key_value().map(|(&s, &h)| (s, h));
            let old_tail = seqs.last_key_value().map(|(&s, &t)| (s, t));
            seqs.insert(seq, id);
            if old_head.is_none_or(|(s, _)| seq < s) {
                if let Some((_, old_h)) = old_head {
                    if let Some(old_tx) = self.txs.get(&old_h) {
                        self.eligible_heads.remove(&(old_tx.level, Reverse(old_h)));
                    }
                }
                self.eligible_heads.insert((level, Reverse(id)));
            }
            if old_tail.is_none_or(|(s, _)| seq > s) {
                if let Some((_, old_t)) = old_tail {
                    if let Some(old_tx) = self.txs.get(&old_t) {
                        self.eligible_tails.remove(&(old_tx.level, old_t));
                    }
                }
                self.eligible_tails.insert((level, id));
            }
        }
    }

    fn remove_indexed(&mut self, id: &Hash256) -> Option<QueuedTx> {
        let removed = self.txs.remove(id)?;
        if self.by_identity.get(&removed.identity) == Some(id) {
            self.by_identity.remove(&removed.identity);
        }
        if let Some(cnt) = self.per_account.get_mut(&removed.identity.0) {
            if *cnt <= 1 {
                self.per_account.remove(&removed.identity.0);
            } else {
                *cnt -= 1;
            }
        }
        self.total_bytes = self.total_bytes.saturating_sub(removed.raw.len());
        self.eligible_tails.remove(&(removed.level, *id));
        self.eligible_heads.remove(&(removed.level, Reverse(*id)));
        if !removed.identity.1.is_ticket {
            let acct = removed.identity.0;
            let seq = removed.identity.1.value;
            let mut remove_acct = false;
            if let Some(seqs) = self.acct_seqs.get_mut(&acct) {
                if seqs.get(&seq) == Some(id) {
                    seqs.remove(&seq);
                }
                if seqs.is_empty() {
                    remove_acct = true;
                } else {
                    if let Some((_, &head_id)) = seqs.first_key_value() {
                        if let Some(head_tx) = self.txs.get(&head_id) {
                            self.eligible_heads
                                .insert((head_tx.level, Reverse(head_id)));
                        }
                    }
                    if let Some((_, &tail_id)) = seqs.last_key_value() {
                        if let Some(tail_tx) = self.txs.get(&tail_id) {
                            self.eligible_tails.insert((tail_tx.level, tail_id));
                        }
                    }
                }
            }
            if remove_acct {
                self.acct_seqs.remove(&acct);
            }
        }
        Some(removed)
    }

    #[allow(dead_code)]
    pub(crate) fn update_from_closed_ledger(&mut self, count: usize, fee_levels: Vec<u128>) {
        let _ = self.update_from_closed_ledger_with_evicted(count, fee_levels);
    }

    pub(crate) fn update_from_closed_ledger_with_evicted(
        &mut self,
        count: usize,
        mut fee_levels: Vec<u128>,
    ) -> Vec<Hash256> {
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
        let mut evicted = Vec::new();
        // Evict only eligible tails (highest-sequence tx per account or independent tickets)
        // so shrinking never orphans higher-sequence successors.
        while self.txs.len() > cap || self.total_bytes > self.max_bytes {
            let Some(&(_, id)) = self.eligible_tails.first() else {
                break;
            };
            if self.remove_indexed(&id).is_some() {
                evicted.push(id);
            }
        }
        evicted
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

    #[allow(dead_code)]
    pub(crate) fn enqueue(
        &mut self,
        view: &OpenView,
        id: Hash256,
        tx: &STObject,
        raw: Vec<u8>,
    ) -> TER {
        self.enqueue_with_evicted(view, id, tx, raw).0
    }

    fn plan_enqueue(
        &self,
        identity: (AccountId, SeqProxy),
        level: u128,
        new_len: usize,
    ) -> Result<(Option<Hash256>, Vec<Hash256>), TER> {
        if new_len > self.max_bytes {
            return Err(TER::TelCanNotQueueFull);
        }
        let replaced_id = self.by_identity.get(&identity).copied();
        let replaced_len = if let Some(old_id) = replaced_id {
            let old = &self.txs[&old_id];
            if level <= old.level.saturating_mul(125) / 100 {
                return Err(TER::TelCanNotQueueFee);
            }
            old.raw.len()
        } else {
            let acct_count = self.per_account.get(&identity.0).copied().unwrap_or(0);
            if acct_count >= self.max_per_account {
                return Err(TER::TelCanNotQueueFull);
            }
            0
        };

        let single_tx_cap = if self.max_bytes >= SUBSECOND_MAX_QUEUE_BYTES {
            64 * 1024
        } else {
            16 * 1024
        }
        .min(self.max_bytes);
        if new_len > single_tx_cap {
            return Err(TER::TelCanNotQueueFull);
        }

        let cap = self.capacity();
        let mut projected_len = if replaced_id.is_some() {
            self.txs.len()
        } else {
            self.txs.len() + 1
        };
        let mut projected_bytes = self
            .total_bytes
            .saturating_sub(replaced_len)
            .saturating_add(new_len);

        // Plan tail-only evictions before mutating so a failed entry/byte budget check never
        // partially evicts existing entries, and never orphans a higher-sequence successor.
        let mut to_evict: Vec<Hash256> = Vec::new();
        if projected_len > cap || projected_bytes > self.max_bytes {
            let is_protected = |cand_id: Hash256, cand: &QueuedTx| -> bool {
                if Some(cand_id) == replaced_id {
                    return true;
                }
                !identity.1.is_ticket
                    && !cand.identity.1.is_ticket
                    && cand.identity.0 == identity.0
                    && cand.identity.1.value < identity.1.value
            };

            let mut base_iter = self.eligible_tails.iter().copied().peekable();
            let mut exposed: BinaryHeap<Reverse<(u128, Hash256)>> = BinaryHeap::new();
            let mut victim_levels: u128 = 0;

            while projected_len > cap || projected_bytes > self.max_bytes {
                let next_cand = match (base_iter.peek().copied(), exposed.peek().copied()) {
                    (Some(b), Some(Reverse(e))) => {
                        if b <= e {
                            base_iter.next()
                        } else {
                            exposed.pop().map(|Reverse(x)| x)
                        }
                    }
                    (Some(_), None) => base_iter.next(),
                    (None, Some(_)) => exposed.pop().map(|Reverse(x)| x),
                    (None, None) => None,
                };
                let Some((cand_level, cand_id)) = next_cand else {
                    break;
                };
                let cand = &self.txs[&cand_id];
                if is_protected(cand_id, cand) {
                    continue;
                }
                victim_levels = victim_levels.saturating_add(cand_level);
                if level <= victim_levels.saturating_mul(125) / 100 {
                    return Err(TER::TelCanNotQueueFull);
                }
                to_evict.push(cand_id);
                projected_len = projected_len.saturating_sub(1);
                projected_bytes = projected_bytes.saturating_sub(cand.raw.len());
                if !cand.identity.1.is_ticket {
                    if let Some(seqs) = self.acct_seqs.get(&cand.identity.0) {
                        if let Some((_, &prev_id)) = seqs.range(..cand.identity.1.value).next_back()
                        {
                            let prev_tx = &self.txs[&prev_id];
                            if !is_protected(prev_id, prev_tx) {
                                exposed.push(Reverse((prev_tx.level, prev_id)));
                            }
                        }
                    }
                }
            }
            if projected_len > cap || projected_bytes > self.max_bytes {
                return Err(TER::TelCanNotQueueFull);
            }
        }
        Ok((replaced_id, to_evict))
    }

    /// Cheap read-only eligibility check executed BEFORE `TransactionEngine::probe()` under
    /// fee escalation so ineligible/underpriced replacement variants, per-account cap excess,
    /// oversized blobs, and full-queue low-fee transactions are rejected in microseconds
    /// without running expensive preclaim/range-proof verification.
    pub(crate) fn preflight_eligibility(
        &self,
        view: &OpenView,
        id: Hash256,
        tx: &STObject,
        raw_len: usize,
    ) -> Result<(), TER> {
        if self.txs.contains_key(&id) {
            return Err(TER::TerQueued);
        }
        let Some((identity, level)) = Self::identity(tx).zip(Self::fee_level(view, tx)) else {
            // Let `engine.probe()` produce the exact `tem*` error for malformed fields.
            return Ok(());
        };
        self.plan_enqueue(identity, level, raw_len).map(|_| ())
    }

    pub(crate) fn enqueue_with_evicted(
        &mut self,
        view: &OpenView,
        id: Hash256,
        tx: &STObject,
        raw: Vec<u8>,
    ) -> (TER, Vec<Hash256>) {
        self.refresh_fee_levels_if_changed(view);
        if self.txs.contains_key(&id) {
            return (TER::TerQueued, Vec::new());
        }
        let Some((identity, level)) = Self::identity(tx).zip(Self::fee_level(view, tx)) else {
            return (TER::TelCanNotQueue, Vec::new());
        };
        if tx
            .get_u32(&sf::LAST_LEDGER_SEQUENCE)
            .is_some_and(|seq| seq <= view.seq())
        {
            return (TER::TelCanNotQueue, Vec::new());
        }
        let (replaced_id, to_evict) = match self.plan_enqueue(identity, level, raw.len()) {
            Ok(plan) => plan,
            Err(ter) => return (ter, Vec::new()),
        };

        let mut evicted = Vec::with_capacity(to_evict.len() + usize::from(replaced_id.is_some()));
        if let Some(old_id) = replaced_id {
            if self.remove_indexed(&old_id).is_some() {
                evicted.push(old_id);
            }
        }
        for evict_id in to_evict {
            if self.remove_indexed(&evict_id).is_some() {
                evicted.push(evict_id);
            }
        }
        self.insert_indexed(
            id,
            QueuedTx {
                raw,
                ttl: RETRIES,
                identity,
                level,
            },
        );
        (TER::TerQueued, evicted)
    }

    pub(crate) fn remove_applied(&mut self, tx: &STObject) {
        if let Some(identity) = Self::identity(tx) {
            if let Some(id) = self.by_identity.get(&identity).copied() {
                self.remove_indexed(&id);
            }
        }
    }

    /// Pops the single highest-fee eligible candidate (either a ticket or the lowest-sequence
    /// queued transaction of an account) directly from the indexed queue in O(log n), leaving
    /// all unattempted entries indexed in place.
    pub(crate) fn pop_next_eligible(&mut self) -> Option<(Hash256, QueuedTx)> {
        let &(_, Reverse(id)) = self.eligible_heads.last()?;
        self.remove_indexed(&id).map(|item| (id, item))
    }

    /// Deserializes, checks `LastLedgerSequence`, and re-prices a single popped candidate.
    pub(crate) fn decode_eligible(view: &OpenView, item: &mut QueuedTx) -> Option<STObject> {
        let tx = deserialize(&item.raw).ok()?;
        if tx
            .get_u32(&sf::LAST_LEDGER_SEQUENCE)
            .is_some_and(|seq| seq < view.seq())
        {
            return None;
        }
        item.level = Self::fee_level(view, &tx)?;
        Some(tx)
    }

    #[allow(dead_code)]
    pub(crate) fn drain(&mut self, view: &OpenView) -> Vec<(Hash256, QueuedTx, STObject)> {
        self.refresh_fee_levels_if_changed(view);
        let mut ready = Vec::new();
        while let Some((id, mut item)) = self.pop_next_eligible() {
            if let Some(tx) = Self::decode_eligible(view, &mut item) {
                ready.push((id, item, tx));
            }
        }
        ready
    }

    pub(crate) fn retry(&mut self, id: Hash256, mut tx: QueuedTx) {
        if tx.ttl > 1
            && (self.txs.contains_key(&id)
                || (self.txs.len() < self.capacity()
                    && self.total_bytes.saturating_add(tx.raw.len()) <= self.max_bytes))
        {
            tx.ttl -= 1;
            self.insert_indexed(id, tx);
        }
    }

    pub(crate) fn requeue_unattempted(&mut self, id: Hash256, tx: QueuedTx) {
        if self.txs.len() < self.capacity()
            && self.total_bytes.saturating_add(tx.raw.len()) <= self.max_bytes
        {
            self.insert_indexed(id, tx);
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
        // Fill queue to capacity across distinct accounts (respecting max_per_account),
        // placing the lowest-fee tx at account 0's highest sequence (eligible tail).
        for i in 0..cap {
            let acct = (i / max_per_acct) as u8;
            let seq = (i % max_per_acct) as u32 + 1;
            let fee = if i == max_per_acct - 1 { 100 } else { 200 };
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

        let item_b = q.remove_indexed(&id_a).unwrap();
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
            let item = q.remove_indexed(&id).unwrap();
            q.retry(id, item);
            let stored = q.txs.get(&id).expect("entry should remain while ttl > 1");
            assert_eq!(stored.ttl, expected_remaining);
        }
        let last_item = q.remove_indexed(&id).unwrap();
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

    #[test]
    fn enqueue_with_evicted_reports_replaced_and_evicted_ids() {
        let view = OpenView::genesis(Rules::default(), FeeSettings::default(), false);
        let mut q = TxQueue::new(false);
        let cap = q.capacity();
        let max_per_acct = q.max_per_account;

        let (lowest_id, lowest_obj, lowest_raw) = make_tx(0xFD, 1, 100);
        let (ter, evicted) = q.enqueue_with_evicted(&view, lowest_id, &lowest_obj, lowest_raw);
        assert_eq!(ter, TER::TerQueued);
        assert!(evicted.is_empty());

        for i in 0..(cap - 1) {
            let acct = (i / max_per_acct) as u8;
            let seq = (i % max_per_acct) as u32 + 1;
            let (id, obj, raw) = make_tx(acct, seq, 200);
            let (t, ev) = q.enqueue_with_evicted(&view, id, &obj, raw);
            assert_eq!(t, TER::TerQueued);
            assert!(ev.is_empty());
        }

        // Capacity eviction returns the evicted lowest-fee tx ID.
        let (hi_id, hi_obj, hi_raw) = make_tx(0xFE, 1, 500);
        let (ter, evicted) = q.enqueue_with_evicted(&view, hi_id, &hi_obj, hi_raw);
        assert_eq!(ter, TER::TerQueued);
        assert_eq!(evicted, vec![lowest_id]);

        // Same-(account, seq) fee-bump replacement returns the replaced tx ID.
        let (rep_id, rep_obj, rep_raw) = make_tx(0xFE, 1, 1_000);
        let (ter, evicted) = q.enqueue_with_evicted(&view, rep_id, &rep_obj, rep_raw);
        assert_eq!(ter, TER::TerQueued);
        assert_eq!(evicted, vec![hi_id]);
    }

    #[test]
    fn lazy_drain_preserves_unpopped_entries_and_enforces_entry_and_byte_caps() {
        let view = OpenView::genesis(Rules::default(), FeeSettings::default(), false);
        let cfg = TransactionQueueConfig::default();

        // 1. Absolute entry caps bound capacity() even for high-TPS closed ledger counts.
        let mut mainnet_q = TxQueue::with_config_and_mode(false, &cfg, false);
        mainnet_q.update_from_closed_ledger(3_500, vec![BASE_LEVEL]);
        assert_eq!(mainnet_q.capacity(), MAINNET_MAX_QUEUE_ENTRIES);

        let mut subsec_q = TxQueue::with_config_and_mode(false, &cfg, true);
        subsec_q.update_from_closed_ledger(3_500, vec![BASE_LEVEL]);
        assert_eq!(subsec_q.capacity(), SUBSECOND_MAX_QUEUE_ENTRIES);

        // 2. Byte cap refuses entries that exceed max_bytes without losing existing entries.
        let mut byte_q = TxQueue::new(false);
        let (id1, obj1, raw1) = make_tx(1, 1, 500);
        let one_len = raw1.len();
        byte_q.max_bytes = one_len * 2;
        assert_eq!(byte_q.enqueue(&view, id1, &obj1, raw1), TER::TerQueued);
        let (id2, obj2, raw2) = make_tx(2, 1, 500);
        assert_eq!(byte_q.enqueue(&view, id2, &obj2, raw2), TER::TerQueued);
        // Same-fee 3rd tx cannot evict (not >125%) and exceeds max_bytes -> TelCanNotQueueFull.
        let (id3, obj3, raw3) = make_tx(3, 1, 500);
        assert_eq!(
            byte_q.enqueue(&view, id3, &obj3, raw3),
            TER::TelCanNotQueueFull
        );
        assert_eq!(byte_q.txs.len(), 2);
        assert!(byte_q.txs.contains_key(&id1) && byte_q.txs.contains_key(&id2));

        // 3. Incremental pop_next_eligible decodes only popped items and leaves remaining indexed in place with original TTL.
        let mut q = TxQueue::new(false);
        for i in 0..200usize {
            let acct = (i / 5) as u8;
            let seq = (i % 5) as u32 + 1;
            let (id, obj, raw) = make_tx(acct, seq, 100 + i as u64);
            assert_eq!(q.enqueue(&view, id, &obj, raw), TER::TerQueued);
        }
        let mut popped = 0usize;
        while popped < 3 {
            let (_, mut item) = q.pop_next_eligible().expect("next eligible");
            assert!(TxQueue::decode_eligible(&view, &mut item).is_some());
            popped += 1;
        }
        assert_eq!(q.txs.len(), 197);
        assert!(q.txs.values().all(|item| item.ttl == RETRIES));

        // 4. Tail-only admission eviction never orphans seq N+1 by evicting lower-fee seq N.
        let mut tail_q = TxQueue::new(false);
        let cap = tail_q.capacity();
        let max_per = tail_q.max_per_account;
        // Account 0 has seq 1 (fee=100, low!) and seq 2 (fee=500, high!).
        // Seq 1 is NOT a tail, so it must NOT be evicted even though it has the lowest fee in the queue.
        let (s1_id, s1_obj, s1_raw) = make_tx(0, 1, 100);
        let (s2_id, s2_obj, s2_raw) = make_tx(0, 2, 500);
        assert_eq!(
            tail_q.enqueue(&view, s1_id, &s1_obj, s1_raw),
            TER::TerQueued
        );
        assert_eq!(
            tail_q.enqueue(&view, s2_id, &s2_obj, s2_raw),
            TER::TerQueued
        );
        // Fill remaining slots with other accounts at fee=300 (tails).
        let mut idx = 0usize;
        while tail_q.txs.len() < cap {
            let acct = ((idx / max_per) + 1) as u8;
            let seq = (idx % max_per) as u32 + 1;
            let (id, obj, raw) = make_tx(acct, seq, 300);
            assert_eq!(tail_q.enqueue(&view, id, &obj, raw), TER::TerQueued);
            idx += 1;
        }
        // Incoming fee=200 (> 125% of 100, but <= 125% of 300) MUST be rejected because
        // seq 1 (fee=100) is not an eligible tail and all eligible tails have fee >= 300.
        let (rej_id, rej_obj, rej_raw) = make_tx(0xFE, 1, 200);
        assert_eq!(
            tail_q.enqueue(&view, rej_id, &rej_obj, rej_raw),
            TER::TelCanNotQueueFull
        );
        assert!(tail_q.txs.contains_key(&s1_id));
        assert!(tail_q.txs.contains_key(&s2_id));
        // Incoming fee=400 (> 125% of 300) evicts an eligible tail (fee=300), leaving s1 & s2 intact.
        let (ok_id, ok_obj, ok_raw) = make_tx(0xFF, 1, 400);
        assert_eq!(
            tail_q.enqueue(&view, ok_id, &ok_obj, ok_raw),
            TER::TerQueued
        );
        assert!(tail_q.txs.contains_key(&s1_id));
        assert!(tail_q.txs.contains_key(&s2_id));
        assert!(tail_q.txs.contains_key(&ok_id));
    }

    #[test]
    fn single_tx_byte_cap_returns_tel_can_not_queue_full() {
        let view = OpenView::genesis(Rules::default(), FeeSettings::default(), false);
        let (id, obj, _) = make_tx(1, 1, 100);

        // Mainnet mode (16 KiB single-tx cap)
        let mut mainnet_q =
            TxQueue::with_config_and_mode(false, &TransactionQueueConfig::default(), false);
        assert_eq!(
            mainnet_q.enqueue(&view, id, &obj, vec![0u8; 16 * 1024 + 1]),
            TER::TelCanNotQueueFull
        );

        // Sub-second mode (64 KiB single-tx cap)
        let mut subsec_q =
            TxQueue::with_config_and_mode(false, &TransactionQueueConfig::default(), true);
        assert_eq!(
            subsec_q.enqueue(&view, id, &obj, vec![0u8; 64 * 1024 + 1]),
            TER::TelCanNotQueueFull
        );
    }

    #[test]
    fn fee_setting_change_refreshes_indexed_tx_queue_ordering() {
        for is_subsecond in [false, true] {
            let fees_before = FeeSettings {
                base_drops: 10,
                reserve_increment_drops: 2_000_000,
                ..FeeSettings::default()
            };
            let view_before = OpenView::genesis(Rules::default(), fees_before, false);
            let mut q = TxQueue::with_config_and_mode(
                false,
                &TransactionQueueConfig::default(),
                is_subsecond,
            );

            // Account 1: ordinary AccountSet with fee=100 drops -> level = 100*256/10 = 2560.
            let (pay_id, pay_obj, pay_raw) = make_tx(1, 1, 100);
            // Account 2: AccountDelete with fee=2_000_000 drops -> base fee = reserve_increment_drops
            // (2_000_000) -> initial level = 256 (< 2560).
            let mut del_obj = STObject::new();
            del_obj
                .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountDelete as u16)
                .unwrap();
            del_obj
                .set_account(sf::ACCOUNT, AccountId([2u8; 20]))
                .unwrap();
            del_obj.set_u32(sf::SEQUENCE, 1).unwrap();
            del_obj
                .set_amount(sf::FEE, STAmount::xrp(2_000_000).unwrap())
                .unwrap();
            let del_raw = serialize(&del_obj).unwrap();
            let del_id = Hash256([2u8; 32]);

            assert_eq!(
                q.enqueue(&view_before, pay_id, &pay_obj, pay_raw),
                TER::TerQueued
            );
            assert_eq!(
                q.enqueue(&view_before, del_id, &del_obj, del_raw),
                TER::TerQueued
            );

            // Lower reserve_increment_drops while retaining base_drops=10 so AccountDelete
            // becomes the higher-level candidate (2_000_000*256/100_000 = 5120 > 2560).
            let fees_after = FeeSettings {
                base_drops: 10,
                reserve_increment_drops: 100_000,
                ..FeeSettings::default()
            };
            let view_after = OpenView::genesis(Rules::default(), fees_after, false);
            q.refresh_fee_levels_if_changed(&view_after);

            let (first_id, _) = q.pop_next_eligible().expect("first candidate");
            assert_eq!(
                first_id, del_id,
                "AccountDelete must be selected first after reserve_increment_drops change (subsecond={is_subsecond})"
            );
            let (second_id, _) = q.pop_next_eligible().expect("second candidate");
            assert_eq!(second_id, pay_id);
        }
    }
}
