//! Local fee admission and bounded transaction queue. Consensus replay is not fee-scaled.

use std::collections::BTreeMap;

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

    pub(crate) fn open_ledger_level(&self, view: &OpenView) -> u128 {
        let current = view.tx_count() as usize;
        if current <= self.target || !view.rules().enabled(&feature_ids::FEE_ESCALATION) {
            return BASE_LEVEL;
        }
        let n = current as u128;
        let target = self.target as u128;
        self.median_level.saturating_mul(n).saturating_mul(n) / (target * target)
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
        let mut ready: Vec<_> = std::mem::take(&mut self.txs)
            .into_iter()
            .filter_map(|(id, mut item)| {
                let tx = deserialize(&item.raw).ok()?;
                if tx
                    .get_u32(&sf::LAST_LEDGER_SEQUENCE)
                    .is_some_and(|seq| seq < view.seq())
                {
                    return None;
                }
                item.level = Self::fee_level(view, &tx)?;
                Some((id, item, tx))
            })
            .collect();
        ready.sort_unstable_by(|a, b| b.1.level.cmp(&a.1.level).then(a.0.cmp(&b.0)));
        ready
    }

    pub(crate) fn retry(&mut self, id: Hash256, mut tx: QueuedTx) {
        if tx.ttl > 1 {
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
}
