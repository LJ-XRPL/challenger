//! Local fee admission and bounded transaction queue. Consensus replay is not fee-scaled.

use std::collections::BTreeMap;

use xrpl_codec::{deserialize, sf, STAmount, STObject};
use xrpl_consensus::SeqProxy;
use xrpl_crypto::{AccountId, Hash256};
use xrpl_tx_engine::{calculate_base_fee_tx, feature_ids, ApplyFlags, OpenView, ReadView, TER};

const BASE_LEVEL: u128 = 256;
const MIN_ESCALATION: u128 = BASE_LEVEL * 500;
const CAPACITY: usize = 1024;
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
    median_level: u128,
}

impl TxQueue {
    pub(crate) fn new(standalone: bool) -> Self {
        let floor = if standalone { 1000 } else { 32 };
        Self {
            txs: BTreeMap::new(),
            target: floor,
            floor,
            median_level: MIN_ESCALATION,
        }
    }

    pub(crate) fn set_last_closed_count(&mut self, count: usize) {
        self.target = count.max(self.floor);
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
            max_queue_size: CAPACITY,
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
        if let Some((&old_id, old)) = self.txs.iter().find(|(_, old)| old.identity == identity) {
            if level <= old.level.saturating_mul(125) / 100 {
                return TER::TelCanNotQueueFee;
            }
            self.txs.remove(&old_id);
        }
        if self.txs.len() == CAPACITY {
            return TER::TelCanNotQueueFull;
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
}
