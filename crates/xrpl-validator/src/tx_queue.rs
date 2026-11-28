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

pub(crate) struct TxQueue {
    txs: BTreeMap<Hash256, QueuedTx>,
    target: usize,
    floor: usize,
}

impl TxQueue {
    pub(crate) fn new(standalone: bool) -> Self {
        let floor = if standalone { 1000 } else { 32 };
        Self {
            txs: BTreeMap::new(),
            target: floor,
            floor,
        }
    }

    pub(crate) fn set_last_closed_count(&mut self, count: usize) {
        self.target = count.max(self.floor);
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
        let current = view.tx_count() as usize;
        if current <= self.target || !view.rules().enabled(&feature_ids::FEE_ESCALATION) {
            return false;
        }
        let n = current as u128;
        let target = self.target as u128;
        let required = MIN_ESCALATION.saturating_mul(n).saturating_mul(n) / (target * target);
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
