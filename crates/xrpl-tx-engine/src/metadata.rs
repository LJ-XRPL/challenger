//! XRPL `TransactionMetaData`, `SField` metadata inclusion rules (`Smd`),
//! `PreviousTxnID` / `PreviousTxnLgrSeq` threading, and `SND\0` leaf encoding.
//!
//! Matches `rippled`'s `SField.h`, `STLedgerEntry.cpp`, `ApplyStateTable.cpp`,
//! `TxMeta.cpp`, and `Ledger.cpp:572-585`.

use std::collections::{BTreeMap, HashMap};

use tracing::warn;
use xrpl_codec::{
    serialize, sf, write_vl, LedgerEntryType, SField, STAmount, STArray, STObject, STValue,
};
use xrpl_crypto::{AccountId, Hash256};

use crate::amendments::{feature_ids, Rules};
use crate::error::TxEngineError;
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::view::{OpenView, OverlayAction, ReadView};

/// Metadata field inclusion flags (`SField::kSmd*` in `rippled`).
pub mod smd {
    /// Never include in metadata (`kSmdNever`).
    pub const NEVER: u8 = 0x00;
    /// Include in `PreviousFields` when modified or deleted (`kSmdChangeOrig`).
    pub const CHANGE_ORIG: u8 = 0x01;
    /// Include in `ModifiedNode::FinalFields` (`kSmdChangeNew`).
    pub const CHANGE_NEW: u8 = 0x02;
    /// Include in `DeletedNode::FinalFields` (`kSmdDeleteFinal`).
    pub const DELETE_FINAL: u8 = 0x04;
    /// Include in `CreatedNode::NewFields` when non-default (`kSmdCreate`).
    pub const CREATE: u8 = 0x08;
    /// Always include in `NewFields`/`FinalFields` (`kSmdAlways`).
    pub const ALWAYS: u8 = 0x10;
    /// Default metadata flags for standard fields (`kSmdDefault`).
    pub const DEFAULT: u8 = CHANGE_ORIG | CHANGE_NEW | DELETE_FINAL | CREATE;
}

/// Returns the `Smd` metadata inclusion bitmask for `field` (`sfields.macro`).
#[must_use]
pub fn field_smd(field: &SField) -> u8 {
    if *field == sf::LEDGER_ENTRY_TYPE || *field == sf::INDEXES {
        smd::NEVER
    } else if *field == sf::PREVIOUS_TXN_ID || *field == sf::PREVIOUS_TXN_LGR_SEQ {
        smd::DELETE_FINAL
    } else if *field == sf::ROOT_INDEX {
        smd::ALWAYS
    } else {
        smd::DEFAULT
    }
}

/// Returns `true` if `val` is considered default/empty by `rippled::STBase::isDefault()`
/// for `CreatedNode::NewFields` omission.
///
/// Crucially, `STAmount::isDefault()` is `true` ONLY for zero native XRP — a zero IOU
/// (e.g. `0/USD/issuer`) returns `false` and MUST be emitted in `NewFields` (`STAmount.cpp:792`).
#[must_use]
pub fn is_stvalue_default(val: &STValue) -> bool {
    match val {
        STValue::UInt8(v) => *v == 0,
        STValue::UInt16(v) => *v == 0,
        STValue::UInt32(v) => *v == 0,
        STValue::UInt64(v) => *v == 0,
        STValue::Int32(v) => *v == 0,
        STValue::Hash128(h) => h.0 == [0u8; 16],
        STValue::Hash160(h) => h.0 == [0u8; 20],
        STValue::Hash192(h) => h.0 == [0u8; 24],
        STValue::Hash256(h) => h.is_zero(),
        STValue::Amount(a) => a.is_native() && a.is_zero(),
        STValue::Account(opt) => opt.is_none() || *opt == Some(AccountId::ZERO),
        STValue::Vl(v) => v.is_empty(),
        STValue::Vector256(v) => v.is_empty(),
        STValue::PathSet(p) => p.0.is_empty(),
        STValue::Array(a) => a.is_empty(),
        STValue::Object(o) => o.is_empty(),
        STValue::Currency(c) => c.is_xrp(),
        STValue::Issue(i) => matches!(i, xrpl_codec::Issue::Xrp),
        STValue::Number(n) => n.mantissa == 0,
    }
}

/// Returns `true` if an SLE of `entry_type` carries `sfPreviousTxnID`/`sfPreviousTxnLgrSeq`
/// under `rules` (`STLedgerEntry.cpp:132-173`).
#[must_use]
pub fn is_threaded_type(entry_type: LedgerEntryType, rules: &Rules) -> bool {
    if entry_type == LedgerEntryType::LedgerHashes {
        return false;
    }
    if !rules.enabled(&feature_ids::FIX_PREVIOUS_TXN_ID)
        && matches!(
            entry_type,
            LedgerEntryType::DirectoryNode
                | LedgerEntryType::Amendments
                | LedgerEntryType::FeeSettings
                | LedgerEntryType::NegativeUnl
                | LedgerEntryType::Amm
        )
    {
        return false;
    }
    true
}

/// Encodes a `SHAMapKind::TransactionWithMeta` (`SND\0`) leaf payload:
/// `VL(tx_bytes) || VL(meta_bytes)` (`Ledger.cpp:579-584`).
pub fn encode_tx_node_data(tx_bytes: &[u8], meta_bytes: &[u8]) -> Result<Vec<u8>, TxEngineError> {
    let mut out = Vec::with_capacity(tx_bytes.len() + meta_bytes.len() + 6);
    write_vl(tx_bytes, &mut out)?;
    write_vl(meta_bytes, &mut out)?;
    Ok(out)
}

/// Built `TransactionMetaData` wrapper (`rippled::TxMeta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionMetaData {
    /// Transaction hash (`TXN\0`).
    pub tx_id: Hash256,
    /// Sequence of the ledger in which the transaction was applied.
    pub ledger_seq: u32,
    /// Canonical `STObject` representation (`sfTransactionResult`, `sfTransactionIndex`, `sfAffectedNodes`, ...).
    pub object: STObject,
}

impl TransactionMetaData {
    /// Serializes this metadata `STObject` to canonical XRPL binary bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, TxEngineError> {
        Ok(serialize(&self.object)?)
    }
}

#[derive(Debug, Clone)]
struct AffectedNodeEntry {
    wrapper_field: SField,
    inner: STObject,
}

#[derive(Debug, Default)]
struct AffectedNodes {
    entries: Vec<(Hash256, AffectedNodeEntry)>,
    index: HashMap<Hash256, usize>,
}

impl AffectedNodes {
    fn get_mut(&mut self, key: &Hash256) -> Option<&mut AffectedNodeEntry> {
        let idx = *self.index.get(key)?;
        Some(&mut self.entries[idx].1)
    }
}

fn ensure_affected_node(
    nodes: &mut AffectedNodes,
    key: Hash256,
    wrapper_field: SField,
    node_type: u16,
) -> Result<&mut STObject, TxEngineError> {
    if let Some(&idx) = nodes.index.get(&key) {
        let entry = &mut nodes.entries[idx].1;
        entry.wrapper_field = wrapper_field;
        entry.inner.set_u16(sf::LEDGER_ENTRY_TYPE, node_type)?;
        return Ok(&mut entry.inner);
    }
    let mut inner = STObject::new();
    inner.set_h256(sf::LEDGER_INDEX, key)?;
    inner.set_u16(sf::LEDGER_ENTRY_TYPE, node_type)?;
    let idx = nodes.entries.len();
    nodes.entries.push((
        key,
        AffectedNodeEntry {
            wrapper_field,
            inner,
        },
    ));
    nodes.index.insert(key, idx);
    Ok(&mut nodes.entries[idx].1.inner)
}

fn thread_item(
    nodes: &mut AffectedNodes,
    key: Hash256,
    sle: &mut STObject,
    tx_id: Hash256,
    ledger_seq: u32,
) -> Result<(), TxEngineError> {
    let old_prev_tx = sle.get_h256(&sf::PREVIOUS_TXN_ID).unwrap_or(Hash256::ZERO);
    let old_prev_lgr = sle.get_u32(&sf::PREVIOUS_TXN_LGR_SEQ).unwrap_or(0);

    if old_prev_tx == tx_id {
        return Ok(());
    }

    sle.set_h256(sf::PREVIOUS_TXN_ID, tx_id)?;
    sle.set_u32(sf::PREVIOUS_TXN_LGR_SEQ, ledger_seq)?;

    if !old_prev_tx.is_zero() {
        let node_type = sle
            .get_u16(&sf::LEDGER_ENTRY_TYPE)
            .ok_or(TxEngineError::MissingField("LedgerEntryType"))?;
        let node = ensure_affected_node(nodes, key, sf::MODIFIED_NODE, node_type)?;
        if !node.contains(&sf::PREVIOUS_TXN_ID) {
            node.set_h256(sf::PREVIOUS_TXN_ID, old_prev_tx)?;
            node.set_u32(sf::PREVIOUS_TXN_LGR_SEQ, old_prev_lgr)?;
        }
    }
    Ok(())
}

fn thread_tx(
    base: &OpenView,
    items: &mut BTreeMap<Hash256, OverlayAction>,
    new_mods: &mut BTreeMap<Hash256, STObject>,
    nodes: &mut AffectedNodes,
    owner: &AccountId,
    tx_id: Hash256,
    ledger_seq: u32,
) -> Result<(), TxEngineError> {
    let key = Keylet::account(owner).key;
    if let Some(sle) = new_mods.get_mut(&key) {
        return thread_item(nodes, key, sle, tx_id, ledger_seq);
    }
    if let Some(action) = items.get_mut(&key) {
        match action {
            OverlayAction::Erase { .. } => {
                warn!("Trying to thread to deleted account node {}", owner);
                return Ok(());
            }
            OverlayAction::Insert(sle) | OverlayAction::Modify { cur: sle, .. } => {
                return thread_item(nodes, key, sle, tx_id, ledger_seq);
            }
            OverlayAction::Cache(_) => {
                // Only cached; fall through to read/clone into new_mods.
            }
        }
    }
    let Some(mut sle) = base.read(&Keylet::unchecked(key))? else {
        warn!("Threading to non-existent account {}", owner);
        return Ok(());
    };
    if is_threaded_type(LedgerEntryType::AccountRoot, base.rules()) {
        thread_item(nodes, key, &mut sle, tx_id, ledger_seq)?;
    }
    new_mods.insert(key, sle);
    Ok(())
}

fn thread_owners(
    base: &OpenView,
    items: &mut BTreeMap<Hash256, OverlayAction>,
    new_mods: &mut BTreeMap<Hash256, STObject>,
    nodes: &mut AffectedNodes,
    sle: &STObject,
    tx_id: Hash256,
    ledger_seq: u32,
) -> Result<(), TxEngineError> {
    let raw_type = sle
        .get_u16(&sf::LEDGER_ENTRY_TYPE)
        .ok_or(TxEngineError::MissingField("LedgerEntryType"))?;
    let entry_type = LedgerEntryType::from_u16(raw_type).unwrap_or(LedgerEntryType::Any);
    match entry_type {
        LedgerEntryType::AccountRoot => Ok(()),
        LedgerEntryType::RippleState => {
            if let Some(STAmount::Iou { issuer, .. }) = sle.get_amount(&sf::LOW_LIMIT) {
                thread_tx(base, items, new_mods, nodes, &issuer, tx_id, ledger_seq)?;
            }
            if let Some(STAmount::Iou { issuer, .. }) = sle.get_amount(&sf::HIGH_LIMIT) {
                thread_tx(base, items, new_mods, nodes, &issuer, tx_id, ledger_seq)?;
            }
            Ok(())
        }
        _ => {
            if let Some(acct) = sle.get_account(&sf::ACCOUNT) {
                thread_tx(base, items, new_mods, nodes, &acct, tx_id, ledger_seq)?;
            }
            if let Some(dest) = sle.get_account(&sf::DESTINATION) {
                thread_tx(base, items, new_mods, nodes, &dest, tx_id, ledger_seq)?;
            }
            Ok(())
        }
    }
}

/// Builds `TransactionMetaData` over `items` (and mutates `items` + `new_mods` for `PreviousTxnID`
/// threading), matching `ApplyStateTable::apply` (`ApplyStateTable.cpp:109-273`).
pub(crate) fn build_metadata(
    base: &OpenView,
    items: &mut BTreeMap<Hash256, OverlayAction>,
    tx_id: Hash256,
    ter: TER,
    delivered_amount: Option<STAmount>,
    parent_batch_id: Option<Hash256>,
) -> Result<(TransactionMetaData, BTreeMap<Hash256, STObject>), TxEngineError> {
    let ledger_seq = base.seq();
    let rules = base.rules().clone();
    let tx_index = base.tx_count();
    let mut nodes = AffectedNodes::default();
    let mut new_mods: BTreeMap<Hash256, STObject> = BTreeMap::new();

    // Collect keys so we can mutably thread owners inside `items` safely.
    let keys: Vec<Hash256> = items.keys().copied().collect();

    for key in keys {
        let action_kind = match items.get(&key) {
            Some(OverlayAction::Cache(_)) | None => continue,
            Some(OverlayAction::Erase { .. }) => 0u8,
            Some(OverlayAction::Insert(_)) => 1u8,
            Some(OverlayAction::Modify { orig, cur }) => {
                if orig == cur {
                    continue;
                }
                2u8
            }
        };

        match action_kind {
            0 => {
                // DeletedNode
                let (orig, final_sle) = match items.get(&key) {
                    Some(OverlayAction::Erase { orig, final_sle }) => {
                        (orig.clone(), final_sle.clone())
                    }
                    _ => continue,
                };
                let node_type = orig
                    .get_u16(&sf::LEDGER_ENTRY_TYPE)
                    .ok_or(TxEngineError::MissingField("LedgerEntryType"))?;
                let inner = ensure_affected_node(&mut nodes, key, sf::DELETED_NODE, node_type)?;

                let mut prevs = STObject::new();
                for (field, val) in orig.iter() {
                    if (field_smd(field) & smd::CHANGE_ORIG) != 0
                        && final_sle.get(field) != Some(val)
                    {
                        prevs.insert(*field, val.clone())?;
                    }
                }
                if !prevs.is_empty() {
                    inner.set_object(sf::PREVIOUS_FIELDS, prevs)?;
                }

                let mut finals = STObject::new();
                for (field, val) in final_sle.iter() {
                    if (field_smd(field) & (smd::ALWAYS | smd::DELETE_FINAL)) != 0 {
                        finals.insert(*field, val.clone())?;
                    }
                }
                if !finals.is_empty() {
                    inner.set_object(sf::FINAL_FIELDS, finals)?;
                }

                thread_owners(
                    base,
                    items,
                    &mut new_mods,
                    &mut nodes,
                    &orig,
                    tx_id,
                    ledger_seq,
                )?;
            }
            1 => {
                // CreatedNode
                let mut cur = match items.get(&key) {
                    Some(OverlayAction::Insert(c)) => c.clone(),
                    _ => continue,
                };
                let raw_type = cur
                    .get_u16(&sf::LEDGER_ENTRY_TYPE)
                    .ok_or(TxEngineError::MissingField("LedgerEntryType"))?;
                let entry_type =
                    LedgerEntryType::from_u16(raw_type).unwrap_or(LedgerEntryType::Any);

                let _ = ensure_affected_node(&mut nodes, key, sf::CREATED_NODE, raw_type)?;

                thread_owners(
                    base,
                    items,
                    &mut new_mods,
                    &mut nodes,
                    &cur,
                    tx_id,
                    ledger_seq,
                )?;
                if is_threaded_type(entry_type, &rules) {
                    thread_item(&mut nodes, key, &mut cur, tx_id, ledger_seq)?;
                    if let Some(OverlayAction::Insert(slot)) = items.get_mut(&key) {
                        *slot = cur.clone();
                    }
                }

                let mut news = STObject::new();
                for (field, val) in cur.iter() {
                    if !is_stvalue_default(val)
                        && (field_smd(field) & (smd::CREATE | smd::ALWAYS)) != 0
                    {
                        news.insert(*field, val.clone())?;
                    }
                }
                if !news.is_empty() {
                    if let Some(entry) = nodes.get_mut(&key) {
                        entry.inner.set_object(sf::NEW_FIELDS, news)?;
                    }
                }
            }
            2 => {
                // ModifiedNode
                let (orig, mut cur) = match items.get(&key) {
                    Some(OverlayAction::Modify { orig, cur }) => (orig.clone(), cur.clone()),
                    _ => continue,
                };
                let raw_type = cur
                    .get_u16(&sf::LEDGER_ENTRY_TYPE)
                    .ok_or(TxEngineError::MissingField("LedgerEntryType"))?;
                let entry_type =
                    LedgerEntryType::from_u16(raw_type).unwrap_or(LedgerEntryType::Any);

                let _ = ensure_affected_node(&mut nodes, key, sf::MODIFIED_NODE, raw_type)?;
                if is_threaded_type(entry_type, &rules) {
                    thread_item(&mut nodes, key, &mut cur, tx_id, ledger_seq)?;
                    if let Some(OverlayAction::Modify { cur: slot, .. }) = items.get_mut(&key) {
                        *slot = cur.clone();
                    }
                }

                let mut prevs = STObject::new();
                let mut has_prev_change = false;
                for (field, val) in orig.iter() {
                    if (field_smd(field) & smd::CHANGE_ORIG) != 0 && cur.get(field) != Some(val) {
                        prevs.insert(*field, val.clone())?;
                        has_prev_change = true;
                    }
                }
                if !has_prev_change {
                    for (field, val) in cur.iter() {
                        if (field_smd(field) & smd::CHANGE_ORIG) != 0
                            && orig.get(field) != Some(val)
                        {
                            has_prev_change = true;
                            break;
                        }
                    }
                }
                if has_prev_change {
                    if let Some(entry) = nodes.get_mut(&key) {
                        entry.inner.set_object(sf::PREVIOUS_FIELDS, prevs)?;
                    }
                }

                let mut finals = STObject::new();
                for (field, val) in cur.iter() {
                    if (field_smd(field) & (smd::ALWAYS | smd::CHANGE_NEW)) != 0 {
                        finals.insert(*field, val.clone())?;
                    }
                }
                if !finals.is_empty() {
                    if let Some(entry) = nodes.get_mut(&key) {
                        entry.inner.set_object(sf::FINAL_FIELDS, finals)?;
                    }
                }
            }
            _ => unreachable!(),
        }
    }

    // `rippled`'s `TxMeta::getAsObject()` sorts `sfAffectedNodes` ascending by `sfLedgerIndex`.
    nodes.entries.sort_by_key(|(k, _)| *k);
    let mut affected = STArray::new();
    for (_, entry) in nodes.entries {
        affected.push(entry.wrapper_field, entry.inner)?;
    }

    let mut meta_obj = STObject::new();
    let meta_code = ter.as_meta_u8().ok_or(TxEngineError::InvalidViewOperation(
        "metadata requires applied TER (tesSUCCESS or tec*)",
    ))?;
    meta_obj.set_u8(sf::TRANSACTION_RESULT, meta_code)?;
    meta_obj.set_u32(sf::TRANSACTION_INDEX, tx_index)?;
    meta_obj.set_array(sf::AFFECTED_NODES, affected)?;

    if let Some(amt) = delivered_amount {
        meta_obj.set_amount(sf::DELIVERED_AMOUNT, amt)?;
    }
    if let Some(batch_id) = parent_batch_id {
        meta_obj.set_h256(sf::PARENT_BATCH_ID, batch_id)?;
    }

    Ok((
        TransactionMetaData {
            tx_id,
            ledger_seq,
            object: meta_obj,
        },
        new_mods,
    ))
}
