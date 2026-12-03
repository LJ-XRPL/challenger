//! System pseudo-transaction transactor (`Change` — `EnableAmendment`).
//!
//! Matches `rippled/src/libxrpl/tx/transactors/system/Change.cpp`.

use xrpl_codec::{sf, STAmount, STArray, STObject, STValue, TransactionType};
use xrpl_crypto::{AccountId, Hash256};

use crate::amendments::{build_amendments_sle, read_enabled_amendments, read_majorities};
use crate::error::TxEngineError;
use crate::flags::{TF_GOT_MAJORITY, TF_LOST_MAJORITY, TF_UNIVERSAL};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::view::{ApplyView, ReadView};

/// Disallowed flag mask for `EnableAmendment` (`tfEnableAmendmentMask`).
pub const TF_ENABLE_AMENDMENT_MASK: u32 = !(TF_UNIVERSAL | TF_GOT_MAJORITY | TF_LOST_MAJORITY);

/// Returns `true` if `tx` is an XRPL system pseudo-transaction
/// (`EnableAmendment`, `SetFee`, or `UNLModify`), matching `STTx::isPseudoTx`.
#[must_use]
pub fn is_pseudo_tx(tx: &STObject) -> bool {
    matches!(
        tx.get_u16(&sf::TRANSACTION_TYPE)
            .and_then(TransactionType::from_u16),
        Some(
            TransactionType::EnableAmendment | TransactionType::SetFee | TransactionType::UNLModify
        )
    )
}

/// Builds a canonical `EnableAmendment` pseudo-transaction (`AmendmentTable.h:178-185`).
pub fn build_enable_amendment_pseudo_tx(
    amendment: Hash256,
    ledger_seq: u32,
    flags: u32,
) -> Result<STObject, TxEngineError> {
    let mut tx = STObject::new();
    tx.set_u16(
        sf::TRANSACTION_TYPE,
        TransactionType::EnableAmendment.as_u16(),
    )?;
    tx.set_account(sf::ACCOUNT, AccountId::ZERO)?;
    tx.set_amount(sf::FEE, STAmount::xrp(0)?)?;
    tx.set_u32(sf::SEQUENCE, 0)?;
    tx.set_u32(sf::LEDGER_SEQUENCE, ledger_seq)?;
    tx.set_h256(sf::AMENDMENT, amendment)?;
    if flags != 0 {
        tx.set_u32(sf::FLAGS, flags)?;
    }
    Ok(tx)
}

/// System `Change` transactor implementing `EnableAmendment` (`ttAMENDMENT`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Change;

impl Transactor for Change {
    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_ENABLE_AMENDMENT_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        match ctx.tx.get(&sf::ACCOUNT) {
            Some(STValue::Account(None)) => {}
            Some(STValue::Account(Some(a))) if a.is_zero() => {}
            _ => return TER::TemBadSrcAccount,
        }

        match ctx.tx.get_amount(&sf::FEE) {
            Some(STAmount::Xrp {
                drops: 0,
                negative: false,
            }) => {}
            _ => return TER::TemBadFee,
        }

        if !ctx
            .tx
            .get_vl(&sf::SIGNING_PUB_KEY)
            .unwrap_or(&[])
            .is_empty()
            || !ctx.tx.get_vl(&sf::TXN_SIGNATURE).unwrap_or(&[]).is_empty()
            || ctx.tx.contains(&sf::SIGNERS)
        {
            return TER::TemBadSignature;
        }

        if ctx.tx.get_u32(&sf::SEQUENCE).unwrap_or(0) != 0
            || ctx.tx.contains(&sf::PREVIOUS_TXN_ID)
            || ctx.tx.contains(&sf::TICKET_SEQUENCE)
        {
            return TER::TemBadSequence;
        }

        if ctx.tx.get_h256(&sf::AMENDMENT).is_none() {
            return TER::TemMalformed;
        }

        if ctx.tx.is_flag(TF_GOT_MAJORITY) && ctx.tx.is_flag(TF_LOST_MAJORITY) {
            return TER::TemInvalidFlag;
        }

        TER::TesSuccess
    }

    fn calculate_base_fee(&self, _ctx: &PreclaimContext<'_>) -> u64 {
        0
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        // Pseudo-transactions are never accepted against an open ledger.
        if ctx.view.is_open() {
            return TER::TemInvalid;
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let amendment = ctx
            .tx
            .get_h256(&sf::AMENDMENT)
            .ok_or(TxEngineError::MissingField("Amendment"))?;

        let got_majority = ctx.tx.is_flag(TF_GOT_MAJORITY);
        let lost_majority = ctx.tx.is_flag(TF_LOST_MAJORITY);
        if got_majority && lost_majority {
            return Ok(TER::TemInvalidFlag);
        }

        let amend_k = Keylet::amendments();
        let sle_opt = ctx.view.peek(&amend_k)?;

        let mut enabled_vec = sle_opt
            .as_ref()
            .map(read_enabled_amendments)
            .unwrap_or_default();
        if enabled_vec.contains(&amendment) {
            return Ok(TER::TefAlready);
        }

        let old_majorities = sle_opt.as_ref().map(read_majorities).unwrap_or_default();
        let mut new_majorities = Vec::with_capacity(old_majorities.len());
        let mut found = false;
        for (id, ct) in old_majorities {
            if id == amendment {
                if got_majority {
                    return Ok(TER::TefAlready);
                }
                found = true;
            } else {
                new_majorities.push((id, ct));
            }
        }
        if !found && lost_majority {
            return Ok(TER::TefAlready);
        }

        if got_majority {
            new_majorities.push((amendment, ctx.view.parent_close_time()));
        } else if !lost_majority {
            enabled_vec.push(amendment);
        }

        if let Some(mut sle) = sle_opt {
            if enabled_vec.is_empty() {
                sle.remove(&sf::AMENDMENTS);
            } else {
                sle.set_vector256(sf::AMENDMENTS, enabled_vec)?;
            }
            if new_majorities.is_empty() {
                sle.remove(&sf::MAJORITIES);
            } else {
                let mut arr = STArray::new();
                for (id, ct) in new_majorities {
                    let mut m = STObject::new();
                    m.set_h256(sf::AMENDMENT, id)?;
                    m.set_u32(sf::CLOSE_TIME, ct)?;
                    arr.push(sf::MAJORITY, m)?;
                }
                sle.set_array(sf::MAJORITIES, arr)?;
            }
            ctx.view.update(amend_k.key, sle)?;
        } else {
            let new_sle = build_amendments_sle(&enabled_vec, &new_majorities)?;
            ctx.view.insert(amend_k.key, new_sle)?;
        }
        Ok(TER::TesSuccess)
    }
}
