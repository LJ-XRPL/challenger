//! `Clawback` (`ttCLAWBACK = 30`) transactor implementation (IOU and MPT).
//!
//! Matches `rippled`'s `Clawback.h/.cpp`.

use xrpl_codec::{sf, Issue, STAmount, K_MAX_MP_TOKEN_AMOUNT};

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::flags::{LSF_ALLOW_TRUST_LINE_CLAWBACK, LSF_MPT_CAN_CLAWBACK, LSF_NO_FREEZE};
use crate::helpers::{
    account_holds, account_holds_mpt, direct_send_no_fee, is_pseudo_account, read_account,
    FreezeHandling, SpendableHandling,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::view::PaymentSandbox;

/// `Clawback` (`ttCLAWBACK = 30`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct Clawback;

impl Transactor for Clawback {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::CLAWBACK) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(issuer) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(claw_amount) = ctx.tx.get_amount(&sf::AMOUNT) else {
            return TER::TemBadAmount;
        };

        match claw_amount.issue() {
            Issue::Xrp => {
                if ctx.tx.contains(&sf::HOLDER) {
                    return TER::TemMalformed;
                }
                TER::TemBadAmount
            }
            Issue::Iou { issuer: holder, .. } => {
                if ctx.tx.contains(&sf::HOLDER) {
                    return TER::TemMalformed;
                }
                if issuer == holder || claw_amount.is_zero() || claw_amount.is_negative() {
                    return TER::TemBadAmount;
                }
                TER::TesSuccess
            }
            Issue::Mpt { .. } => {
                if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V1) {
                    return TER::TemDisabled;
                }
                let Some(holder) = ctx.tx.get_account(&sf::HOLDER) else {
                    return TER::TemMalformed;
                };
                if issuer == holder {
                    return TER::TemMalformed;
                }
                if claw_amount.mantissa() > K_MAX_MP_TOKEN_AMOUNT
                    || claw_amount.is_zero()
                    || claw_amount.is_negative()
                {
                    return TER::TemBadAmount;
                }
                TER::TesSuccess
            }
        }
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(issuer) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(claw_amount) = ctx.tx.get_amount(&sf::AMOUNT) else {
            return TER::TemBadAmount;
        };

        let holder = match claw_amount.issue() {
            Issue::Iou { issuer: h, .. } => h,
            Issue::Mpt { .. } => {
                let Some(h) = ctx.tx.get_account(&sf::HOLDER) else {
                    return TER::TemMalformed;
                };
                h
            }
            Issue::Xrp => return TER::TemBadAmount,
        };

        let Ok(Some(sle_issuer)) = read_account(ctx.view, &issuer) else {
            return TER::TerNoAccount;
        };
        let Ok(Some(sle_holder)) = read_account(ctx.view, &holder) else {
            return TER::TerNoAccount;
        };

        if ctx.view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT)
            && is_pseudo_account(&sle_holder)
        {
            return TER::TecPseudoAccount;
        }
        if sle_holder.contains(&sf::AMMID) {
            return TER::TecAmmAccount;
        }

        match claw_amount.issue() {
            Issue::Iou { currency, .. } => {
                if !sle_issuer.is_flag(LSF_ALLOW_TRUST_LINE_CLAWBACK)
                    || sle_issuer.is_flag(LSF_NO_FREEZE)
                {
                    return TER::TecNoPermission;
                }
                let Ok(Some(sle_rs)) = ctx
                    .view
                    .read(&Keylet::ripple_state(&holder, &issuer, &currency))
                else {
                    return TER::TecNoLine;
                };
                let Some(balance) = sle_rs.get_amount(&sf::BALANCE) else {
                    return TER::TecInternal;
                };
                if !balance.is_zero() && !balance.is_negative() && issuer < holder {
                    return TER::TecNoPermission;
                }
                if balance.is_negative() && issuer > holder {
                    return TER::TecNoPermission;
                }

                let psb = PaymentSandbox::from_read_view(ctx.view, ctx.flags);
                let Ok(holds) = account_holds(
                    &psb,
                    &holder,
                    &currency,
                    &issuer,
                    FreezeHandling::IgnoreFreeze,
                    SpendableHandling::OnlyBalance,
                ) else {
                    return TER::TefInternal;
                };
                if holds.is_zero() || holds.is_negative() {
                    return TER::TecInsufficientFunds;
                }
                TER::TesSuccess
            }
            Issue::Mpt { mpt_id } => {
                let issuance_key = Keylet::mptoken_issuance(&mpt_id);
                let Ok(Some(sle_issuance)) = ctx.view.read(&issuance_key) else {
                    return TER::TecObjectNotFound;
                };
                if !sle_issuance.is_flag(LSF_MPT_CAN_CLAWBACK) {
                    return TER::TecNoPermission;
                }
                if sle_issuance.get_account(&sf::ISSUER) != Some(issuer) {
                    return TER::TecNoPermission;
                }
                match ctx
                    .view
                    .exists(&Keylet::mptoken(&issuance_key.key, &holder))
                {
                    Ok(true) => {}
                    Ok(false) => return TER::TecObjectNotFound,
                    Err(_) => return TER::TefInternal,
                }
                let Ok(holds) = account_holds_mpt(
                    ctx.view,
                    &holder,
                    &mpt_id,
                    FreezeHandling::IgnoreFreeze,
                    false,
                    SpendableHandling::OnlyBalance,
                ) else {
                    return TER::TefInternal;
                };
                if holds.is_zero() || holds.is_negative() {
                    return TER::TecInsufficientFunds;
                }
                TER::TesSuccess
            }
            Issue::Xrp => TER::TemBadAmount,
        }
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let issuer = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let claw_amount = ctx
            .tx
            .get_amount(&sf::AMOUNT)
            .ok_or(TxEngineError::MissingField("Amount"))?;

        match claw_amount {
            STAmount::Iou {
                value,
                currency,
                issuer: holder,
            } => {
                if holder == issuer {
                    return Ok(TER::TecInternal);
                }
                let normalized_claw = STAmount::Iou {
                    value,
                    currency,
                    issuer,
                };
                let spendable = account_holds(
                    ctx.view,
                    &holder,
                    &currency,
                    &issuer,
                    FreezeHandling::IgnoreFreeze,
                    SpendableHandling::OnlyBalance,
                )?;
                let to_claw = if spendable < normalized_claw {
                    spendable
                } else {
                    normalized_claw
                };
                direct_send_no_fee(ctx.view, &holder, &issuer, &to_claw)
            }
            STAmount::Mpt { mpt_id, .. } => {
                let holder = ctx
                    .tx
                    .get_account(&sf::HOLDER)
                    .ok_or(TxEngineError::MissingField("Holder"))?;
                let spendable = account_holds_mpt(
                    ctx.view,
                    &holder,
                    &mpt_id,
                    FreezeHandling::IgnoreFreeze,
                    false,
                    SpendableHandling::OnlyBalance,
                )?;
                let to_claw = if spendable < claw_amount {
                    spendable
                } else {
                    claw_amount
                };
                direct_send_no_fee(ctx.view, &holder, &issuer, &to_claw)
            }
            STAmount::Xrp { .. } => Ok(TER::TecInternal),
        }
    }
}
