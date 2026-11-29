//! `SponsorshipTransfer.cpp`: account and object reserve sponsorship transfers.

use xrpl_codec::{sf, Issue, LedgerEntryType, SField, STObject, TransactionType};
use xrpl_crypto::AccountId;

use super::{
    effective_owner_count, sponsor_account_reserve_with_adjustment, tx_reserve_sponsor, xrp_field,
};
use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::flags::{
    ApplyFlags, LSF_ACCEPTED, LSF_HIGH_RESERVE, LSF_LOW_RESERVE, LSF_ONE_OWNER_COUNT, TF_UNIVERSAL,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::view::{ApplyView, ReadView};

pub(super) const TF_END: u32 = 0x0001_0000;
pub(super) const TF_CREATE: u32 = 0x0002_0000;
pub(super) const TF_REASSIGN: u32 = 0x0004_0000;
const TRANSFER_FLAGS: u32 = TF_END | TF_CREATE | TF_REASSIGN;

/// Type 90. Starts, reassigns, or ends reserve sponsorship for an account or ledger object.
#[derive(Debug, Clone, Copy, Default)]
pub struct SponsorshipTransfer;

/// Owner and sponsor-field selection from `SponsorHelpers.cpp`. A trust-line side must
/// actually be responsible for reserve, not just be a party to the line.
fn object_sponsor_field(key: Keylet, sle: &STObject, owner: AccountId) -> Option<SField> {
    use LedgerEntryType::*;
    let ty = sle
        .get_u16(&sf::LEDGER_ENTRY_TYPE)
        .and_then(LedgerEntryType::from_u16)?;
    let owner_field = match ty {
        Check | Escrow | PayChannel | MPToken | Delegate | DepositPreauth => sf::ACCOUNT,
        MPTokenIssuance => sf::ISSUER,
        Credential if sle.is_flag(LSF_ACCEPTED) => sf::SUBJECT,
        Credential => sf::ISSUER,
        TransactionProposal => sf::OWNER,
        SignerList => return (Keylet::signers(&owner).key == key.key).then_some(sf::SPONSOR),
        RippleState => {
            for (flag, limit, sponsor) in [
                (LSF_HIGH_RESERVE, sf::HIGH_LIMIT, sf::HIGH_SPONSOR),
                (LSF_LOW_RESERVE, sf::LOW_LIMIT, sf::LOW_SPONSOR),
            ] {
                if sle.is_flag(flag)
                    && matches!(sle.get_amount(&limit).map(|amt| amt.issue()), Some(Issue::Iou { issuer, .. }) if issuer == owner)
                {
                    return Some(sponsor);
                }
            }
            return None;
        }
        _ => return None,
    };
    (sle.get_account(&owner_field) == Some(owner)).then_some(sf::SPONSOR)
}

fn object_owner_count(sle: &STObject) -> i32 {
    match sle
        .get_u16(&sf::LEDGER_ENTRY_TYPE)
        .and_then(LedgerEntryType::from_u16)
    {
        Some(LedgerEntryType::SignerList) if !sle.is_flag(LSF_ONE_OWNER_COUNT) => {
            2 + sle
                .get_array(&sf::SIGNER_ENTRIES)
                .map_or(0, |entries| entries.len() as i32)
        }
        Some(LedgerEntryType::TransactionProposal) => {
            if sle
                .get_object(&sf::PROPOSED_TRANSACTION)
                .and_then(|tx| tx.get_u16(&sf::TRANSACTION_TYPE))
                == Some(TransactionType::Batch.as_u16())
            {
                10
            } else {
                5
            }
        }
        Some(LedgerEntryType::Escrow) => sle
            .get_vl(&sf::BYTECODE)
            .map_or(1, |code| code.len().div_ceil(500).max(1) as i32),
        _ => 1,
    }
}

fn change_count(sle: &mut STObject, field: SField, delta: i32) -> Result<bool, TxEngineError> {
    let Some(next) = sle.get_u32(&field).unwrap_or(0).checked_add_signed(delta) else {
        return Ok(false);
    };
    if next == 0 {
        sle.remove(&field);
    } else {
        sle.set_u32(field, next)?;
    }
    Ok(true)
}

struct TransferTarget {
    owner: AccountId,
    key: Keylet,
    sponsor_field: SField,
    sle: STObject,
}

fn read_target(
    view: &dyn ReadView,
    tx: &STObject,
    account: AccountId,
) -> Result<Result<TransferTarget, TER>, TxEngineError> {
    let sponsee = tx.get_account(&sf::SPONSEE);
    let owner = sponsee.unwrap_or(account);
    let account_key = Keylet::account(&owner);
    let Some(account_sle) = view.read(&account_key)? else {
        return Ok(Err(if sponsee.is_some() {
            TER::TerNoAccount
        } else {
            TER::TecInternal
        }));
    };
    let (key, sle, sponsor_field) = if let Some(id) = tx.get_h256(&sf::OBJECT_ID) {
        let key = Keylet::unchecked(id);
        let Some(sle) = view.read(&key)? else {
            return Ok(Err(TER::TecNoEntry));
        };
        let Some(field) = object_sponsor_field(key, &sle, owner) else {
            return Ok(Err(TER::TecNoPermission));
        };
        (key, sle, field)
    } else {
        (account_key, account_sle, sf::SPONSOR)
    };
    Ok(Ok(TransferTarget {
        owner,
        key,
        sponsor_field,
        sle,
    }))
}

impl Transactor for SponsorshipTransfer {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.rules.enabled(&feature_ids::SPONSOR) {
            TER::TesSuccess
        } else {
            TER::TemDisabled
        }
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        !(TF_UNIVERSAL | TRANSFER_FLAGS)
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        let mode = tx.flags() & TRANSFER_FLAGS;
        if mode.count_ones() != 1 {
            return TER::TemInvalidFlag;
        }
        if mode == TF_END {
            if tx.contains(&sf::SPONSOR) {
                return TER::TemMalformed;
            }
            if tx.contains(&sf::SPONSOR_FLAGS) {
                return TER::TemInvalidFlag;
            }
            if tx.contains(&sf::SPONSEE)
                && tx.get_account(&sf::SPONSEE) == tx.get_account(&sf::ACCOUNT)
            {
                return TER::TemMalformed;
            }
        } else {
            if !tx.contains(&sf::SPONSOR) {
                return TER::TemMalformed;
            }
            if tx_reserve_sponsor(tx).is_none() {
                return TER::TemInvalidFlag;
            }
            if tx.contains(&sf::SPONSEE)
                || (!tx.contains(&sf::OBJECT_ID)
                    && !tx.contains(&sf::SPONSOR_SIGNATURE)
                    && !ctx.flags.contains(ApplyFlags::PROPOSAL))
            {
                return TER::TemMalformed;
            }
        }
        if ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_5_0)
            && tx.get_h256(&sf::OBJECT_ID).is_some_and(|id| id.is_zero())
        {
            return TER::TemMalformed;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TecInternal;
        };
        let target = match read_target(ctx.view, ctx.tx, account) {
            Ok(Ok(target)) => target,
            Ok(Err(ter)) => return ter,
            Err(_) => return TER::TefInternal,
        };
        let old = target.sle.get_account(&target.sponsor_field);
        let new = tx_reserve_sponsor(ctx.tx);
        let allowed = match ctx.tx.flags() & TRANSFER_FLAGS {
            TF_CREATE => new.is_some() && old.is_none(),
            TF_REASSIGN => new.is_some() && old.is_some() && new != old,
            TF_END => {
                new.is_none() && old.is_some() && (account == target.owner || old == Some(account))
            }
            _ => false,
        };
        if allowed {
            TER::TesSuccess
        } else {
            TER::TecNoPermission
        }
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return Ok(TER::TefInternal);
        };
        let Ok(TransferTarget {
            owner,
            key,
            sponsor_field,
            mut sle,
        }) = read_target(ctx.view, ctx.tx, account)?
        else {
            return Ok(TER::TefInternal);
        };
        let owner_key = Keylet::account(&owner);
        let is_object = ctx.tx.contains(&sf::OBJECT_ID);
        let (owner_delta, account_delta, sponsoring_field) = if is_object {
            (object_owner_count(&sle), 0, sf::SPONSORING_OWNER_COUNT)
        } else {
            (0, 1, sf::SPONSORING_ACCOUNT_COUNT)
        };
        let delta = owner_delta + account_delta;
        let old = sle.get_account(&sponsor_field);
        let new = tx_reserve_sponsor(ctx.tx);
        if let Some(new) = new {
            let new_key = Keylet::account(&new);
            let Some(mut sponsor) = ctx.view.peek(&new_key)? else {
                return Ok(TER::TefInternal);
            };
            let budget_key = Keylet::sponsorship(&new, &owner);
            let budget = ctx.view.peek(&budget_key)?;
            if budget.is_none() && !ctx.tx.contains(&sf::SPONSOR_SIGNATURE) {
                return Ok(TER::TecInternal);
            }
            let reserve = sponsor_account_reserve_with_adjustment(
                ctx.view,
                &sponsor,
                owner_delta,
                account_delta,
            );
            if budget.as_ref().is_some_and(|b| {
                b.get_u32(&sf::REMAINING_OWNER_COUNT).unwrap_or(0) < owner_delta as u32
            }) || i128::from(xrp_field(&sponsor, &sf::BALANCE).unwrap_or(0))
                < i128::from(reserve)
            {
                return Ok(TER::TecInsufficientReserve);
            }
            let before = effective_owner_count(&sponsor);
            if !change_count(&mut sponsor, sponsoring_field, delta)? {
                return Ok(TER::TecInternal);
            }
            let after = effective_owner_count(&sponsor);
            ctx.view.update(new_key.key, sponsor)?;
            if is_object {
                ctx.view.adjust_owner_count_hook(&new, before, after);
            }
            if let Some(mut budget) = budget.filter(|_| is_object) {
                if !change_count(&mut budget, sf::REMAINING_OWNER_COUNT, -owner_delta)? {
                    return Ok(TER::TefInternal);
                }
                ctx.view.update(budget_key.key, budget)?;
            }
            sle.set_account(sponsor_field, new)?;
        } else {
            if !is_object || ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0) {
                let Some(owner_sle) = ctx.view.read(&owner_key)? else {
                    return Ok(TER::TefInternal);
                };
                let balance = if owner == account {
                    i128::from(ctx.pre_fee_balance)
                } else {
                    i128::from(xrp_field(&owner_sle, &sf::BALANCE).unwrap_or(0))
                };
                let reserve = sponsor_account_reserve_with_adjustment(
                    ctx.view,
                    &owner_sle,
                    owner_delta,
                    account_delta,
                );
                if balance < i128::from(reserve) {
                    return Ok(TER::TecInsufficientReserve);
                }
            }
            sle.remove(&sponsor_field);
        }

        if let Some(old) = old {
            let old_key = Keylet::account(&old);
            let Some(mut sponsor) = ctx.view.peek(&old_key)? else {
                return Ok(TER::TefInternal);
            };
            let before = effective_owner_count(&sponsor);
            if !change_count(&mut sponsor, sponsoring_field, -delta)? {
                return Ok(TER::TecInternal);
            }
            let after = effective_owner_count(&sponsor);
            ctx.view.update(old_key.key, sponsor)?;
            if is_object {
                ctx.view.adjust_owner_count_hook(&old, before, after);
            }
        }
        if is_object && (old.is_none() || new.is_none()) {
            let Some(mut owner_sle) = ctx.view.peek(&owner_key)? else {
                return Ok(TER::TefInternal);
            };
            let owner_change = if old.is_none() {
                owner_delta
            } else {
                -owner_delta
            };
            let before = effective_owner_count(&owner_sle);
            if !change_count(&mut owner_sle, sf::SPONSORED_OWNER_COUNT, owner_change)? {
                return Ok(TER::TecInternal);
            }
            let after = effective_owner_count(&owner_sle);
            ctx.view.update(owner_key.key, owner_sle)?;
            ctx.view.adjust_owner_count_hook(&owner, before, after);
        }
        ctx.view.update(key.key, sle)?;
        Ok(TER::TesSuccess)
    }
}
