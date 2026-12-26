//! Sponsor transactors. `SponsorshipSet` and `SponsorshipTransfer` are both wired.
//! Transfer still misses the AMM pool-line sponsor release; that is the next iteration.
//!
//! `SponsorshipSet` is not on rippled's reserve-sponsorship allow-list
//! (`isReserveSponsorAllowed`), so `getTxReserveSponsor` is always null by the
//! time `doApply` runs: the reserve check and owner-count change apply to the
//! sponsor account itself.

use xrpl_codec::{sf, LedgerEntryType, STAmount, STObject};
use xrpl_crypto::{AccountId, Hash256};

use crate::amendments::feature_ids;
use crate::directory::{adjust_owner_count, owner_dir_add, owner_dir_remove};
use crate::error::TxEngineError;
use crate::flags::{TF_UNIVERSAL, TF_UNIVERSAL_MASK};
use crate::helpers::is_pseudo_account;
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{
    ApplyContext, PreclaimContext, PreflightContext, Transactor, SPF_SPONSOR_RESERVE,
};
use crate::view::{ApplyView, ReadView};

mod transfer;
pub use transfer::SponsorshipTransfer;

/// `tfSponsorshipSetRequireSignForFee`.
pub const TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_FEE: u32 = 0x0001_0000;
/// `tfSponsorshipClearRequireSignForFee`.
pub const TF_SPONSORSHIP_CLEAR_REQUIRE_SIGN_FOR_FEE: u32 = 0x0002_0000;
/// `tfSponsorshipSetRequireSignForReserve`.
pub const TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_RESERVE: u32 = 0x0004_0000;
/// `tfSponsorshipClearRequireSignForReserve`.
pub const TF_SPONSORSHIP_CLEAR_REQUIRE_SIGN_FOR_RESERVE: u32 = 0x0008_0000;
/// `tfDeleteObject`.
pub const TF_DELETE_OBJECT: u32 = 0x0010_0000;
/// `tfSponsorshipSetMask`.
pub const TF_SPONSORSHIP_SET_MASK: u32 = !(TF_UNIVERSAL
    | TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_FEE
    | TF_SPONSORSHIP_CLEAR_REQUIRE_SIGN_FOR_FEE
    | TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_RESERVE
    | TF_SPONSORSHIP_CLEAR_REQUIRE_SIGN_FOR_RESERVE
    | TF_DELETE_OBJECT);

/// `lsfSponsorshipRequireSignForFee`.
pub const LSF_SPONSORSHIP_REQUIRE_SIGN_FOR_FEE: u32 = 0x0001_0000;
/// `lsfSponsorshipRequireSignForReserve`.
pub const LSF_SPONSORSHIP_REQUIRE_SIGN_FOR_RESERVE: u32 = 0x0002_0000;

/// Signed drops of an XRP amount, `None` for IOU/MPT.
fn xrp_drops(amt: &STAmount) -> Option<i64> {
    match amt {
        STAmount::Xrp { drops, negative } => {
            let d = i64::try_from(*drops).ok()?;
            Some(if *negative { -d } else { d })
        }
        _ => None,
    }
}

/// Signed drops of an XRP field on `obj`, `None` when absent or not XRP.
fn xrp_field(obj: &STObject, field: &xrpl_codec::SField) -> Option<i64> {
    obj.get_amount(field).as_ref().and_then(xrp_drops)
}

/// `totalRemainingOwnerCount`: current `RemainingOwnerCount` (0 when the SLE or field is
/// absent) plus the delta, in signed 64-bit arithmetic.
fn total_remaining_owner_count(sponsorship: Option<&STObject>, delta: Option<i32>) -> i64 {
    let current = sponsorship
        .and_then(|s| s.get_u32(&sf::REMAINING_OWNER_COUNT))
        .unwrap_or(0);
    i64::from(current) + i64::from(delta.unwrap_or(0))
}

/// `hasSponsorshipBudget`.
fn has_sponsorship_budget(
    sponsorship: Option<&STObject>,
    fee_delta: Option<i64>,
    count_delta: Option<i32>,
) -> bool {
    if sponsorship.is_none() {
        if fee_delta.is_some_and(|d| d <= 0) {
            return false;
        }
        if count_delta.is_some_and(|d| d <= 0) {
            return false;
        }
    }
    let current_fee = sponsorship
        .and_then(|s| xrp_field(s, &sf::FEE_AMOUNT))
        .unwrap_or(0);
    let new_fee = current_fee + fee_delta.unwrap_or(0);
    let new_count = total_remaining_owner_count(sponsorship, count_delta);
    new_fee > 0 || new_count > 0
}

/// `accountReserve` with `featureSponsor` enabled (`AccountRootHelpers.cpp`): the owner count
/// is `OwnerCount + delta - SponsoredOwnerCount + SponsoringOwnerCount` and the account count
/// is `(sponsored ? 0 : 1) + SponsoringAccountCount`.
pub(crate) fn sponsor_account_reserve(
    view: &dyn ReadView,
    sle: &STObject,
    owner_delta: i32,
) -> u64 {
    sponsor_account_reserve_with_adjustment(view, sle, owner_delta, 0)
}

fn sponsor_account_reserve_with_adjustment(
    view: &dyn ReadView,
    sle: &STObject,
    owner_delta: i32,
    account_delta: i32,
) -> u64 {
    let owner = i64::from(sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0));
    let delta = (i64::from(owner_delta) + owner_sponsorship_delta(sle))
        .clamp(i64::from(i32::MIN), i64::from(i32::MAX));
    let owner_count = (owner + delta).clamp(0, i64::from(u32::MAX)) as u32;
    view.fees()
        .account_reserve(owner_count, reserve_account_count(sle, account_delta))
}

fn owner_sponsorship_delta(sle: &STObject) -> i64 {
    i64::from(sle.get_u32(&sf::SPONSORING_OWNER_COUNT).unwrap_or(0))
        - i64::from(sle.get_u32(&sf::SPONSORED_OWNER_COUNT).unwrap_or(0))
}

/// Effective owner count for rippled's `OwnerCounts` sandbox hook.
pub(crate) fn effective_owner_count(sle: &STObject) -> u32 {
    let owner = i64::from(sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0));
    (owner + owner_sponsorship_delta(sle)).clamp(0, i64::from(u32::MAX)) as u32
}

pub(crate) fn reserve_account_count(sle: &STObject, delta: i32) -> u32 {
    let self_count = i64::from(!sle.contains(&sf::SPONSOR));
    let sponsoring = i64::from(sle.get_u32(&sf::SPONSORING_ACCOUNT_COUNT).unwrap_or(0));
    (self_count + sponsoring + i64::from(delta)).clamp(0, i64::from(u32::MAX)) as u32
}

/// The transaction sponsor pays reserve only when `spfSponsorReserve` is set.
pub(super) fn tx_reserve_sponsor(tx: &STObject) -> Option<AccountId> {
    if tx.get_u32(&sf::SPONSOR_FLAGS).unwrap_or(0) & SPF_SPONSOR_RESERVE != 0 {
        tx.get_account(&sf::SPONSOR)
    } else {
        None
    }
}

/// The transaction's reserve sponsor covers only the submitting account's own objects.
pub(crate) fn effective_tx_reserve_sponsor(tx: &STObject, owner: &STObject) -> Option<AccountId> {
    if tx.get_account(&sf::ACCOUNT) == owner.get_account(&sf::ACCOUNT) && !is_pseudo_account(owner)
    {
        tx_reserve_sponsor(tx)
    } else {
        None
    }
}

/// `checkReserve` for a new one-increment object. Even a cosigned transaction
/// must have room in the agreement if one exists.
pub(crate) fn check_new_object_reserve(
    ctx: &ApplyContext<'_, '_>,
    owner: &STObject,
    sponsor: Option<&AccountId>,
) -> Result<TER, TxEngineError> {
    check_new_object_reserve_with_delta(ctx, owner, sponsor, 1)
}

/// `checkReserve` for an object that takes multiple reserve increments.
pub(crate) fn check_new_object_reserve_with_delta(
    ctx: &ApplyContext<'_, '_>,
    owner: &STObject,
    sponsor: Option<&AccountId>,
    owner_delta: i32,
) -> Result<TER, TxEngineError> {
    check_new_object_reserve_in_view(
        ctx.view,
        ctx.tx,
        ctx.pre_fee_balance,
        owner,
        sponsor,
        owner_delta,
    )
}

/// `checkReserve` evaluated against an arbitrary [`ReadView`] (e.g. a [`PaymentSandbox`]).
pub(crate) fn check_new_object_reserve_in_view(
    view: &dyn ReadView,
    tx: &STObject,
    pre_fee_balance: u64,
    owner: &STObject,
    sponsor: Option<&AccountId>,
    owner_delta: i32,
) -> Result<TER, TxEngineError> {
    use crate::helpers::account_reserve_read;

    let enough = if let Some(sponsor) = sponsor {
        let Some(sponsor_sle) = view.read(&Keylet::account(sponsor))? else {
            return Ok(TER::TecInternal);
        };
        let account = owner
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        match view.read(&Keylet::sponsorship(sponsor, &account))? {
            Some(agreement)
                if i64::from(agreement.get_u32(&sf::REMAINING_OWNER_COUNT).unwrap_or(0))
                    < i64::from(owner_delta) =>
            {
                return Ok(TER::TecInsufficientReserve);
            }
            None if !tx.contains(&sf::SPONSOR_SIGNATURE) => return Ok(TER::TecInternal),
            _ => {}
        }
        i128::from(xrp_field(&sponsor_sle, &sf::BALANCE).unwrap_or(0))
            >= i128::from(sponsor_account_reserve(view, &sponsor_sle, owner_delta))
    } else {
        pre_fee_balance >= account_reserve_read(view, owner, owner_delta)
    };
    Ok(if enough {
        TER::TesSuccess
    } else {
        TER::TecInsufficientReserve
    })
}

/// Adjusts a `SoeDefault` `u32` counter by `delta` (`confineOwnerCount`), removing the field
/// at zero.
fn adjust_default_u32(
    sle: &mut STObject,
    field: xrpl_codec::SField,
    delta: i32,
) -> Result<(), TxEngineError> {
    let cur = i64::from(sle.get_u32(&field).unwrap_or(0));
    let next = (cur + i64::from(delta)).clamp(0, i64::from(u32::MAX)) as u32;
    if next == 0 {
        sle.remove(&field);
    } else {
        sle.set_u32(field, next)?;
    }
    Ok(())
}

/// `adjustOwnerCountSigned` with `featureSponsor` enabled. With a reserve sponsor the
/// account's `SponsoredOwnerCount` and the sponsor's `SponsoringOwnerCount` move with the
/// owner count, and a positive delta draws down `Sponsorship(sponsor, account)`'s
/// `RemainingOwnerCount`.
pub(crate) fn adjust_owner_count_sponsored(
    view: &mut dyn ApplyView,
    account: &AccountId,
    sponsor: Option<&AccountId>,
    delta: i32,
) -> Result<(), TxEngineError> {
    let Some(sponsor) = sponsor else {
        adjust_owner_count(view, account, delta)?;
        return Ok(());
    };
    let acct_k = Keylet::account(account);
    let mut acct_sle = view
        .peek(&acct_k)?
        .ok_or(TxEngineError::MissingField("AccountRoot"))?;
    let before = effective_owner_count(&acct_sle);
    adjust_default_u32(&mut acct_sle, sf::SPONSORED_OWNER_COUNT, delta)?;
    let owner_count = acct_sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0);
    acct_sle.set_u32(sf::OWNER_COUNT, owner_count.saturating_add_signed(delta))?;
    let after = effective_owner_count(&acct_sle);
    view.update(acct_k.key, acct_sle)?;
    view.adjust_owner_count_hook(account, before, after);

    let sponsor_k = Keylet::account(sponsor);
    let mut sponsor_sle = view
        .peek(&sponsor_k)?
        .ok_or(TxEngineError::MissingField("AccountRoot"))?;
    let before = effective_owner_count(&sponsor_sle);
    adjust_default_u32(&mut sponsor_sle, sf::SPONSORING_OWNER_COUNT, delta)?;
    let after = effective_owner_count(&sponsor_sle);
    view.update(sponsor_k.key, sponsor_sle)?;
    view.adjust_owner_count_hook(sponsor, before, after);

    // Removing an object does not restore spent budget.
    if delta > 0 {
        let sp_k = Keylet::sponsorship(sponsor, account);
        if let Some(mut sp) = view.peek(&sp_k)? {
            adjust_default_u32(&mut sp, sf::REMAINING_OWNER_COUNT, -delta)?;
            view.update(sp_k.key, sp)?;
        }
    }
    Ok(())
}

pub(crate) fn object_reserve_sponsor(
    view: &dyn ReadView,
    object: &STObject,
) -> Result<Option<AccountId>, TxEngineError> {
    match object.get_account(&sf::SPONSOR) {
        Some(s) if view.exists(&Keylet::account(&s))? => Ok(Some(s)),
        _ => Ok(None),
    }
}

/// `decreaseOwnerCountForObject`: release the sponsor stored on the object,
/// not the sponsor (if any) of the transaction deleting it.
pub(crate) fn decrease_owner_count_for_object(
    view: &mut dyn ApplyView,
    account: &AccountId,
    object: &STObject,
    count: i32,
) -> Result<(), TxEngineError> {
    let sponsor = object_reserve_sponsor(view, object)?;
    adjust_owner_count_sponsored(view, account, sponsor.as_ref(), -count)
}

/// Releases a trust-line side reserve. The sponsor lives on `LowSponsor` or
/// `HighSponsor`, not `Sponsor`. No sponsor is the same owner-count change as before.
pub(crate) fn release_side_sponsor(
    view: &mut dyn ApplyView,
    account: &AccountId,
    object: &STObject,
    sponsor_field: &xrpl_codec::SField,
) -> Result<(), TxEngineError> {
    let sponsor = match object.get_account(sponsor_field) {
        Some(s) if view.exists(&Keylet::account(&s))? => Some(s),
        _ => None,
    };
    adjust_owner_count_sponsored(view, account, sponsor.as_ref(), -1)
}

/// Resolves `(sponsor, sponsee)` from `CounterpartySponsor` / `Sponsee`, defaulting to `Account`.
fn sponsor_and_sponsee(tx: &STObject) -> Option<(AccountId, AccountId, AccountId)> {
    let account = tx.get_account(&sf::ACCOUNT)?;
    let sponsor = tx.get_account(&sf::COUNTERPARTY_SPONSOR).unwrap_or(account);
    let sponsee = tx.get_account(&sf::SPONSEE).unwrap_or(account);
    Some((account, sponsor, sponsee))
}

fn set_balance(sle: &mut STObject, drops: i64) -> Result<(), TxEngineError> {
    sle.set_amount(sf::BALANCE, STAmount::xrp_signed(drops)?)?;
    Ok(())
}

/// `SponsorshipSet` (`ttSPONSORSHIP_SET = 91`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct SponsorshipSet;

impl Transactor for SponsorshipSet {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::SPONSOR) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_SPONSORSHIP_SET_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let flags = ctx.tx.flags();
        let has = |f: u32| flags & f != 0;
        if has(TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_FEE)
            && has(TF_SPONSORSHIP_CLEAR_REQUIRE_SIGN_FOR_FEE)
        {
            return TER::TemInvalidFlag;
        }
        if has(TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_RESERVE)
            && has(TF_SPONSORSHIP_CLEAR_REQUIRE_SIGN_FOR_RESERVE)
        {
            return TER::TemInvalidFlag;
        }

        // The transaction must specify either Sponsor or Sponsee, but not both.
        if ctx.tx.contains(&sf::COUNTERPARTY_SPONSOR) == ctx.tx.contains(&sf::SPONSEE) {
            return TER::TemMalformed;
        }
        let Some((account, sponsor, sponsee)) = sponsor_and_sponsee(ctx.tx) else {
            return TER::TemBadSrcAccount;
        };
        if sponsor == sponsee {
            return TER::TemMalformed;
        }

        if has(TF_DELETE_OBJECT) {
            const MODIFY_FLAGS: u32 = TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_FEE
                | TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_RESERVE
                | TF_SPONSORSHIP_CLEAR_REQUIRE_SIGN_FOR_FEE
                | TF_SPONSORSHIP_CLEAR_REQUIRE_SIGN_FOR_RESERVE;
            if has(MODIFY_FLAGS) {
                return TER::TemInvalidFlag;
            }
            if ctx.tx.contains(&sf::FEE_AMOUNT_DELTA)
                || ctx.tx.contains(&sf::REMAINING_OWNER_COUNT_DELTA)
                || ctx.tx.contains(&sf::MAX_FEE)
            {
                return TER::TemMalformed;
            }
        } else {
            // Only the sponsor can create or update a Sponsorship.
            if account != sponsor {
                return TER::TemMalformed;
            }
            if let Some(fee) = ctx.tx.get_amount(&sf::FEE_AMOUNT_DELTA) {
                if xrp_drops(&fee).is_none_or(|d| d == 0) {
                    return TER::TemBadAmount;
                }
            }
            if let Some(max_fee) = ctx.tx.get_amount(&sf::MAX_FEE) {
                if xrp_drops(&max_fee).is_none_or(|d| d < 0) {
                    return TER::TemBadAmount;
                }
            }
            if ctx.tx.get_i32(&sf::REMAINING_OWNER_COUNT_DELTA) == Some(0) {
                return TER::TemInvalid;
            }
            if !ctx.tx.contains(&sf::REMAINING_OWNER_COUNT_DELTA)
                && !ctx.tx.contains(&sf::FEE_AMOUNT_DELTA)
                && !ctx.tx.contains(&sf::MAX_FEE)
                && (flags & TF_UNIVERSAL_MASK) == 0
            {
                return TER::TemRedundant;
            }
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some((_, sponsor, sponsee)) = sponsor_and_sponsee(ctx.tx) else {
            return TER::TemBadSrcAccount;
        };
        if sponsor == sponsee {
            return TER::TecInternal;
        }
        let sponsor_sle = match ctx.view.read(&Keylet::account(&sponsor)) {
            Ok(Some(s)) => s,
            Ok(None) => return TER::TecNoDst,
            Err(_) => return TER::TefInternal,
        };
        let sponsee_sle = match ctx.view.read(&Keylet::account(&sponsee)) {
            Ok(Some(s)) => s,
            Ok(None) => return TER::TecNoDst,
            Err(_) => return TER::TefInternal,
        };
        if is_pseudo_account(&sponsor_sle) || is_pseudo_account(&sponsee_sle) {
            return TER::TecPseudoAccount;
        }
        let Ok(sponsorship) = ctx.view.read(&Keylet::sponsorship(&sponsor, &sponsee)) else {
            return TER::TefInternal;
        };

        if ctx.tx.flags() & TF_DELETE_OBJECT != 0 {
            if sponsorship.is_none() {
                return TER::TecNoEntry;
            }
            return TER::TesSuccess;
        }

        let count_delta = ctx.tx.get_i32(&sf::REMAINING_OWNER_COUNT_DELTA);
        if total_remaining_owner_count(sponsorship.as_ref(), count_delta) > i64::from(u32::MAX) {
            return TER::TecLimitExceeded;
        }
        let fee_delta = xrp_field(ctx.tx, &sf::FEE_AMOUNT_DELTA);
        if !has_sponsorship_budget(sponsorship.as_ref(), fee_delta, count_delta) {
            return TER::TecNoPermission;
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let (_, sponsor, sponsee) =
            sponsor_and_sponsee(ctx.tx).ok_or(TxEngineError::MissingField("Account"))?;
        if sponsor == sponsee {
            return Ok(TER::TecInternal);
        }
        let sponsor_k = Keylet::account(&sponsor);
        let Some(sponsor_sle) = ctx.view.peek(&sponsor_k)? else {
            return Ok(TER::TecInternal);
        };
        if !ctx.view.exists(&Keylet::account(&sponsee))? {
            return Ok(TER::TecInternal);
        }
        let sponsorship_k = Keylet::sponsorship(&sponsor, &sponsee);
        let sponsorship = ctx.view.peek(&sponsorship_k)?;

        if ctx.tx.flags() & TF_DELETE_OBJECT != 0 {
            let Some(sle) = sponsorship else {
                return Ok(TER::TecInternal);
            };
            return delete_sponsorship(ctx.view, sponsorship_k.key, sle);
        }

        match sponsorship {
            None => create_sponsorship(ctx, sponsorship_k.key, &sponsor, &sponsee, sponsor_sle),
            Some(sle) => update_sponsorship(ctx, sponsorship_k.key, sle, &sponsor, sponsor_sle),
        }
    }
}

/// `deleteSponsorship`: unlinks the object from both owner directories, releases the
/// sponsor's owner reserve and refunds any prefunded `FeeAmount` to the sponsor.
fn delete_sponsorship(
    view: &mut dyn ApplyView,
    key: Hash256,
    sle: STObject,
) -> Result<TER, TxEngineError> {
    let (Some(sponsor), Some(sponsee)) =
        (sle.get_account(&sf::OWNER), sle.get_account(&sf::SPONSEE))
    else {
        return Ok(TER::TecInternal);
    };
    let sponsor_k = Keylet::account(&sponsor);
    if !view.exists(&sponsor_k)? {
        return Ok(TER::TecInternal);
    }

    let owner_node = sle.get_u64(&sf::OWNER_NODE).unwrap_or(0);
    if !owner_dir_remove(view, &sponsor, owner_node, &key, false)? {
        return Ok(TER::TefBadLedger);
    }
    let sponsee_node = sle.get_u64(&sf::SPONSEE_NODE).unwrap_or(0);
    if !owner_dir_remove(view, &sponsee, sponsee_node, &key, false)? {
        return Ok(TER::TefBadLedger);
    }

    decrease_owner_count_for_object(view, &sponsor, &sle, 1)?;

    if let Some(fee) = xrp_field(&sle, &sf::FEE_AMOUNT) {
        let mut sponsor_sle = view
            .peek(&sponsor_k)?
            .ok_or(TxEngineError::MissingField("AccountRoot"))?;
        let balance = xrp_field(&sponsor_sle, &sf::BALANCE).unwrap_or(0);
        set_balance(&mut sponsor_sle, balance + fee)?;
        view.update(sponsor_k.key, sponsor_sle)?;
    }

    view.erase(key, sle)?;
    Ok(TER::TesSuccess)
}

/// `SponsorshipSet::createSponsorship`.
fn create_sponsorship(
    ctx: &mut ApplyContext<'_, '_>,
    key: Hash256,
    sponsor: &AccountId,
    sponsee: &AccountId,
    mut sponsor_sle: STObject,
) -> Result<TER, TxEngineError> {
    let fee_delta = ctx.tx.get_amount(&sf::FEE_AMOUNT_DELTA);
    let fee_delta_drops = fee_delta.as_ref().and_then(xrp_drops);
    let max_fee = ctx.tx.get_amount(&sf::MAX_FEE);
    let count_delta = ctx.tx.get_i32(&sf::REMAINING_OWNER_COUNT_DELTA);
    let positive_fee = fee_delta_drops.filter(|d| *d > 0);

    let balance = xrp_field(&sponsor_sle, &sf::BALANCE).unwrap_or(0);
    if fee_delta_drops.is_some_and(|d| d > balance) {
        return Ok(TER::TecUnfunded);
    }
    let balance_after_fee = balance - positive_fee.unwrap_or(0);

    // checkReserve(..., {.ownerCountDelta = 1}, ..., tecUNFUNDED) with no reserve sponsor.
    let reserve = sponsor_account_reserve(&*ctx.view, &sponsor_sle, 1);
    if balance_after_fee < 0 || (balance_after_fee as u64) < reserve {
        return Ok(TER::TecUnfunded);
    }

    let mut sle = STObject::new();
    sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Sponsorship.as_u16())?;
    sle.set_account(sf::OWNER, *sponsor)?;
    sle.set_account(sf::SPONSEE, *sponsee)?;

    if let (Some(d), Some(amt)) = (positive_fee, fee_delta) {
        sle.set_amount(sf::FEE_AMOUNT, amt)?;
        set_balance(&mut sponsor_sle, balance - d)?;
        ctx.view.update(Keylet::account(sponsor).key, sponsor_sle)?;
    }
    if let Some(m) = max_fee {
        if xrp_drops(&m).is_some_and(|d| d > 0) {
            sle.set_amount(sf::MAX_FEE, m)?;
        }
    }
    if let Some(c) = count_delta {
        if c > 0 {
            sle.set_u32(sf::REMAINING_OWNER_COUNT, c.unsigned_abs())?;
        }
    }

    let tx_flags = ctx.tx.flags();
    let mut flags = 0u32;
    if tx_flags & TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_FEE != 0 {
        flags |= LSF_SPONSORSHIP_REQUIRE_SIGN_FOR_FEE;
    }
    if tx_flags & TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_RESERVE != 0 {
        flags |= LSF_SPONSORSHIP_REQUIRE_SIGN_FOR_RESERVE;
    }
    sle.set_u32(sf::FLAGS, flags)?;

    let Some(sponsor_page) = owner_dir_add(ctx.view, sponsor, key)? else {
        return Ok(TER::TecDirFull);
    };
    sle.set_u64(sf::OWNER_NODE, sponsor_page)?;
    let Some(sponsee_page) = owner_dir_add(ctx.view, sponsee, key)? else {
        return Ok(TER::TecDirFull);
    };
    sle.set_u64(sf::SPONSEE_NODE, sponsee_page)?;

    adjust_owner_count_sponsored(ctx.view, sponsor, None, 1)?;
    ctx.view.insert(key, sle)?;
    Ok(TER::TesSuccess)
}

/// `SponsorshipSet::doApply` update branch for an existing `Sponsorship`.
fn update_sponsorship(
    ctx: &mut ApplyContext<'_, '_>,
    key: Hash256,
    mut sle: STObject,
    sponsor: &AccountId,
    mut sponsor_sle: STObject,
) -> Result<TER, TxEngineError> {
    if let Some(delta) = xrp_field(ctx.tx, &sf::FEE_AMOUNT_DELTA) {
        let current_fee = xrp_field(&sle, &sf::FEE_AMOUNT).unwrap_or(0);
        // Clamp a negative delta to the current FeeAmount.
        let actual = if delta < 0 && -delta > current_fee {
            -current_fee
        } else {
            delta
        };
        let balance = xrp_field(&sponsor_sle, &sf::BALANCE).unwrap_or(0);
        if actual > 0 && actual > balance {
            return Ok(TER::TecUnfunded);
        }
        let new_balance = balance - actual;
        set_balance(&mut sponsor_sle, new_balance)?;

        // checkReserve(..., {}, ..., tecUNFUNDED) with no reserve sponsor.
        let reserve = sponsor_account_reserve(&*ctx.view, &sponsor_sle, 0);
        if new_balance < 0 || (new_balance as u64) < reserve {
            return Ok(TER::TecUnfunded);
        }

        let new_fee = current_fee + actual;
        if new_fee == 0 {
            sle.remove(&sf::FEE_AMOUNT);
        } else {
            sle.set_amount(sf::FEE_AMOUNT, STAmount::xrp_signed(new_fee)?)?;
        }
        ctx.view.update(Keylet::account(sponsor).key, sponsor_sle)?;
    }

    if let Some(max_fee) = ctx.tx.get_amount(&sf::MAX_FEE) {
        if xrp_drops(&max_fee) == Some(0) {
            sle.remove(&sf::MAX_FEE);
        } else {
            sle.set_amount(sf::MAX_FEE, max_fee)?;
        }
    }

    if let Some(delta) = ctx.tx.get_i32(&sf::REMAINING_OWNER_COUNT_DELTA) {
        // Overflow is rejected in preclaim; underflow clamps to zero (field absent).
        let new_count = total_remaining_owner_count(Some(&sle), Some(delta));
        if new_count <= 0 {
            sle.remove(&sf::REMAINING_OWNER_COUNT);
        } else {
            let Ok(c) = u32::try_from(new_count) else {
                return Ok(TER::TecInternal);
            };
            sle.set_u32(sf::REMAINING_OWNER_COUNT, c)?;
        }
    }

    let tx_flags = ctx.tx.flags();
    let current = sle.get_u32(&sf::FLAGS).unwrap_or(0);
    let mut flags = current;
    if tx_flags & TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_FEE != 0 {
        flags |= LSF_SPONSORSHIP_REQUIRE_SIGN_FOR_FEE;
    }
    if tx_flags & TF_SPONSORSHIP_CLEAR_REQUIRE_SIGN_FOR_FEE != 0 {
        flags &= !LSF_SPONSORSHIP_REQUIRE_SIGN_FOR_FEE;
    }
    if tx_flags & TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_RESERVE != 0 {
        flags |= LSF_SPONSORSHIP_REQUIRE_SIGN_FOR_RESERVE;
    }
    if tx_flags & TF_SPONSORSHIP_CLEAR_REQUIRE_SIGN_FOR_RESERVE != 0 {
        flags &= !LSF_SPONSORSHIP_REQUIRE_SIGN_FOR_RESERVE;
    }
    if flags != current {
        sle.set_u32(sf::FLAGS, flags)?;
    }

    ctx.view.update(key, sle)?;
    Ok(TER::TesSuccess)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::{sign_transaction, Currency, TransactionType};
    use xrpl_crypto::{KeyType, PublicKey, SecretKey, Seed};

    use crate::amendments::{Rules, AMENDMENTS_96};
    use crate::fees::FeeSettings;
    use crate::flags::{ApplyFlags, TF_INNER_BATCH_TXN};
    use crate::helpers::{create_account_root, read_account};
    use crate::tx::apply_transaction;
    use crate::view::{ApplyResult, OpenView};

    const XRP: i64 = 1_000_000;
    const BASE_FEE: i64 = 10;

    struct Acct {
        pk: PublicKey,
        sk: SecretKey,
        id: AccountId,
    }

    fn acct(byte: u8) -> Acct {
        let seed = Seed::from_bytes([byte; 16]);
        let (apk, ask) = seed.derive_account_keypair(KeyType::Ed25519).unwrap();
        Acct {
            id: apk.account_id(),
            pk: apk.0,
            sk: ask.as_secret_key().clone(),
        }
    }

    fn rules(sponsor: bool) -> Rules {
        let mut ids: Vec<Hash256> = AMENDMENTS_96
            .iter()
            .map(|a| a.id)
            .filter(|id| *id != feature_ids::SPONSOR)
            .collect();
        if sponsor {
            ids.push(feature_ids::SPONSOR);
        }
        Rules::from_ids(ids)
    }

    fn ledger(rules: Rules, accounts: &[(&Acct, i64)]) -> OpenView {
        ledger_with_mode(rules, accounts, true)
    }

    fn ledger_with_mode(rules: Rules, accounts: &[(&Acct, i64)], open: bool) -> OpenView {
        let mut view = OpenView::genesis(rules, FeeSettings::default(), open);
        let mut total = 0u64;
        for (a, bal) in accounts {
            let bal = u64::try_from(*bal).unwrap();
            let sle = create_account_root(a.id, bal, 1).unwrap();
            view.raw_insert(Keylet::account(&a.id).key, &sle).unwrap();
            total += bal;
        }
        view.header_mut().drops = total;
        view.header_mut().ledger_seq = 500;
        view.header_mut().parent_close_time = 1000;
        view
    }

    fn xrp(drops: i64) -> STAmount {
        STAmount::xrp_signed(drops).unwrap()
    }

    /// rippled jtx `sponsor::set(account, flags, reserveCountDelta, feeAmountDelta, maxFee)`.
    fn set(
        flags: u32,
        count: Option<i32>,
        fee_delta: Option<STAmount>,
        max_fee: Option<STAmount>,
    ) -> STObject {
        let mut tx = STObject::new();
        tx.set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::SponsorshipSet.as_u16(),
        )
        .unwrap();
        tx.set_u32(sf::FLAGS, flags).unwrap();
        if let Some(c) = count {
            tx.set_i32(sf::REMAINING_OWNER_COUNT_DELTA, c).unwrap();
        }
        if let Some(f) = fee_delta {
            tx.set_amount(sf::FEE_AMOUNT_DELTA, f).unwrap();
        }
        if let Some(m) = max_fee {
            tx.set_amount(sf::MAX_FEE, m).unwrap();
        }
        tx
    }

    /// rippled jtx `sponsor::del(account)`.
    fn del() -> STObject {
        set(TF_DELETE_OBJECT, None, None, None)
    }

    /// rippled jtx `sponsor::SponseeAcc`.
    fn sponsee(mut tx: STObject, who: &Acct) -> STObject {
        tx.set_account(sf::SPONSEE, who.id).unwrap();
        tx
    }

    /// rippled jtx `sponsor::CounterpartySponsor`.
    fn counterparty(mut tx: STObject, who: &Acct) -> STObject {
        tx.set_account(sf::COUNTERPARTY_SPONSOR, who.id).unwrap();
        tx
    }

    /// Signs `tx` as `from` at its current sequence with `fee` drops and applies it.
    fn submit(view: &mut OpenView, from: &Acct, tx: STObject, fee: i64) -> TER {
        submit_result(view, from, tx, fee).ter
    }

    fn submit_result(view: &mut OpenView, from: &Acct, mut tx: STObject, fee: i64) -> ApplyResult {
        let seq = read_account(&*view, &from.id)
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE)
            .unwrap();
        tx.set_account(sf::ACCOUNT, from.id).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx.set_amount(sf::FEE, xrp(fee)).unwrap();
        sign_transaction(&mut tx, &from.pk, &from.sk).unwrap();
        apply_transaction(view, tx, ApplyFlags::NONE).unwrap()
    }

    fn account(view: &OpenView, a: &Acct) -> STObject {
        read_account(view, &a.id).unwrap().unwrap()
    }

    fn balance(view: &OpenView, a: &Acct) -> i64 {
        xrp_field(&account(view, a), &sf::BALANCE).unwrap()
    }

    fn owner_count(view: &OpenView, a: &Acct) -> u32 {
        account(view, a).get_u32(&sf::OWNER_COUNT).unwrap_or(0)
    }

    /// Test-only stand-in for rippled's `adjustAccountXRPBalance`.
    fn force_balance(view: &mut OpenView, a: &Acct, drops: i64) {
        let mut sle = account(view, a);
        set_balance(&mut sle, drops).unwrap();
        view.raw_replace(Keylet::account(&a.id).key, &sle).unwrap();
    }

    fn sponsorship(view: &OpenView, sponsor: &Acct, sponsee: &Acct) -> Option<STObject> {
        view.read(&Keylet::sponsorship(&sponsor.id, &sponsee.id))
            .unwrap()
    }

    fn owner_dir_keys(view: &OpenView, a: &Acct) -> Vec<Hash256> {
        view.read(&Keylet::owner_dir(&a.id))
            .unwrap()
            .and_then(|d| d.get_vector256(&sf::INDEXES).map(<[Hash256]>::to_vec))
            .unwrap_or_default()
    }

    #[test]
    fn sponsor_preflight_presence_and_flags() {
        let (sender, sponsor) = (acct(1), acct(2));
        let cases = [
            (None, None, false, TER::TesSuccess),
            (Some(sponsor.id), None, false, TER::TemInvalidFlag),
            (None, Some(1), false, TER::TemInvalidFlag),
            (None, None, true, TER::TemMalformed),
            (Some(sponsor.id), None, true, TER::TemInvalidFlag),
            (None, Some(1), true, TER::TemInvalidFlag),
            (Some(sponsor.id), Some(0), false, TER::TemInvalidFlag),
            (Some(sponsor.id), Some(5), false, TER::TemInvalidFlag),
            (Some(sender.id), Some(1), false, TER::TemMalformed),
            (Some(sponsor.id), Some(1), false, TER::TesSuccess),
            (Some(sponsor.id), Some(2), false, TER::TesSuccess),
            (Some(sponsor.id), Some(3), true, TER::TesSuccess),
        ];
        let (enabled, disabled) = (rules(true), rules(false));
        for (sponsor, flags, sig, expected) in cases {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
                .unwrap();
            tx.set_account(sf::ACCOUNT, sender.id).unwrap();
            tx.set_u32(sf::SEQUENCE, 1).unwrap();
            tx.set_amount(sf::FEE, xrp(BASE_FEE)).unwrap();
            tx.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
            if let Some(sponsor) = sponsor {
                tx.set_account(sf::SPONSOR, sponsor).unwrap();
            }
            if let Some(flags) = flags {
                tx.set_u32(sf::SPONSOR_FLAGS, flags).unwrap();
            }
            if sig {
                tx.set_object(sf::SPONSOR_SIGNATURE, STObject::new())
                    .unwrap();
            }
            let preflight =
                |rules| crate::tx::preflight_tx(rules, &tx, ApplyFlags::DRY_RUN, None, None);
            assert_eq!(preflight(&enabled), expected, "{sponsor:?} {flags:?} {sig}");
            assert_eq!(
                preflight(&disabled),
                if sponsor.is_some() || flags.is_some() || sig {
                    TER::TemDisabled
                } else {
                    TER::TesSuccess
                },
            );
        }

        // DIDDelete is wired but not on the reserve-sponsorship allow-list.
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::DIDDelete.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, sender.id).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_amount(sf::FEE, xrp(BASE_FEE)).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        tx.set_account(sf::SPONSOR, sponsor.id).unwrap();
        tx.set_u32(sf::SPONSOR_FLAGS, 2).unwrap();
        assert_eq!(
            crate::tx::preflight_tx(&enabled, &tx, ApplyFlags::DRY_RUN, None, None),
            TER::TemInvalidFlag,
        );
    }

    fn fee_sponsored_account_set(sponsor: &Acct) -> STObject {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        tx.set_account(sf::SPONSOR, sponsor.id).unwrap();
        tx.set_u32(sf::SPONSOR_FLAGS, 1).unwrap();
        tx
    }

    #[test]
    fn sponsored_fee_prefunded_payer_and_cap() {
        let (sender, sponsor) = (acct(1), acct(2));
        let start = 100 * XRP;
        let mut view = ledger(rules(true), &[(&sender, start), (&sponsor, start)]);
        let tx = fee_sponsored_account_set(&sponsor);
        assert_eq!(
            submit(&mut view, &sender, tx.clone(), BASE_FEE),
            TER::TerNoPermission
        );
        assert_eq!(
            submit(
                &mut view,
                &sponsor,
                sponsee(
                    set(0, Some(1), Some(xrp(2 * BASE_FEE)), Some(xrp(BASE_FEE))),
                    &sender
                ),
                BASE_FEE
            ),
            TER::TesSuccess,
        );
        let payer_balance = balance(&view, &sponsor);
        assert_eq!(
            submit(&mut view, &sender, tx.clone(), BASE_FEE + 1),
            TER::TerInsufFeeB
        );
        assert_eq!(
            submit(&mut view, &sender, tx.clone(), BASE_FEE),
            TER::TesSuccess
        );
        let agreement = sponsorship(&view, &sponsor, &sender).unwrap();
        assert_eq!(agreement.get_amount(&sf::FEE_AMOUNT), Some(xrp(BASE_FEE)));

        // On the closed ledger, a fee above MaxFee claims only the capped amount.
        let mut closed = OpenView::from_maps(
            view.header().clone(),
            view.state_map().snapshot(),
            xrpl_shamap::SHAMap::new(xrpl_shamap::SHAMapKind::TransactionWithMeta),
            view.rules().clone(),
            *view.fees(),
            false,
        );
        assert_eq!(
            submit(&mut closed, &sender, tx, BASE_FEE + 1),
            TER::TecInsuffFee
        );
        assert_eq!(
            balance(&closed, &sender),
            start,
            "the initiator did not pay"
        );
        assert_eq!(
            balance(&closed, &sponsor),
            payer_balance,
            "the fee came from escrowed FeeAmount"
        );
        assert_eq!(account(&closed, &sender).get_u32(&sf::SEQUENCE), Some(3));
        let agreement = sponsorship(&closed, &sponsor, &sender).unwrap();
        assert!(!agreement.contains(&sf::FEE_AMOUNT));
        assert_eq!(agreement.get_u32(&sf::REMAINING_OWNER_COUNT), Some(1));
    }

    #[test]
    fn sponsored_fee_payment_does_not_require_fee_from_source() {
        let (sender, sponsor, recipient) = (acct(1), acct(2), acct(3));
        let mut view = ledger(
            rules(true),
            &[(&sponsor, 100 * XRP), (&recipient, 100 * XRP)],
        );
        let reserve = view.fees().reserve_base_drops as i64;
        let fee = reserve + BASE_FEE;
        let sender_sle = create_account_root(sender.id, (reserve + XRP) as u64, 1).unwrap();
        view.raw_insert(Keylet::account(&sender.id).key, &sender_sle)
            .unwrap();
        view.header_mut().drops += (reserve + XRP) as u64;
        assert_eq!(
            submit(
                &mut view,
                &sponsor,
                sponsee(set(0, None, Some(xrp(fee)), None), &sender),
                BASE_FEE
            ),
            TER::TesSuccess,
        );
        let mut tx = fee_sponsored_account_set(&sponsor);
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        tx.set_account(sf::DESTINATION, recipient.id).unwrap();
        tx.set_amount(sf::AMOUNT, xrp(XRP)).unwrap();
        assert_eq!(submit(&mut view, &sender, tx, fee), TER::TesSuccess);
        assert_eq!(balance(&view, &sender), reserve);
        assert_eq!(balance(&view, &recipient), 101 * XRP);
    }

    fn sign_sponsor(tx: &mut STObject, signer: &Acct, prefix: xrpl_crypto::HashPrefix) {
        let body = xrpl_codec::serialize_for_signing(tx).unwrap();
        let signature = signer
            .sk
            .sign_prefixed(signer.pk.key_type(), prefix, &[&body])
            .unwrap();
        let mut sig = STObject::new();
        sig.set_vl(sf::SIGNING_PUB_KEY, signer.pk.as_bytes().to_vec())
            .unwrap();
        sig.set_vl(sf::TXN_SIGNATURE, signature.into_bytes())
            .unwrap();
        tx.set_object(sf::SPONSOR_SIGNATURE, sig).unwrap();
    }

    #[test]
    fn sponsored_fee_cosigned_payer_reserve_and_authority() {
        use xrpl_crypto::HashPrefix;

        let (sender, sponsor, other) = (acct(1), acct(2), acct(3));
        let mut rules = rules(true);
        rules.enable(feature_ids::FIX_CLEANUP3_4_0);
        let mut view = ledger(rules, &[(&sender, 100 * XRP), (&sponsor, 100 * XRP)]);
        let reserve = view.fees().account_reserve(0, 1) as i64;
        force_balance(&mut view, &sponsor, reserve + BASE_FEE);
        let mut tx = fee_sponsored_account_set(&sponsor);
        tx.set_account(sf::ACCOUNT, sender.id).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_amount(sf::FEE, xrp(BASE_FEE)).unwrap();
        sign_transaction(&mut tx, &sender.pk, &sender.sk).unwrap();

        sign_sponsor(&mut tx, &sponsor, HashPrefix::TxSign);
        assert_eq!(
            apply_transaction(&mut view, tx.clone(), ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TemInvalid
        );
        sign_sponsor(&mut tx, &other, HashPrefix::SponsorTxSign);
        assert_eq!(
            apply_transaction(&mut view, tx.clone(), ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TefBadAuth
        );
        sign_sponsor(&mut tx, &sponsor, HashPrefix::SponsorTxSign);
        assert_eq!(
            apply_transaction(&mut view, tx.clone(), ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TesSuccess
        );
        assert_eq!(balance(&view, &sender), 100 * XRP);
        assert_eq!(balance(&view, &sponsor), reserve);

        tx.set_u32(sf::SEQUENCE, 2).unwrap();
        sign_transaction(&mut tx, &sender.pk, &sender.sk).unwrap();
        sign_sponsor(&mut tx, &sponsor, HashPrefix::SponsorTxSign);
        assert_eq!(
            apply_transaction(&mut view, tx, ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TerInsufFeeB
        );
        assert_eq!(balance(&view, &sponsor), reserve);
    }

    fn isolated_transfer(
        view: &mut OpenView,
        sender: &Acct,
        mode: u32,
        object: Option<Hash256>,
        sponsor: Option<&Acct>,
        sponsee: Option<&Acct>,
    ) -> STObject {
        let mut tx = STObject::new();
        tx.set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::SponsorshipTransfer.as_u16(),
        )
        .unwrap();
        tx.set_u32(sf::FLAGS, mode).unwrap();
        tx.set_account(sf::ACCOUNT, sender.id).unwrap();
        tx.set_u32(
            sf::SEQUENCE,
            account(view, sender).get_u32(&sf::SEQUENCE).unwrap(),
        )
        .unwrap();
        tx.set_amount(sf::FEE, xrp(BASE_FEE)).unwrap();
        if let Some(object) = object {
            tx.set_h256(sf::OBJECT_ID, object).unwrap();
        }
        if let Some(sponsor) = sponsor {
            tx.set_account(sf::SPONSOR, sponsor.id).unwrap();
            tx.set_u32(sf::SPONSOR_FLAGS, crate::transactor::SPF_SPONSOR_RESERVE)
                .unwrap();
        }
        if let Some(sponsee) = sponsee {
            tx.set_account(sf::SPONSEE, sponsee.id).unwrap();
        }
        sign_transaction(&mut tx, &sender.pk, &sender.sk).unwrap();
        tx
    }

    fn apply_transfer(view: &mut OpenView, tx: &STObject) -> TER {
        crate::transactor::apply_with_transactor(
            &SponsorshipTransfer,
            view,
            tx,
            ApplyFlags::NONE,
            None,
            None,
        )
        .unwrap()
        .ter
    }

    #[test]
    fn sponsorship_transfer_object_lifecycle_isolated() {
        use super::transfer::{TF_CREATE, TF_END, TF_REASSIGN};

        let (sender, first, second) = (acct(1), acct(2), acct(3));
        let mut rules = rules(true);
        rules.enable(feature_ids::FIX_CLEANUP3_4_0);
        let start = 100 * XRP;
        let mut view = ledger(
            rules,
            &[(&sender, start), (&first, start), (&second, start)],
        );
        let mut obj = STObject::new();
        obj.set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::DepositPreauth.as_u16(),
        )
        .unwrap();
        obj.set_account(sf::AUTHORIZE, first.id).unwrap();
        assert_eq!(submit(&mut view, &sender, obj, BASE_FEE), TER::TesSuccess);
        let key = Keylet::deposit_preauth(&sender.id, &first.id);
        for sponsor in [&first, &second] {
            let grant = sponsee(set(0, Some(1), None, None), &sender);
            assert_eq!(submit(&mut view, sponsor, grant, BASE_FEE), TER::TesSuccess);
        }
        let create = isolated_transfer(
            &mut view,
            &sender,
            TF_CREATE,
            Some(key.key),
            Some(&first),
            None,
        );
        // Dispatch is wired. The lifecycle below still calls the transactor directly
        // so a later reassign is not applied twice.
        assert!(crate::tx::transactor_for(TransactionType::SponsorshipTransfer).is_some());
        assert_eq!(apply_transfer(&mut view, &create), TER::TesSuccess);
        assert_eq!(
            view.read(&key).unwrap().unwrap().get_account(&sf::SPONSOR),
            Some(first.id)
        );
        assert_eq!(owner_count(&view, &sender), 1);
        assert_eq!(
            account(&view, &sender).get_u32(&sf::SPONSORED_OWNER_COUNT),
            Some(1)
        );
        assert_eq!(
            account(&view, &first).get_u32(&sf::SPONSORING_OWNER_COUNT),
            Some(1)
        );
        assert!(!sponsorship(&view, &first, &sender)
            .unwrap()
            .contains(&sf::REMAINING_OWNER_COUNT));

        let same = isolated_transfer(
            &mut view,
            &sender,
            TF_REASSIGN,
            Some(key.key),
            Some(&first),
            None,
        );
        assert_eq!(apply_transfer(&mut view, &same), TER::TecNoPermission);
        let reassign = isolated_transfer(
            &mut view,
            &sender,
            TF_REASSIGN,
            Some(key.key),
            Some(&second),
            None,
        );
        assert_eq!(apply_transfer(&mut view, &reassign), TER::TesSuccess);
        assert_eq!(
            view.read(&key).unwrap().unwrap().get_account(&sf::SPONSOR),
            Some(second.id)
        );
        assert!(!account(&view, &first).contains(&sf::SPONSORING_OWNER_COUNT));
        assert_eq!(
            account(&view, &second).get_u32(&sf::SPONSORING_OWNER_COUNT),
            Some(1)
        );
        assert!(!sponsorship(&view, &second, &sender)
            .unwrap()
            .contains(&sf::REMAINING_OWNER_COUNT));

        let unauthorized_end = isolated_transfer(
            &mut view,
            &first,
            TF_END,
            Some(key.key),
            None,
            Some(&sender),
        );
        assert_eq!(
            apply_transfer(&mut view, &unauthorized_end),
            TER::TecNoPermission
        );
        let base = view.fees().reserve_base_drops as i64;
        force_balance(&mut view, &sender, base);
        let end = isolated_transfer(
            &mut view,
            &second,
            TF_END,
            Some(key.key),
            None,
            Some(&sender),
        );
        assert_eq!(apply_transfer(&mut view, &end), TER::TecInsufficientReserve);
        force_balance(&mut view, &sender, start);
        let end = isolated_transfer(
            &mut view,
            &second,
            TF_END,
            Some(key.key),
            None,
            Some(&sender),
        );
        assert_eq!(apply_transfer(&mut view, &end), TER::TesSuccess);
        assert!(!view.read(&key).unwrap().unwrap().contains(&sf::SPONSOR));
        assert!(!account(&view, &sender).contains(&sf::SPONSORED_OWNER_COUNT));
        assert!(!account(&view, &second).contains(&sf::SPONSORING_OWNER_COUNT));
        assert_eq!(owner_count(&view, &sender), 1);
    }

    #[test]
    fn sponsorship_transfer_account_lifecycle_isolated() {
        use super::transfer::{TF_CREATE, TF_END, TF_REASSIGN};
        use xrpl_crypto::HashPrefix;

        let (sender, first, second) = (acct(1), acct(2), acct(3));
        let mut rules = rules(true);
        rules.enable(feature_ids::FIX_CLEANUP3_4_0);
        let start = 100 * XRP;
        let mut view = ledger(
            rules,
            &[(&sender, start), (&first, start), (&second, start)],
        );
        let mut create = isolated_transfer(&mut view, &sender, TF_CREATE, None, Some(&first), None);
        assert_eq!(apply_transfer(&mut view, &create), TER::TemMalformed);
        sign_sponsor(&mut create, &first, HashPrefix::SponsorTxSign);
        assert_eq!(apply_transfer(&mut view, &create), TER::TesSuccess);
        assert_eq!(
            account(&view, &sender).get_account(&sf::SPONSOR),
            Some(first.id)
        );
        assert_eq!(
            account(&view, &first).get_u32(&sf::SPONSORING_ACCOUNT_COUNT),
            Some(1)
        );
        assert_eq!(owner_count(&view, &sender), 0);

        let mut reassign =
            isolated_transfer(&mut view, &sender, TF_REASSIGN, None, Some(&second), None);
        sign_sponsor(&mut reassign, &second, HashPrefix::SponsorTxSign);
        assert_eq!(apply_transfer(&mut view, &reassign), TER::TesSuccess);
        assert_eq!(
            account(&view, &sender).get_account(&sf::SPONSOR),
            Some(second.id)
        );
        assert!(!account(&view, &first).contains(&sf::SPONSORING_ACCOUNT_COUNT));
        assert_eq!(
            account(&view, &second).get_u32(&sf::SPONSORING_ACCOUNT_COUNT),
            Some(1)
        );

        let base = view.fees().reserve_base_drops as i64;
        force_balance(&mut view, &sender, base);
        let end = isolated_transfer(&mut view, &sender, TF_END, None, None, None);
        assert_eq!(apply_transfer(&mut view, &end), TER::TesSuccess);
        assert_eq!(
            balance(&view, &sender),
            base - BASE_FEE,
            "End checks the sponsee's pre-fee balance"
        );
        assert!(!account(&view, &sender).contains(&sf::SPONSOR));
        assert!(!account(&view, &second).contains(&sf::SPONSORING_ACCOUNT_COUNT));
    }

    fn reserve_tx(ty: TransactionType) -> STObject {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, ty.as_u16()).unwrap();
        tx
    }

    fn check_create(dst: &Acct) -> STObject {
        let mut tx = reserve_tx(TransactionType::CheckCreate);
        tx.set_account(sf::DESTINATION, dst.id).unwrap();
        tx.set_amount(sf::SEND_MAX, xrp(XRP)).unwrap();
        tx
    }

    fn grant_reserve(view: &mut OpenView, sponsor: &Acct, owner: &Acct) {
        let grant = sponsee(set(0, Some(1), None, None), owner);
        assert_eq!(submit(view, sponsor, grant, BASE_FEE), TER::TesSuccess);
    }

    fn with_reserve_sponsor(mut tx: STObject, sponsor: &Acct) -> STObject {
        tx.set_account(sf::SPONSOR, sponsor.id).unwrap();
        tx.set_u32(sf::SPONSOR_FLAGS, SPF_SPONSOR_RESERVE).unwrap();
        tx
    }

    fn assert_object_reserve_counts(view: &OpenView, owner: &Acct, sponsor: &Acct, n: Option<u32>) {
        assert_eq!(owner_count(view, owner), n.unwrap_or(0));
        assert_eq!(account(view, owner).get_u32(&sf::SPONSORED_OWNER_COUNT), n);
        assert_eq!(
            account(view, sponsor).get_u32(&sf::SPONSORING_OWNER_COUNT),
            n
        );
        assert_eq!(
            sponsorship(view, sponsor, owner)
                .unwrap()
                .get_u32(&sf::REMAINING_OWNER_COUNT),
            None,
            "spending reserve budget is irreversible even when the object is deleted"
        );
    }

    #[test]
    fn sponsored_vault_delete_releases_transferred_share() {
        let (owner, sponsor) = (acct(1), acct(2));
        let mut rules = rules(true);
        rules.enable(feature_ids::SINGLE_ASSET_VAULT);
        rules.enable(feature_ids::FIX_CLEANUP3_4_0);
        rules.enable(feature_ids::FIX_CLEANUP3_5_0);
        let start = 100 * XRP;
        let mut view = ledger_with_mode(rules, &[(&owner, start), (&sponsor, start)], false);

        let vault_key = Keylet::vault(&owner.id, 1);
        let mut create = reserve_tx(TransactionType::VaultCreate);
        create.set_issue(sf::ASSET, xrpl_codec::Issue::Xrp).unwrap();
        assert_eq!(submit(&mut view, &owner, create, BASE_FEE), TER::TesSuccess);
        let share_id = view
            .read(&vault_key)
            .unwrap()
            .unwrap()
            .get_h192(&sf::SHARE_MPT_ID)
            .unwrap();
        let share = Keylet::mptoken(&Keylet::mptoken_issuance(&share_id.0).key, &owner.id);
        grant_reserve(&mut view, &sponsor, &owner);

        let mut transfer = reserve_tx(TransactionType::SponsorshipTransfer);
        transfer.set_u32(sf::FLAGS, transfer::TF_CREATE).unwrap();
        transfer.set_h256(sf::OBJECT_ID, share.key).unwrap();
        let transfer = with_reserve_sponsor(transfer, &sponsor);
        assert_eq!(
            submit(&mut view, &owner, transfer, BASE_FEE),
            TER::TesSuccess,
            "the transfer must succeed through public dispatch"
        );
        assert_eq!(
            view.read(&share)
                .unwrap()
                .unwrap()
                .get_account(&sf::SPONSOR),
            Some(sponsor.id)
        );
        let counts = |view: &OpenView| {
            let owner_root = account(view, &owner);
            let sponsor_root = account(view, &sponsor);
            (
                owner_root.get_u32(&sf::SPONSORED_OWNER_COUNT),
                sponsor_root.get_u32(&sf::SPONSORING_OWNER_COUNT),
                sponsor_root.get_u32(&sf::SPONSORING_ACCOUNT_COUNT),
            )
        };
        assert_eq!(counts(&view), (Some(1), Some(1), None));

        let mut delete = reserve_tx(TransactionType::VaultDelete);
        delete.set_h256(sf::VAULT_ID, vault_key.key).unwrap();
        let result = submit_result(&mut view, &owner, delete, BASE_FEE);
        assert_eq!(result.ter, TER::TesSuccess);
        assert!(!view.exists(&share).unwrap());
        assert_eq!(
            counts(&view),
            (None, None, None),
            "release the share reserve"
        );
        assert_eq!(owner_count(&view, &owner), 0);
        assert_eq!(owner_count(&view, &sponsor), 1); // The agreement remains.
        let meta = result.meta.unwrap();
        let (wrapper, node) = meta
            .object
            .get_array(&sf::AFFECTED_NODES)
            .unwrap()
            .iter()
            .find(|(_, node)| node.get_h256(&sf::LEDGER_INDEX) == Some(share.key))
            .unwrap();
        assert_eq!(*wrapper, sf::DELETED_NODE);
        assert_eq!(
            node.get_object(&sf::FINAL_FIELDS)
                .unwrap()
                .get_account(&sf::SPONSOR),
            Some(sponsor.id)
        );
        assert_eq!(
            sponsorship(&view, &sponsor, &owner)
                .unwrap()
                .get_u32(&sf::REMAINING_OWNER_COUNT),
            None,
            "deletion must not refund the spent prefunded reserve slot"
        );
    }

    #[test]
    fn sponsored_fee_only_cannot_cover_check_reserve() {
        let (owner, sponsor, dst) = (acct(1), acct(2), acct(3));
        let start = 100 * XRP;
        let mut view = ledger(
            rules(true),
            &[(&owner, start), (&sponsor, start), (&dst, start)],
        );
        let grant = sponsee(set(0, Some(1), Some(xrp(BASE_FEE * 2)), None), &owner);
        assert_eq!(
            submit(&mut view, &sponsor, grant, BASE_FEE),
            TER::TesSuccess
        );
        let short = view.fees().account_reserve(1, 1) as i64 - 1;
        force_balance(&mut view, &owner, short);

        let mut tx = check_create(&dst);
        tx.set_account(sf::SPONSOR, sponsor.id).unwrap();
        tx.set_u32(sf::SPONSOR_FLAGS, 1).unwrap(); // spfSponsorFee
        assert_eq!(
            submit(&mut view, &owner, tx, BASE_FEE),
            TER::TecInsufficientReserve
        );
        assert_eq!(balance(&view, &owner), short);
        assert_eq!(owner_count(&view, &owner), 0);
        let grant = sponsorship(&view, &sponsor, &owner).unwrap();
        assert_eq!(grant.get_u32(&sf::REMAINING_OWNER_COUNT), Some(1));
        assert_eq!(xrp_field(&grant, &sf::FEE_AMOUNT), Some(BASE_FEE));
    }

    #[test]
    fn sponsored_reserve_check_create_charges_sponsor() {
        let (owner, sponsor, dst) = (acct(1), acct(2), acct(3));
        let start = 100 * XRP;
        let mut view = ledger(
            rules(true),
            &[(&owner, start), (&sponsor, start), (&dst, start)],
        );
        grant_reserve(&mut view, &sponsor, &owner);
        let required = view.fees().account_reserve(2, 1) as i64; // agreement + Check
        force_balance(&mut view, &owner, BASE_FEE * 4);
        force_balance(&mut view, &sponsor, required - 1);
        let tx = with_reserve_sponsor(check_create(&dst), &sponsor);
        assert_eq!(
            submit(&mut view, &owner, tx.clone(), BASE_FEE),
            TER::TecInsufficientReserve
        );
        assert_eq!(owner_count(&view, &owner), 0);
        assert_eq!(
            sponsorship(&view, &sponsor, &owner)
                .unwrap()
                .get_u32(&sf::REMAINING_OWNER_COUNT),
            Some(1)
        );

        force_balance(&mut view, &sponsor, required);
        let seq = account(&view, &owner).get_u32(&sf::SEQUENCE).unwrap();
        assert_eq!(
            submit(&mut view, &owner, tx.clone(), BASE_FEE),
            TER::TesSuccess
        );
        let check = view
            .read(&Keylet::check_entry(&owner.id, seq))
            .unwrap()
            .unwrap();
        assert_eq!(check.get_account(&sf::SPONSOR), Some(sponsor.id));
        assert_object_reserve_counts(&view, &owner, &sponsor, Some(1));
        assert_eq!(owner_count(&view, &sponsor), 1);
        assert_eq!(balance(&view, &sponsor), required);

        force_balance(&mut view, &sponsor, start);
        assert_eq!(
            submit(&mut view, &owner, tx, BASE_FEE),
            TER::TecInsufficientReserve
        );
        assert_object_reserve_counts(&view, &owner, &sponsor, Some(1));
    }

    fn release_transferred_check(ty: TransactionType) {
        let (owner, sponsor, dst) = (acct(1), acct(2), acct(3));
        let start = 100 * XRP;
        let mut view = ledger(
            rules(true),
            &[(&owner, start), (&sponsor, start), (&dst, start)],
        );
        let key = Keylet::check_entry(&owner.id, 1);
        assert_eq!(
            submit(&mut view, &owner, check_create(&dst), BASE_FEE),
            TER::TesSuccess
        );
        grant_reserve(&mut view, &sponsor, &owner);
        let tx = isolated_transfer(
            &mut view,
            &owner,
            transfer::TF_CREATE,
            Some(key.key),
            Some(&sponsor),
            None,
        );
        assert_eq!(apply_transfer(&mut view, &tx), TER::TesSuccess);
        assert_object_reserve_counts(&view, &owner, &sponsor, Some(1));

        let mut tx = reserve_tx(ty);
        tx.set_h256(sf::CHECK_ID, key.key).unwrap();
        if ty == TransactionType::CheckCash {
            let base = view.fees().reserve_base_drops as i64;
            force_balance(&mut view, &owner, base + 1);
            tx.set_amount(sf::AMOUNT, xrp(2)).unwrap();
            assert_eq!(
                submit(&mut view, &dst, tx.clone(), BASE_FEE),
                TER::TecPathPartial
            );
            tx.set_amount(sf::AMOUNT, xrp(1)).unwrap();
        }
        // Submitted by the recipient without a Sponsor field; release the stored sponsor.
        assert_eq!(submit(&mut view, &dst, tx, BASE_FEE), TER::TesSuccess);
        assert!(!view.exists(&key).unwrap());
        assert!(!owner_dir_keys(&view, &dst).contains(&key.key));
        assert!(!owner_dir_keys(&view, &owner).contains(&key.key));
        assert_object_reserve_counts(&view, &owner, &sponsor, None);
    }

    #[test]
    fn sponsored_reserve_check_cancel_releases_transferred_check() {
        release_transferred_check(TransactionType::CheckCancel);
    }

    #[test]
    fn sponsored_reserve_check_cash_releases_transferred_check() {
        release_transferred_check(TransactionType::CheckCash);
    }

    #[test]
    fn sponsored_reserve_deposit_preauth_deletion_releases_sponsor() {
        let (owner, sponsor) = (acct(1), acct(2));
        for transfer in [true, false] {
            let start = 100 * XRP;
            let mut view = ledger(rules(true), &[(&owner, start), (&sponsor, start)]);
            grant_reserve(&mut view, &sponsor, &owner);
            let mut auth = reserve_tx(TransactionType::DepositPreauth);
            auth.set_account(sf::AUTHORIZE, sponsor.id).unwrap();
            if !transfer {
                auth = with_reserve_sponsor(auth, &sponsor);
            }
            let key = Keylet::deposit_preauth(&owner.id, &sponsor.id);
            assert_eq!(submit(&mut view, &owner, auth, BASE_FEE), TER::TesSuccess);
            if transfer {
                let tx = isolated_transfer(
                    &mut view,
                    &owner,
                    transfer::TF_CREATE,
                    Some(key.key),
                    Some(&sponsor),
                    None,
                );
                assert_eq!(apply_transfer(&mut view, &tx), TER::TesSuccess);
            }
            assert_eq!(
                view.read(&key).unwrap().unwrap().get_account(&sf::SPONSOR),
                Some(sponsor.id)
            );
            assert_object_reserve_counts(&view, &owner, &sponsor, Some(1));

            let mut unauth = reserve_tx(TransactionType::DepositPreauth);
            unauth.set_account(sf::UNAUTHORIZE, sponsor.id).unwrap();
            assert_eq!(submit(&mut view, &owner, unauth, BASE_FEE), TER::TesSuccess);
            assert!(!view.exists(&key).unwrap());
            assert!(!owner_dir_keys(&view, &owner).contains(&key.key));
            assert_object_reserve_counts(&view, &owner, &sponsor, None);
        }
    }

    #[test]
    fn sponsored_reserve_helpers_use_account_and_owner_counters() {
        use crate::helpers::{account_reserve_apply, account_reserve_read};
        use crate::view::{PaymentSandbox, Sandbox};
        use xrpl_crypto::HashPrefix;

        let (owner, sponsor, dst) = (acct(1), acct(2), acct(3));
        let start = 100 * XRP;
        let mut rules = rules(true);
        rules.enable(feature_ids::FIX_CLEANUP3_4_0);
        let mut view = ledger(rules, &[(&owner, start), (&sponsor, start), (&dst, start)]);
        grant_reserve(&mut view, &sponsor, &owner);
        assert_eq!(
            submit(
                &mut view,
                &owner,
                with_reserve_sponsor(check_create(&dst), &sponsor),
                BASE_FEE
            ),
            TER::TesSuccess
        );
        let mut tx = isolated_transfer(
            &mut view,
            &owner,
            transfer::TF_CREATE,
            None,
            Some(&sponsor),
            None,
        );
        sign_sponsor(&mut tx, &sponsor, HashPrefix::SponsorTxSign);
        assert_eq!(apply_transfer(&mut view, &tx), TER::TesSuccess);

        let fees = *view.fees();
        let owner_sle = account(&view, &owner);
        let sponsor_sle = account(&view, &sponsor);
        assert_eq!(account_reserve_read(&view, &owner_sle, 0), 0);
        assert_eq!(
            account_reserve_read(&view, &owner_sle, 1),
            fees.account_reserve(1, 0)
        );
        assert_eq!(
            account_reserve_read(&view, &sponsor_sle, 0),
            fees.account_reserve(2, 2)
        );
        let sb = Sandbox::new(&view, ApplyFlags::NONE);
        let mut psb = PaymentSandbox::new(&sb);
        assert_eq!(
            account_reserve_apply(&psb, &owner_sle, 1),
            fees.account_reserve(1, 0)
        );
        assert_eq!(
            account_reserve_apply(&psb, &sponsor_sle, 0),
            fees.account_reserve(2, 2)
        );

        // The sandbox remembers the sponsor's previous effective count (2), not
        // raw OwnerCount (1). The adjustment comes after applying that high-water mark.
        adjust_owner_count_sponsored(&mut psb, &owner.id, Some(&sponsor.id), -1).unwrap();
        let sponsor_sle = psb.read(&Keylet::account(&sponsor.id)).unwrap().unwrap();
        assert_eq!(
            account_reserve_read(&psb, &sponsor_sle, 0),
            fees.account_reserve(1, 2)
        );
        assert_eq!(
            account_reserve_apply(&psb, &sponsor_sle, 0),
            fees.account_reserve(2, 2)
        );
        assert_eq!(
            account_reserve_apply(&psb, &sponsor_sle, -1),
            fees.account_reserve(1, 2)
        );
    }

    #[test]
    fn sponsored_reserve_payment_creates_account_at_reserve_boundary() {
        use crate::flags::{TF_PARTIAL_PAYMENT, TF_SPONSOR_CREATED_ACCOUNT};
        use crate::helpers::account_reserve_read;

        let (sender, dst) = (acct(1), acct(2));
        let start = 100 * XRP;
        let mut tx = reserve_tx(TransactionType::Payment);
        tx.set_account(sf::DESTINATION, dst.id).unwrap();
        tx.set_amount(sf::AMOUNT, xrp(1)).unwrap();
        tx.set_u32(sf::FLAGS, TF_SPONSOR_CREATED_ACCOUNT).unwrap();
        let mut disabled = ledger(rules(false), &[(&sender, start)]);
        assert_eq!(
            submit(&mut disabled, &sender, tx.clone(), BASE_FEE),
            TER::TemDisabled
        );

        let mut view = ledger(rules(true), &[(&sender, start)]);
        let mut partial = tx.clone();
        partial
            .set_u32(sf::FLAGS, TF_SPONSOR_CREATED_ACCOUNT | TF_PARTIAL_PAYMENT)
            .unwrap();
        assert_eq!(
            submit(&mut view, &sender, partial, BASE_FEE),
            TER::TemInvalidFlag
        );
        let mut with_send_max = tx.clone();
        with_send_max.set_amount(sf::SEND_MAX, xrp(1)).unwrap();
        assert_eq!(
            submit(&mut view, &sender, with_send_max, BASE_FEE),
            TER::TemInvalid
        );
        let mut ordinary = tx.clone();
        ordinary.remove(&sf::FLAGS);
        assert_eq!(
            submit(&mut view, &sender, ordinary, BASE_FEE),
            TER::TecNoDstInsufXrp
        );

        let required = view.fees().account_reserve(0, 2) as i64 + 1;
        force_balance(&mut view, &sender, required - 1);
        assert_eq!(
            submit(&mut view, &sender, tx.clone(), BASE_FEE),
            TER::TecUnfundedPayment
        );
        assert!(!view.exists(&Keylet::account(&dst.id)).unwrap());
        assert!(!account(&view, &sender).contains(&sf::SPONSORING_ACCOUNT_COUNT));
        force_balance(&mut view, &sender, required);
        assert_eq!(
            submit(&mut view, &sender, tx.clone(), BASE_FEE),
            TER::TesSuccess
        );
        let created = account(&view, &dst);
        assert_eq!(created.get_account(&sf::SPONSOR), Some(sender.id));
        assert_eq!(created.get_u32(&sf::SEQUENCE), Some(view.seq()));
        assert_eq!(balance(&view, &dst), 1);
        assert_eq!(balance(&view, &sender), required - BASE_FEE - 1);
        assert_eq!(
            account(&view, &sender).get_u32(&sf::SPONSORING_ACCOUNT_COUNT),
            Some(1)
        );
        assert_eq!(account_reserve_read(&view, &created, 0), 0);
        assert_eq!(
            submit(&mut view, &sender, tx, BASE_FEE),
            TER::TecNoSponsorPermission
        );
        assert_eq!(
            account(&view, &sender).get_u32(&sf::SPONSORING_ACCOUNT_COUNT),
            Some(1)
        );
    }

    /// rippled `Sponsor_test::testDisabled`: `SponsorshipSet` is `temDISABLED` without `Sponsor`.
    #[test]
    fn sponsorship_set_disabled_without_sponsor_amendment() {
        let (sponsor, alice) = (acct(1), acct(2));
        let mut view = ledger(
            rules(false),
            &[(&sponsor, 10_000 * XRP), (&alice, 10_000 * XRP)],
        );

        // rippled: env(sponsor::set(sponsor, 0), Ter(temDISABLED)).
        let bare = set(0, None, None, None);
        assert_eq!(
            submit(&mut view, &sponsor, bare, BASE_FEE),
            TER::TemDisabled
        );

        // The same create that succeeds with the amendment on is disabled here.
        let create = sponsee(set(0, Some(1), None, None), &alice);
        assert_eq!(
            submit(&mut view, &sponsor, create, BASE_FEE),
            TER::TemDisabled
        );
        assert!(sponsorship(&view, &sponsor, &alice).is_none());
        assert_eq!(balance(&view, &sponsor), 10_000 * XRP);
    }

    /// With `Sponsor` on, the same transactions reach preflight and apply.
    #[test]
    fn sponsorship_set_enabled_with_sponsor_amendment() {
        let (sponsor, alice) = (acct(1), acct(2));
        let mut view = ledger(
            rules(true),
            &[(&sponsor, 10_000 * XRP), (&alice, 10_000 * XRP)],
        );

        let bare = set(0, None, None, None);
        assert_eq!(
            submit(&mut view, &sponsor, bare, BASE_FEE),
            TER::TemMalformed
        );

        let create = sponsee(set(0, Some(1), None, None), &alice);
        assert_eq!(
            submit(&mut view, &sponsor, create, BASE_FEE),
            TER::TesSuccess
        );
        assert!(sponsorship(&view, &sponsor, &alice).is_some());
    }

    /// Port of rippled `Sponsor_test::testSimpleSponsorshipSet` (create, decrement,
    /// increment, delete by sponsor, delete by sponsee, empty-budget rejections).
    #[test]
    fn simple_sponsorship_set() {
        let (sponsor, alice) = (acct(1), acct(2));
        let start = 10_000 * XRP;
        let mut view = ledger(rules(true), &[(&sponsor, start), (&alice, start)]);
        let key = Keylet::sponsorship(&sponsor.id, &alice.id).key;
        let both_flags =
            TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_FEE | TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_RESERVE;

        // Create.
        let tx = sponsee(
            set(both_flags, Some(100), Some(xrp(100 * XRP)), Some(xrp(XRP))),
            &alice,
        );
        assert_eq!(submit(&mut view, &sponsor, tx, XRP), TER::TesSuccess);
        let sle = sponsorship(&view, &sponsor, &alice).unwrap();
        assert_eq!(sle.get_u32(&sf::REMAINING_OWNER_COUNT), Some(100));
        assert_eq!(xrp_field(&sle, &sf::FEE_AMOUNT), Some(100 * XRP));
        assert_eq!(xrp_field(&sle, &sf::MAX_FEE), Some(XRP));
        assert!(sle.is_flag(LSF_SPONSORSHIP_REQUIRE_SIGN_FOR_FEE));
        assert!(sle.is_flag(LSF_SPONSORSHIP_REQUIRE_SIGN_FOR_RESERVE));
        assert_eq!(sle.get_account(&sf::OWNER), Some(sponsor.id));
        assert_eq!(sle.get_account(&sf::SPONSEE), Some(alice.id));
        assert_eq!(balance(&view, &sponsor), start - 100 * XRP - XRP);
        assert_eq!(owner_count(&view, &sponsor), 1);
        assert_eq!(owner_count(&view, &alice), 0);
        assert_eq!(owner_dir_keys(&view, &sponsor), vec![key]);
        assert_eq!(owner_dir_keys(&view, &alice), vec![key]);

        // Update (decrement).
        let tx = sponsee(
            set(0, Some(-50), Some(xrp(-50 * XRP)), Some(xrp(XRP / 2))),
            &alice,
        );
        assert_eq!(submit(&mut view, &sponsor, tx, XRP), TER::TesSuccess);
        let sle = sponsorship(&view, &sponsor, &alice).unwrap();
        assert_eq!(sle.get_u32(&sf::REMAINING_OWNER_COUNT), Some(50));
        assert_eq!(xrp_field(&sle, &sf::FEE_AMOUNT), Some(50 * XRP));
        assert_eq!(xrp_field(&sle, &sf::MAX_FEE), Some(XRP / 2));
        assert_eq!(balance(&view, &sponsor), start - 50 * XRP - 2 * XRP);

        // Update (increment).
        let tx = sponsee(
            set(0, Some(150), Some(xrp(150 * XRP)), Some(xrp(2 * XRP))),
            &alice,
        );
        assert_eq!(submit(&mut view, &sponsor, tx, XRP), TER::TesSuccess);
        let sle = sponsorship(&view, &sponsor, &alice).unwrap();
        assert_eq!(sle.get_u32(&sf::REMAINING_OWNER_COUNT), Some(200));
        assert_eq!(xrp_field(&sle, &sf::FEE_AMOUNT), Some(200 * XRP));
        assert_eq!(xrp_field(&sle, &sf::MAX_FEE), Some(2 * XRP));
        assert_eq!(balance(&view, &sponsor), start - 200 * XRP - 3 * XRP);

        // Delete from sponsor: FeeAmount is refunded, reserve and directories released.
        let tx = sponsee(del(), &alice);
        assert_eq!(submit(&mut view, &sponsor, tx, XRP), TER::TesSuccess);
        assert_eq!(balance(&view, &sponsor), start - 4 * XRP);
        assert!(sponsorship(&view, &sponsor, &alice).is_none());
        assert_eq!(owner_count(&view, &sponsor), 0);
        assert!(owner_dir_keys(&view, &sponsor).is_empty());
        assert!(owner_dir_keys(&view, &alice).is_empty());

        // Recreate, then delete from sponsee.
        let tx = sponsee(
            set(both_flags, Some(100), Some(xrp(100 * XRP)), Some(xrp(XRP))),
            &alice,
        );
        assert_eq!(submit(&mut view, &sponsor, tx, BASE_FEE), TER::TesSuccess);
        let tx = counterparty(del(), &sponsor);
        assert_eq!(submit(&mut view, &alice, tx, BASE_FEE), TER::TesSuccess);
        assert!(sponsorship(&view, &sponsor, &alice).is_none());
        assert_eq!(balance(&view, &sponsor), start - 4 * XRP - BASE_FEE);
        assert_eq!(balance(&view, &alice), start - BASE_FEE);
        assert_eq!(owner_count(&view, &sponsor), 0);

        // A create with no positive budget is tecNO_PERMISSION.
        for tx in [
            set(0, None, None, Some(xrp(XRP))),
            set(0, None, None, Some(xrp(0))),
            set(0, Some(-100), None, None),
            set(0, None, Some(xrp(-100 * XRP)), None),
        ] {
            assert_eq!(
                submit(&mut view, &sponsor, sponsee(tx, &alice), BASE_FEE),
                TER::TecNoPermission
            );
            assert!(sponsorship(&view, &sponsor, &alice).is_none());
        }
    }

    /// Port of rippled `Sponsor_test::testInvalidSponsorshipSet` (preflight, preclaim and the
    /// balance / reserve `tecUNFUNDED` paths).
    #[test]
    fn invalid_sponsorship_set() {
        let (sponsor, alice, gw, no_funded) = (acct(1), acct(2), acct(3), acct(4));
        let mut view = ledger(
            rules(true),
            &[
                (&alice, 10_000 * XRP),
                (&sponsor, 10_000 * XRP),
                (&gw, 10_000 * XRP),
            ],
        );
        let usd1 = STAmount::iou(1, 0, Currency::from_iso("USD").unwrap(), gw.id).unwrap();
        let f = BASE_FEE;
        let s = &sponsor;

        // Preflight: invalid flags.
        let all_flags = !TF_SPONSORSHIP_SET_MASK & !TF_INNER_BATCH_TXN;
        for flags in [
            all_flags,
            TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_FEE | TF_SPONSORSHIP_CLEAR_REQUIRE_SIGN_FOR_FEE,
            TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_RESERVE
                | TF_SPONSORSHIP_CLEAR_REQUIRE_SIGN_FOR_RESERVE,
            TF_DELETE_OBJECT | TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_FEE,
            TF_DELETE_OBJECT | TF_SPONSORSHIP_CLEAR_REQUIRE_SIGN_FOR_FEE,
            TF_DELETE_OBJECT | TF_SPONSORSHIP_SET_REQUIRE_SIGN_FOR_RESERVE,
            TF_DELETE_OBJECT | TF_SPONSORSHIP_CLEAR_REQUIRE_SIGN_FOR_RESERVE,
        ] {
            let tx = sponsee(set(flags, None, None, None), &alice);
            assert_eq!(
                submit(&mut view, s, tx, f),
                TER::TemInvalidFlag,
                "{flags:#x}"
            );
        }

        // Preflight: Account is both sponsor and sponsee, or both fields present.
        let tx = counterparty(del(), &alice);
        assert_eq!(submit(&mut view, &alice, tx, f), TER::TemMalformed);
        let tx = sponsee(del(), &alice);
        assert_eq!(submit(&mut view, &alice, tx, f), TER::TemMalformed);
        let tx = sponsee(counterparty(set(0, None, None, None), &sponsor), &alice);
        assert_eq!(submit(&mut view, &alice, tx, f), TER::TemMalformed);

        // Preflight: invalid FeeAmountDelta / MaxFee / RemainingOwnerCountDelta.
        for amt in [xrp(0), usd1] {
            let tx = sponsee(set(0, None, Some(amt), Some(xrp(XRP))), &alice);
            assert_eq!(submit(&mut view, s, tx, f), TER::TemBadAmount);
        }
        for amt in [xrp(-XRP), usd1] {
            let tx = sponsee(set(0, None, Some(xrp(XRP)), Some(amt)), &alice);
            assert_eq!(submit(&mut view, s, tx, f), TER::TemBadAmount);
        }
        let tx = sponsee(set(0, Some(0), Some(xrp(2 * XRP)), Some(xrp(XRP))), &alice);
        assert_eq!(submit(&mut view, s, tx, f), TER::TemInvalid);

        // Preflight: delete cannot carry modification fields.
        for tx in [
            set(TF_DELETE_OBJECT, Some(1), None, None),
            set(TF_DELETE_OBJECT, None, Some(xrp(XRP)), None),
            set(TF_DELETE_OBJECT, None, None, Some(xrp(XRP))),
        ] {
            assert_eq!(
                submit(&mut view, s, sponsee(tx, &alice), f),
                TER::TemMalformed
            );
        }

        // Preflight: only the sponsor can create or update.
        let tx = counterparty(set(0, Some(100), None, None), &alice);
        assert_eq!(submit(&mut view, s, tx, f), TER::TemMalformed);
        let tx = counterparty(set(0, None, Some(xrp(XRP)), Some(xrp(XRP))), &alice);
        assert_eq!(submit(&mut view, s, tx, f), TER::TemMalformed);

        // Preflight: nothing to do.
        let tx = sponsee(set(0, None, None, None), &alice);
        assert_eq!(submit(&mut view, s, tx, f), TER::TemRedundant);

        // Preclaim.
        let tx = sponsee(set(0, Some(1), None, None), &no_funded);
        assert_eq!(submit(&mut view, s, tx, f), TER::TecNoDst);
        let tx = counterparty(del(), &no_funded);
        assert_eq!(submit(&mut view, s, tx, f), TER::TecNoDst);
        let tx = sponsee(del(), &alice);
        assert_eq!(submit(&mut view, s, tx, f), TER::TecNoEntry);

        let reserve1 = i64::try_from(view.fees().account_reserve(1, 1)).unwrap();
        let base_reserve = i64::try_from(view.fees().reserve_base_drops).unwrap();

        // Insufficient balance to sponsor the fee.
        force_balance(&mut view, s, base_reserve);
        let tx = sponsee(set(0, None, Some(xrp(4 * XRP)), None), &alice);
        assert_eq!(submit(&mut view, s, tx, f), TER::TecUnfunded);

        // Insufficient reserve to create the sponsorship (one drop short).
        force_balance(&mut view, s, 100 * XRP + XRP + reserve1 - 1);
        let tx = sponsee(set(0, Some(100), Some(xrp(100 * XRP)), None), &alice);
        assert_eq!(submit(&mut view, s, tx, XRP), TER::TecUnfunded);

        // FeeAmountDelta exceeds the post-fee balance.
        force_balance(&mut view, s, 1000 * XRP);
        let tx = sponsee(set(0, None, Some(xrp(1001 * XRP)), None), &alice);
        assert_eq!(submit(&mut view, s, tx, XRP), TER::TecUnfunded);
        force_balance(&mut view, s, 1000 * XRP);
        let tx = sponsee(set(0, None, Some(xrp(999 * XRP)), None), &alice);
        assert_eq!(submit(&mut view, s, tx, 2 * XRP), TER::TecUnfunded);
        assert!(sponsorship(&view, s, &alice).is_none());

        // Exactly FeeAmount + Fee + reserve(1) creates it.
        force_balance(&mut view, s, 1000 * XRP + XRP + reserve1);
        let tx = sponsee(set(0, Some(100), Some(xrp(1000 * XRP)), None), &alice);
        assert_eq!(submit(&mut view, s, tx, XRP), TER::TesSuccess);
        assert_eq!(balance(&view, s), reserve1);

        // Negative delta refunds.
        force_balance(&mut view, s, 500 * XRP);
        let tx = sponsee(set(0, None, Some(xrp(-200 * XRP)), None), &alice);
        assert_eq!(submit(&mut view, s, tx, XRP), TER::TesSuccess);
        assert_eq!(balance(&view, s), 699 * XRP);

        // Positive delta within balance.
        force_balance(&mut view, s, 500 * XRP);
        let tx = sponsee(set(0, None, Some(xrp(50 * XRP)), None), &alice);
        assert_eq!(submit(&mut view, s, tx, XRP), TER::TesSuccess);
        assert_eq!(balance(&view, s), 449 * XRP);

        // Delta above balance, then delta that leaves the sponsor under reserve.
        force_balance(&mut view, s, 310 * XRP);
        let tx = sponsee(set(0, None, Some(xrp(350 * XRP)), None), &alice);
        assert_eq!(submit(&mut view, s, tx, XRP), TER::TecUnfunded);
        force_balance(&mut view, s, 310 * XRP);
        let tx = sponsee(set(0, None, Some(xrp(309 * XRP)), None), &alice);
        assert_eq!(submit(&mut view, s, tx, XRP), TER::TecUnfunded);

        let sle = sponsorship(&view, s, &alice).unwrap();
        assert_eq!(xrp_field(&sle, &sf::FEE_AMOUNT), Some(850 * XRP));
    }

    fn counts(view: &OpenView, owner: &Acct, sponsor: &Acct) -> (Option<u32>, Option<u32>) {
        (
            account(view, owner).get_u32(&sf::SPONSORED_OWNER_COUNT),
            account(view, sponsor).get_u32(&sf::SPONSORING_OWNER_COUNT),
        )
    }

    fn hold_reserve(view: &mut dyn crate::view::ApplyView, owner: &Acct, sponsor: &Acct, n: i32) {
        adjust_owner_count_sponsored(view, &owner.id, Some(&sponsor.id), n).unwrap();
    }

    /// Each delete must clear the transferred reserve. A raw owner-count change leaves these Some(1).
    #[test]
    fn sponsored_deletes_release_the_transferred_reserve() {
        use crate::directory::owner_dir_add;
        use crate::flags::{LSF_LOW_RESERVE, LSF_ONE_OWNER_COUNT};
        use crate::helpers::{
            delegate_delete_sle, delete_amm_trust_line, delete_credential_sle, signer_list_delete,
        };
        use crate::view::Sandbox;
        use xrpl_codec::LedgerEntryType;

        let (owner, sponsor, other) = (acct(11), acct(12), acct(13));
        let mut view = ledger(
            rules(true),
            &[
                (&owner, 100 * XRP),
                (&sponsor, 100 * XRP),
                (&other, 100 * XRP),
            ],
        );
        let usd = Currency::from_iso("USD").unwrap();
        {
            let mut sb = Sandbox::new(&view, ApplyFlags::NONE);

            let signers = Keylet::signers(&owner.id);
            let page = owner_dir_add(&mut sb, &owner.id, signers.key)
                .unwrap()
                .unwrap();
            let mut sle = STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::SignerList.as_u16())
                .unwrap();
            sle.set_account(sf::ACCOUNT, owner.id).unwrap();
            sle.set_account(sf::SPONSOR, sponsor.id).unwrap();
            sle.set_u32(sf::FLAGS, LSF_ONE_OWNER_COUNT).unwrap();
            sle.set_u64(sf::OWNER_NODE, page).unwrap();
            sb.insert(signers.key, sle).unwrap();
            hold_reserve(&mut sb, &owner, &sponsor, 1);
            assert_eq!(
                signer_list_delete(&mut sb, &owner.id).unwrap(),
                TER::TesSuccess
            );
            let pair = |sb: &mut Sandbox| {
                let o = sb.peek(&Keylet::account(&owner.id)).unwrap().unwrap();
                let s = sb.peek(&Keylet::account(&sponsor.id)).unwrap().unwrap();
                (
                    o.get_u32(&sf::SPONSORED_OWNER_COUNT),
                    s.get_u32(&sf::SPONSORING_OWNER_COUNT),
                )
            };
            assert_eq!(pair(&mut sb), (None, None), "signer list");

            let cred = Keylet::credential(&owner.id, &owner.id, b"kyc");
            let page = owner_dir_add(&mut sb, &owner.id, cred.key)
                .unwrap()
                .unwrap();
            let mut sle = STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Credential.as_u16())
                .unwrap();
            sle.set_account(sf::ISSUER, owner.id).unwrap();
            sle.set_account(sf::SUBJECT, owner.id).unwrap();
            sle.set_account(sf::SPONSOR, sponsor.id).unwrap();
            sle.set_u64(sf::ISSUER_NODE, page).unwrap();
            sle.set_vl(sf::CREDENTIAL_TYPE, b"kyc".to_vec()).unwrap();
            sb.insert(cred.key, sle.clone()).unwrap();
            hold_reserve(&mut sb, &owner, &sponsor, 1);
            assert_eq!(
                delete_credential_sle(&mut sb, cred.key, sle).unwrap(),
                TER::TesSuccess
            );
            assert_eq!(pair(&mut sb), (None, None), "credential");

            let del = Keylet::delegate(&owner.id, &other.id);
            let page = owner_dir_add(&mut sb, &owner.id, del.key).unwrap().unwrap();
            let dest = owner_dir_add(&mut sb, &other.id, del.key).unwrap().unwrap();
            let mut sle = STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Delegate.as_u16())
                .unwrap();
            sle.set_account(sf::ACCOUNT, owner.id).unwrap();
            sle.set_account(sf::AUTHORIZE, other.id).unwrap();
            sle.set_account(sf::SPONSOR, sponsor.id).unwrap();
            sle.set_u64(sf::OWNER_NODE, page).unwrap();
            sle.set_u64(sf::DESTINATION_NODE, dest).unwrap();
            sb.insert(del.key, sle.clone()).unwrap();
            hold_reserve(&mut sb, &owner, &sponsor, 1);
            assert_eq!(
                delegate_delete_sle(&mut sb, del.key, sle).unwrap(),
                TER::TesSuccess
            );
            assert_eq!(pair(&mut sb), (None, None), "delegate");

            let mut amm = sb.peek(&Keylet::account(&other.id)).unwrap().unwrap();
            amm.set_h256(sf::AMMID, xrpl_crypto::Hash256::ZERO).unwrap();
            sb.update(Keylet::account(&other.id).key, amm).unwrap();
            let line = Keylet::ripple_state(&owner.id, &other.id, &usd);
            let low_page = owner_dir_add(&mut sb, &owner.id, line.key)
                .unwrap()
                .unwrap();
            let high_page = owner_dir_add(&mut sb, &other.id, line.key)
                .unwrap()
                .unwrap();
            let (low, high) = if owner.id < other.id {
                (&owner, &other)
            } else {
                (&other, &owner)
            };
            let mut sle = STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
                .unwrap();
            sle.set_amount(
                sf::BALANCE,
                xrpl_codec::STAmount::iou_from_u64(0, 0, false, usd, owner.id).unwrap(),
            )
            .unwrap();
            sle.set_amount(
                sf::LOW_LIMIT,
                xrpl_codec::STAmount::iou_from_u64(0, 0, false, usd, low.id).unwrap(),
            )
            .unwrap();
            sle.set_amount(
                sf::HIGH_LIMIT,
                xrpl_codec::STAmount::iou_from_u64(0, 0, false, usd, high.id).unwrap(),
            )
            .unwrap();
            sle.set_u32(sf::FLAGS, LSF_LOW_RESERVE).unwrap();
            sle.set_account(sf::LOW_SPONSOR, sponsor.id).unwrap();
            sle.set_u64(
                sf::LOW_NODE,
                if low.id == owner.id {
                    low_page
                } else {
                    high_page
                },
            )
            .unwrap();
            sle.set_u64(
                sf::HIGH_NODE,
                if high.id == owner.id {
                    low_page
                } else {
                    high_page
                },
            )
            .unwrap();
            sb.insert(line.key, sle.clone()).unwrap();
            hold_reserve(&mut sb, low, &sponsor, 1);
            assert_eq!(
                delete_amm_trust_line(&mut sb, sle, Some(&other.id)).unwrap(),
                TER::TesSuccess
            );
            assert_eq!(pair(&mut sb), (None, None), "trust line");

            let chan = xrpl_crypto::Hash256([9u8; 32]);
            let page = owner_dir_add(&mut sb, &owner.id, chan).unwrap().unwrap();
            let mut sle = STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::PayChannel.as_u16())
                .unwrap();
            sle.set_account(sf::ACCOUNT, owner.id).unwrap();
            sle.set_account(sf::SPONSOR, sponsor.id).unwrap();
            sle.set_u64(sf::OWNER_NODE, page).unwrap();
            sle.set_amount(sf::AMOUNT, xrp(XRP)).unwrap();
            sle.set_amount(sf::BALANCE, xrp(0)).unwrap();
            sb.insert(chan, sle.clone()).unwrap();
            hold_reserve(&mut sb, &owner, &sponsor, 1);
            assert_eq!(
                crate::tx::paychan::close_channel(&mut sb, chan, sle).unwrap(),
                TER::TesSuccess
            );
            assert_eq!(pair(&mut sb), (None, None), "paychan");

            let seq = 7u32;
            let escrow_k = Keylet::escrow(&owner.id, seq);
            let page = owner_dir_add(&mut sb, &owner.id, escrow_k.key)
                .unwrap()
                .unwrap();
            let mut sle = STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Escrow.as_u16())
                .unwrap();
            sle.set_account(sf::ACCOUNT, owner.id).unwrap();
            sle.set_account(sf::DESTINATION, other.id).unwrap();
            sle.set_account(sf::SPONSOR, sponsor.id).unwrap();
            sle.set_amount(sf::AMOUNT, xrp(XRP)).unwrap();
            sle.set_u32(sf::CANCEL_AFTER, 1).unwrap();
            sle.set_u64(sf::OWNER_NODE, page).unwrap();
            sle.set_vl(sf::BYTECODE, vec![0; 501]).unwrap();
            sb.insert(escrow_k.key, sle).unwrap();
            hold_reserve(&mut sb, &owner, &sponsor, 2);
            let dummy = reserve_tx(TransactionType::AccountSet);
            sb.into_commit()
                .apply_to_open_view(
                    &mut view,
                    &dummy,
                    xrpl_crypto::Hash256::ZERO,
                    TER::TesSuccess,
                    None,
                )
                .unwrap();
        }
        let mut cancel = reserve_tx(TransactionType::EscrowCancel);
        cancel.set_account(sf::OWNER, owner.id).unwrap();
        cancel.set_u32(sf::OFFER_SEQUENCE, 7).unwrap();
        assert_eq!(submit(&mut view, &owner, cancel, BASE_FEE), TER::TesSuccess);
        assert_eq!(
            counts(&view, &owner, &sponsor),
            (None, None),
            "escrow bytecode"
        );
        assert_eq!(owner_count(&view, &owner), 0);
    }

    #[test]
    fn sponsored_reserve_check_cash_creates_mptoken_holding() {
        use crate::flags::TF_MPT_CAN_TRANSFER;

        let (issuer, sender, recipient, sponsor) = (acct(21), acct(22), acct(23), acct(24));
        let mut r = rules(true);
        r.enable(feature_ids::MP_TOKENS_V1);
        r.enable(feature_ids::MP_TOKENS_V2);
        let start = 100 * XRP;
        let mut view = ledger(
            r,
            &[
                (&issuer, start),
                (&sender, start),
                (&recipient, start),
                (&sponsor, start),
            ],
        );

        // 1. Issuer creates transferable MPTokenIssuance at sequence 1.
        let mpt_id = Keylet::make_mpt_id(1, &issuer.id);
        let iss_k = Keylet::mptoken_issuance(&mpt_id);
        let mut iss_create = reserve_tx(TransactionType::MPTokenIssuanceCreate);
        iss_create.set_u32(sf::FLAGS, TF_MPT_CAN_TRANSFER).unwrap();
        assert_eq!(
            submit(&mut view, &issuer, iss_create, BASE_FEE),
            TER::TesSuccess
        );

        // 2. Sender opts in and receives 1,000 MPT, then creates a Check for recipient.
        let mut auth = reserve_tx(TransactionType::MPTokenAuthorize);
        auth.set_h192(sf::MPTOKEN_ISSUANCE_ID, xrpl_codec::Hash192(mpt_id))
            .unwrap();
        assert_eq!(submit(&mut view, &sender, auth, BASE_FEE), TER::TesSuccess);

        let mut fund = reserve_tx(TransactionType::Payment);
        fund.set_account(sf::DESTINATION, sender.id).unwrap();
        fund.set_amount(sf::AMOUNT, STAmount::mpt(1_000, false, mpt_id).unwrap())
            .unwrap();
        assert_eq!(submit(&mut view, &issuer, fund, BASE_FEE), TER::TesSuccess);

        let sender_seq = account(&view, &sender).get_u32(&sf::SEQUENCE).unwrap();
        let check_k = Keylet::check_entry(&sender.id, sender_seq);
        let mut chk_create = reserve_tx(TransactionType::CheckCreate);
        chk_create
            .set_account(sf::DESTINATION, recipient.id)
            .unwrap();
        chk_create
            .set_amount(sf::SEND_MAX, STAmount::mpt(500, false, mpt_id).unwrap())
            .unwrap();
        assert_eq!(
            submit(&mut view, &sender, chk_create, BASE_FEE),
            TER::TesSuccess
        );

        // 3. Clamp recipient below 1-object reserve; unsponsored CheckCash fails TecInsufficientReserve.
        let base_reserve = view.fees().reserve_base_drops as i64;
        force_balance(&mut view, &recipient, base_reserve + BASE_FEE);
        let mut cash_plain = reserve_tx(TransactionType::CheckCash);
        cash_plain.set_h256(sf::CHECK_ID, check_k.key).unwrap();
        cash_plain
            .set_amount(sf::AMOUNT, STAmount::mpt(500, false, mpt_id).unwrap())
            .unwrap();
        assert_eq!(
            submit(&mut view, &recipient, cash_plain.clone(), BASE_FEE),
            TER::TecInsufficientReserve
        );

        // 4. Grant reserve sponsorship from sponsor -> recipient; verify sponsor reserve check first.
        grant_reserve(&mut view, &sponsor, &recipient);
        let sponsor_req = view.fees().account_reserve(2, 1) as i64; // agreement + recipient MPToken
        force_balance(&mut view, &recipient, base_reserve + BASE_FEE);
        force_balance(&mut view, &sponsor, sponsor_req - 1);
        let cash_sponsored = with_reserve_sponsor(cash_plain, &sponsor);
        assert_eq!(
            submit(&mut view, &recipient, cash_sponsored.clone(), BASE_FEE),
            TER::TecInsufficientReserve
        );

        // 5. Fund sponsor to exact reserve requirement; sponsored CheckCash creates sponsored MPToken!
        force_balance(&mut view, &recipient, base_reserve + BASE_FEE);
        force_balance(&mut view, &sponsor, sponsor_req);
        assert_eq!(
            submit(&mut view, &recipient, cash_sponsored, BASE_FEE),
            TER::TesSuccess
        );
        let tok_k = Keylet::mptoken(&iss_k.key, &recipient.id);
        let tok_sle = view.read(&tok_k).unwrap().unwrap();
        assert_eq!(tok_sle.get_account(&sf::SPONSOR), Some(sponsor.id));
        assert_eq!(tok_sle.get_u64(&sf::MPT_AMOUNT), Some(500));
        assert_object_reserve_counts(&view, &recipient, &sponsor, Some(1));
    }

    #[test]
    fn amm_pool_trustline_delete_releases_side_sponsor() {
        use crate::directory::owner_dir_add;
        use crate::flags::{ApplyFlags, LSF_AMM_NODE, LSF_HIGH_RESERVE, LSF_LOW_RESERVE};
        use crate::view::Sandbox;
        use xrpl_codec::Issue;

        let (issuer, amm_acct, sponsor) = (acct(31), acct(32), acct(33));
        let mut r = rules(true);
        r.enable(feature_ids::AMM);
        let mut view = ledger_with_mode(
            r,
            &[
                (&issuer, 100 * XRP),
                (&amm_acct, 100 * XRP),
                (&sponsor, 100 * XRP),
            ],
            false,
        );
        grant_reserve(&mut view, &sponsor, &amm_acct);

        // Seed an AMM pool trustline (`LSF_AMM_NODE`) whose AMM side reserve is sponsored by `sponsor`.
        let usd = xrpl_codec::Currency::from_iso("USD").unwrap();
        let asset2 = Issue::Iou {
            currency: usd,
            issuer: issuer.id,
        };
        let (low, high) = if issuer.id < amm_acct.id {
            (issuer.id, amm_acct.id)
        } else {
            (amm_acct.id, issuer.id)
        };
        let amm_is_low = low == amm_acct.id;
        let rs_k = Keylet::ripple_state(&low, &high, &usd);
        let amm_k = Keylet::amm(&Issue::Xrp, &asset2);

        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        let low_node = owner_dir_add(&mut sb, &low, rs_k.key).unwrap().unwrap();
        let high_node = owner_dir_add(&mut sb, &high, rs_k.key).unwrap().unwrap();

        let mut rs = STObject::new();
        rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        rs.set_u32(
            sf::FLAGS,
            LSF_AMM_NODE
                | if amm_is_low {
                    LSF_LOW_RESERVE
                } else {
                    LSF_HIGH_RESERVE
                },
        )
        .unwrap();
        rs.set_amount(
            sf::LOW_LIMIT,
            STAmount::iou_from_u64(0, 0, false, usd, low).unwrap(),
        )
        .unwrap();
        rs.set_amount(
            sf::HIGH_LIMIT,
            STAmount::iou_from_u64(0, 0, false, usd, high).unwrap(),
        )
        .unwrap();
        rs.set_amount(
            sf::BALANCE,
            STAmount::iou_from_u64(0, 0, false, usd, AccountId::NO_ACCOUNT).unwrap(),
        )
        .unwrap();
        rs.set_u64(sf::LOW_NODE, low_node).unwrap();
        rs.set_u64(sf::HIGH_NODE, high_node).unwrap();
        rs.set_account(
            if amm_is_low {
                sf::LOW_SPONSOR
            } else {
                sf::HIGH_SPONSOR
            },
            sponsor.id,
        )
        .unwrap();
        sb.insert(rs_k.key, rs).unwrap();
        hold_reserve(&mut sb, &amm_acct, &sponsor, 1);

        // Seed minimal AMM SLE + AMM pseudo-account marker.
        let mut amm_sle = STObject::new();
        amm_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Amm.as_u16())
            .unwrap();
        amm_sle.set_account(sf::ACCOUNT, amm_acct.id).unwrap();
        sb.insert(amm_k.key, amm_sle.clone()).unwrap();

        let mut amm_root = sb.peek(&Keylet::account(&amm_acct.id)).unwrap().unwrap();
        amm_root.set_h256(sf::AMMID, amm_k.key).unwrap();
        amm_root
            .set_amount(sf::BALANCE, STAmount::zero_xrp())
            .unwrap();
        sb.update(Keylet::account(&amm_acct.id).key, amm_root)
            .unwrap();

        assert_eq!(
            crate::tx::amm::delete_amm_account(&mut sb, &amm_sle, &amm_k, &Issue::Xrp, &asset2)
                .unwrap(),
            TER::TesSuccess
        );
        let dummy = reserve_tx(TransactionType::AccountSet);
        sb.into_commit()
            .apply_to_open_view(
                &mut view,
                &dummy,
                xrpl_crypto::Hash256::ZERO,
                TER::TesSuccess,
                None,
            )
            .unwrap();
        assert_eq!(
            account(&view, &sponsor).get_u32(&sf::SPONSORING_OWNER_COUNT),
            None
        );
        assert!(read_account(&view, &amm_acct.id).unwrap().is_none());
    }

    #[test]
    fn sponsorship_set_preflight_rejects_xrp_exceeding_legal_net() {
        use crate::transactor::run_preflight;

        let sponsor = AccountId([210u8; 20]);
        let sponsee = AccountId([211u8; 20]);
        let rules_with_fix = Rules::from_ids([feature_ids::SPONSOR, feature_ids::FIX_CLEANUP3_2_0]);
        let rules_without_fix = Rules::from_ids([feature_ids::SPONSOR]);
        let oversized = STAmount::Xrp {
            drops: 100_000_000_000_000_001,
            negative: false,
        };
        let oversized_neg = STAmount::Xrp {
            drops: 100_000_000_000_000_001,
            negative: true,
        };

        for (field, amt) in [
            (sf::FEE_AMOUNT_DELTA, oversized),
            (sf::FEE_AMOUNT_DELTA, oversized_neg),
            (sf::MAX_FEE, oversized),
        ] {
            let mut tx = STObject::new();
            tx.set_u16(
                sf::TRANSACTION_TYPE,
                TransactionType::SponsorshipSet.as_u16(),
            )
            .unwrap();
            tx.set_account(sf::ACCOUNT, sponsor).unwrap();
            tx.set_u32(sf::SEQUENCE, 1).unwrap();
            tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
            tx.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
            tx.set_account(sf::SPONSEE, sponsee).unwrap();
            tx.set_amount(field, amt).unwrap();
            let ctx_with = PreflightContext {
                tx: &tx,
                tx_id: xrpl_crypto::Hash256([0x99u8; 32]),
                rules: &rules_with_fix,
                flags: ApplyFlags::PREVERIFIED_SIG,
                network_id: None,
                parent_batch_id: None,
            };
            assert_eq!(run_preflight(&SponsorshipSet, &ctx_with), TER::TemBadAmount);
            let ctx_without = PreflightContext {
                tx: &tx,
                tx_id: xrpl_crypto::Hash256([0x99u8; 32]),
                rules: &rules_without_fix,
                flags: ApplyFlags::PREVERIFIED_SIG,
                network_id: None,
                parent_batch_id: None,
            };
            assert_eq!(
                run_preflight(&SponsorshipSet, &ctx_without),
                TER::TesSuccess
            );
        }
    }
}
