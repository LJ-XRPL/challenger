//! Sponsor transactors (`SponsorshipSet` = 91), matching `rippled`'s
//! `src/libxrpl/tx/transactors/sponsor/SponsorshipSet.cpp`.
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
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::view::{ApplyView, ReadView};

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
fn sponsor_account_reserve(view: &dyn ReadView, sle: &STObject, owner_delta: i32) -> u64 {
    let owner = i64::from(sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0));
    let sponsored = i64::from(sle.get_u32(&sf::SPONSORED_OWNER_COUNT).unwrap_or(0));
    let sponsoring = i64::from(sle.get_u32(&sf::SPONSORING_OWNER_COUNT).unwrap_or(0));
    let delta = (i64::from(owner_delta) - sponsored + sponsoring)
        .clamp(i64::from(i32::MIN), i64::from(i32::MAX));
    let owner_count = (owner + delta).clamp(0, i64::from(u32::MAX)) as u32;

    let self_count = i64::from(!sle.contains(&sf::SPONSOR));
    let sponsoring_accounts = i64::from(sle.get_u32(&sf::SPONSORING_ACCOUNT_COUNT).unwrap_or(0));
    let account_count = (self_count + sponsoring_accounts).clamp(0, i64::from(u32::MAX)) as u32;

    view.fees().account_reserve(owner_count, account_count)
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
    if let Some(sponsor) = sponsor {
        let acct_k = Keylet::account(account);
        let mut acct_sle = view
            .peek(&acct_k)?
            .ok_or(TxEngineError::MissingField("AccountRoot"))?;
        adjust_default_u32(&mut acct_sle, sf::SPONSORED_OWNER_COUNT, delta)?;
        view.update(acct_k.key, acct_sle)?;

        let sponsor_k = Keylet::account(sponsor);
        let mut sponsor_sle = view
            .peek(&sponsor_k)?
            .ok_or(TxEngineError::MissingField("AccountRoot"))?;
        adjust_default_u32(&mut sponsor_sle, sf::SPONSORING_OWNER_COUNT, delta)?;
        view.update(sponsor_k.key, sponsor_sle)?;

        if delta > 0 {
            let sp_k = Keylet::sponsorship(sponsor, account);
            if let Some(mut sp) = view.peek(&sp_k)? {
                adjust_default_u32(&mut sp, sf::REMAINING_OWNER_COUNT, -delta)?;
                view.update(sp_k.key, sp)?;
            }
        }
    }
    let _ = adjust_owner_count(view, account, delta)?;
    Ok(())
}

/// `decreaseOwnerCountForObject`: the object's `sfSponsor` (when that account exists) is the
/// reserve sponsor whose counters are released alongside `account`'s owner count.
pub(crate) fn decrease_owner_count_for_object(
    view: &mut dyn ApplyView,
    account: &AccountId,
    object: &STObject,
    count: i32,
) -> Result<(), TxEngineError> {
    let sponsor = match object.get_account(&sf::SPONSOR) {
        Some(s) if view.exists(&Keylet::account(&s))? => Some(s),
        _ => None,
    };
    adjust_owner_count_sponsored(view, account, sponsor.as_ref(), -count)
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
    use crate::view::OpenView;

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
        let mut view = OpenView::genesis(rules, FeeSettings::default(), true);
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
    fn submit(view: &mut OpenView, from: &Acct, mut tx: STObject, fee: i64) -> TER {
        let seq = read_account(&*view, &from.id)
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE)
            .unwrap();
        tx.set_account(sf::ACCOUNT, from.id).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx.set_amount(sf::FEE, xrp(fee)).unwrap();
        sign_transaction(&mut tx, &from.pk, &from.sk).unwrap();
        apply_transaction(view, tx, ApplyFlags::NONE).unwrap().ter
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
}
