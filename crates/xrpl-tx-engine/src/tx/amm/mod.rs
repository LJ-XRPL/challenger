//! XLS-30 Automated Market Maker (AMM) Transactors:
//! `AMMCreate` (35), `AMMDeposit` (36), `AMMWithdraw` (37), `AMMVote` (38),
//! `AMMBid` (39), `AMMDelete` (40), and `AMMClawback` (31).

use std::collections::BTreeSet;

use xrpl_codec::{sf, Issue, LedgerEntryType, RoundingMode, STAmount, STArray, STObject};
use xrpl_crypto::AccountId;

use crate::amendments::{feature_ids, Rules};
use crate::directory::{adjust_owner_count, dir_for_each, owner_dir_add, owner_dir_remove};
use crate::error::TxEngineError;
use crate::flags::{
    LSF_ALLOW_TRUST_LINE_CLAWBACK, LSF_AMM_NODE, LSF_DEFAULT_RIPPLE, LSF_DEPOSIT_AUTH,
    LSF_DISABLE_MASTER, LSF_HIGH_AUTH, LSF_HIGH_RESERVE, LSF_LOW_AUTH, LSF_LOW_RESERVE,
    LSF_MPT_AMM, LSF_MPT_CAN_CLAWBACK, LSF_NO_FREEZE, LSF_REQUIRE_AUTH, TF_AMM_CLAWBACK_MASK,
    TF_AMM_DEPOSIT_MASK, TF_AMM_WITHDRAW_MASK, TF_CLAW_TWO_ASSETS, TF_DEPOSIT_SUB_TX,
    TF_LIMIT_LP_TOKEN, TF_LP_TOKEN, TF_ONE_ASSET_LP_TOKEN, TF_ONE_ASSET_WITHDRAW_ALL,
    TF_SINGLE_ASSET, TF_TWO_ASSET, TF_TWO_ASSET_IF_EMPTY, TF_UNIVERSAL_MASK, TF_WITHDRAW_ALL,
    TF_WITHDRAW_SUB_TX,
};
use crate::helpers::{
    account_funds, account_holds_mpt, account_reserve_apply, can_mpt_trade, can_mpt_transfer,
    delete_amm_trust_line, direct_send_no_fee, empty_dir_delete, is_deep_frozen, is_frozen,
    is_global_frozen, is_individual_frozen, is_mpt_authorized, is_mpt_frozen, is_mpt_global_frozen,
    is_pseudo_account, mpt_send, multiply_rate, read_account, ripple_credit, transfer_rate,
    trust_delete, xrp_liquid, xrp_liquid_apply, FreezeHandling, SpendableHandling,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::amm_math::{
    adjust_amounts_by_lp_tokens, adjust_asset_in_by_tokens, adjust_asset_out_by_tokens,
    adjust_frac_by_tokens, adjust_lp_tokens, adjust_single_amount_by_lp_tokens, amm_asset_in,
    amm_asset_out,
    amm_auction_effective_bid_price, amm_auction_time_slot, amm_lp_tokens,
    check_amm_precision_loss, fee_mult, fee_mult_half, get_fee, get_rounded_asset,
    get_rounded_asset_cb, get_rounded_lp_tokens, get_rounded_lp_tokens_cb, lp_token_currency,
    lp_token_issue, lp_tokens_in, lp_tokens_out, pseudo_account_address, solve_quadratic_eq,
    within_relative_distance, IsDeposit, Number, AUCTION_TIME_SLOTS, AUCTION_TOTAL_TIME_SECS,
    MAX_AUTH_ACCOUNTS, MAX_DELETABLE_AMM_TRUSTLINES, MAX_VOTE_SLOTS, VOTE_WEIGHT_TOTAL,
};
use crate::view::{ApplyView, ReadView};

/// Maximum AMM trading fee in 1/100_000 units (`1000` = `1%`).
mod create;
mod delete_clawback;
mod deposit;
mod vote_bid;
mod withdraw;

pub use create::AMMCreate;
pub use delete_clawback::{AMMClawback, AMMDelete};
pub use deposit::{amm_deposit_zero_holds_reserve_check, AMMDeposit};
pub use vote_bid::{AMMBid, AMMVote};
pub use withdraw::AMMWithdraw;

/// Maximum AMM trading fee in basis-point units (1000 = 1%).
pub const TRADING_FEE_MAX: u16 = 1000;

/// Fee transfer behavior for internal AMM sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaiveFee {
    Yes,
    No,
}

// ---------------------------------------------------------------------------
// Shared AMM Validation, Balance, Auth, Freeze & Transfer Helpers
// ---------------------------------------------------------------------------

fn mpt_issuer(mpt_id: &[u8; 24]) -> Result<AccountId, TxEngineError> {
    AccountId::from_slice(&mpt_id[4..24]).map_err(|_| {
        TxEngineError::Codec(xrpl_codec::CodecError::InvalidAmount(
            "invalid MPT issuer bytes",
        ))
    })
}

fn issue_issuer(issue: &Issue) -> Option<AccountId> {
    match issue {
        Issue::Xrp => None,
        Issue::Iou { issuer, .. } => Some(*issuer),
        Issue::Mpt { mpt_id } => mpt_issuer(mpt_id).ok(),
    }
}

fn invalid_amm_asset(asset: &Issue, pair: Option<(&Issue, &Issue)>) -> TER {
    match asset {
        Issue::Mpt { mpt_id } => {
            if mpt_issuer(mpt_id).is_err_or_zero() {
                return TER::TemBadMpt;
            }
        }
        Issue::Iou { currency, issuer } => {
            if currency.is_bad_currency() {
                return TER::TemBadCurrency;
            }
            if currency.is_xrp() && !issuer.is_zero() {
                return TER::TemBadIssuer;
            }
        }
        Issue::Xrp => {}
    }
    if let Some((a1, a2)) = pair {
        if asset != a1 && asset != a2 {
            return TER::TemBadAmmTokens;
        }
    }
    TER::TesSuccess
}

trait IsErrOrZero {
    fn is_err_or_zero(&self) -> bool;
}
impl IsErrOrZero for Result<AccountId, TxEngineError> {
    fn is_err_or_zero(&self) -> bool {
        match self {
            Ok(id) => id.is_zero(),
            Err(_) => true,
        }
    }
}

fn invalid_amm_asset_pair(a1: &Issue, a2: &Issue, pair: Option<(&Issue, &Issue)>) -> TER {
    if a1 == a2 {
        return TER::TemBadAmmTokens;
    }
    let e1 = invalid_amm_asset(a1, pair);
    if e1 != TER::TesSuccess {
        return e1;
    }
    invalid_amm_asset(a2, pair)
}

fn invalid_amm_amount(amt: &STAmount, valid_zero: bool) -> bool {
    if amt.is_negative() {
        return true;
    }
    if amt.is_zero() && !valid_zero {
        return true;
    }
    invalid_amm_asset(&amt.issue(), None) != TER::TesSuccess
}

fn amm_has_mpt_asset(tx: &STObject) -> bool {
    tx.get_issue(&sf::ASSET)
        .is_some_and(|i| matches!(i, Issue::Mpt { .. }))
        || tx
            .get_issue(&sf::ASSET2)
            .is_some_and(|i| matches!(i, Issue::Mpt { .. }))
        || tx
            .get_amount(&sf::AMOUNT)
            .is_some_and(|a| matches!(a, STAmount::Mpt { .. }))
        || tx
            .get_amount(&sf::AMOUNT2)
            .is_some_and(|a| matches!(a, STAmount::Mpt { .. }))
}

pub(crate) fn amm_pool_holds(
    view: &dyn ReadView,
    amm_acct: &AccountId,
    issue: &Issue,
) -> Result<STAmount, TxEngineError> {
    match issue {
        Issue::Xrp => Ok(read_account(view, amm_acct)?
            .and_then(|sle| sle.get_amount(&sf::BALANCE))
            .unwrap_or_else(STAmount::zero_xrp)),
        Issue::Iou { currency, issuer } => {
            if amm_acct == issuer {
                return Ok(STAmount::zero_iou(*currency, *issuer)?);
            }
            let Some(sle) = view.read(&Keylet::ripple_state(amm_acct, issuer, currency))? else {
                return Ok(STAmount::zero_iou(*currency, *issuer)?);
            };
            let raw = sle
                .get_amount(&sf::BALANCE)
                .unwrap_or_else(|| STAmount::zero_for_issue(*issue));
            let bal = if amm_acct > issuer { raw.neg() } else { raw };
            let with_iss = match bal {
                STAmount::Iou { value, .. } => STAmount::Iou {
                    value,
                    currency: *currency,
                    issuer: *issuer,
                },
                other => other,
            };
            if with_iss.is_negative() {
                Ok(STAmount::zero_iou(*currency, *issuer)?)
            } else {
                Ok(with_iss)
            }
        }
        Issue::Mpt { mpt_id } => {
            let iss_k = Keylet::mptoken_issuance(mpt_id);
            let Some(sle_mpt) = view.read(&Keylet::mptoken(&iss_k.key, amm_acct))? else {
                return Ok(STAmount::mpt(0, false, *mpt_id)?);
            };
            let amt = sle_mpt.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
            Ok(STAmount::mpt(amt, false, *mpt_id)?)
        }
    }
}

fn amm_holds(
    view: &dyn ReadView,
    amm_sle: &STObject,
    asset1: &Issue,
    asset2: &Issue,
    freeze_handling: FreezeHandling,
) -> Result<(STAmount, STAmount, STAmount), TxEngineError> {
    let amm_acct = amm_sle
        .get_account(&sf::ACCOUNT)
        .ok_or(TxEngineError::MissingField("Account"))?;
    let lpt = amm_sle
        .get_amount(&sf::LP_TOKEN_BALANCE)
        .ok_or(TxEngineError::MissingField("LPTokenBalance"))?;

    let mut b1 = amm_pool_holds(view, &amm_acct, asset1)?;
    let mut b2 = amm_pool_holds(view, &amm_acct, asset2)?;
    if freeze_handling == FreezeHandling::ZeroIfFrozen {
        if is_issue_frozen_for_acct(view, &amm_acct, asset1)? {
            b1 = STAmount::zero_for_issue(*asset1);
        }
        if is_issue_frozen_for_acct(view, &amm_acct, asset2)? {
            b2 = STAmount::zero_for_issue(*asset2);
        }
    }
    Ok((b1, b2, lpt))
}

pub(crate) fn is_issue_frozen_for_acct(
    view: &dyn ReadView,
    acct: &AccountId,
    issue: &Issue,
) -> Result<bool, TxEngineError> {
    match issue {
        Issue::Xrp => Ok(false),
        Issue::Iou { currency, issuer } => is_frozen(view, acct, currency, issuer),
        Issue::Mpt { mpt_id } => is_mpt_frozen(view, acct, mpt_id),
    }
}

fn amm_lp_holds(
    view: &dyn ReadView,
    asset1: &Issue,
    asset2: &Issue,
    amm_acct: &AccountId,
    lp_acct: &AccountId,
    ignore_freeze: bool,
) -> Result<STAmount, TxEngineError> {
    let cur = lp_token_currency(asset1, asset2);
    let lp_issue = Issue::Iou {
        currency: cur,
        issuer: *amm_acct,
    };
    let Some(sle) = view.read(&Keylet::ripple_state(lp_acct, amm_acct, &cur))? else {
        return Ok(STAmount::zero_for_issue(lp_issue));
    };
    if !ignore_freeze && is_frozen(view, lp_acct, &cur, amm_acct)? {
        return Ok(STAmount::zero_for_issue(lp_issue));
    }
    let raw = sle
        .get_amount(&sf::BALANCE)
        .unwrap_or_else(|| STAmount::zero_for_issue(lp_issue));
    let bal = if lp_acct > amm_acct { raw.neg() } else { raw };
    if bal.is_negative() || bal.is_zero() {
        return Ok(STAmount::zero_for_issue(lp_issue));
    }
    Ok(match bal {
        STAmount::Iou { value, .. } => STAmount::Iou {
            value,
            currency: cur,
            issuer: *amm_acct,
        },
        other => other,
    })
}

pub(crate) fn get_trading_fee(view: &dyn ReadView, amm_sle: &STObject, account: &AccountId) -> u16 {
    if let Some(slot) = amm_sle.get_object(&sf::AUCTION_SLOT) {
        let exp = slot.get_u32(&sf::EXPIRATION).unwrap_or(0);
        if exp > view.parent_close_time() {
            let owner = slot.get_account(&sf::ACCOUNT);
            let is_auth = slot.get_array(&sf::AUTH_ACCOUNTS).is_some_and(|arr| {
                arr.iter()
                    .any(|(_, o)| o.get_account(&sf::ACCOUNT).as_ref() == Some(account))
            });
            if owner.as_ref() == Some(account) || is_auth {
                return slot.get_u16(&sf::DISCOUNTED_FEE).unwrap_or(0);
            }
        }
    }
    amm_sle.get_u16(&sf::TRADING_FEE).unwrap_or(0)
}

fn require_auth_asset(
    view: &dyn ReadView,
    issue: &Issue,
    account: &AccountId,
) -> Result<TER, TxEngineError> {
    match issue {
        Issue::Xrp => Ok(TER::TesSuccess),
        Issue::Iou { currency, issuer } => {
            if account == issuer {
                return Ok(TER::TesSuccess);
            }
            let Some(sle_iss) = read_account(view, issuer)? else {
                return Ok(TER::TerNoAccount);
            };
            if !sle_iss.is_flag(LSF_REQUIRE_AUTH) {
                return Ok(TER::TesSuccess);
            }
            let Some(sle_rs) = view.read(&Keylet::ripple_state(account, issuer, currency))? else {
                return Ok(TER::TecNoAuth);
            };
            let authorized = if account > issuer {
                sle_rs.is_flag(LSF_LOW_AUTH)
            } else {
                sle_rs.is_flag(LSF_HIGH_AUTH)
            };
            if authorized {
                return Ok(TER::TesSuccess);
            }
            if view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0)
                && read_account(view, account)?.is_some_and(|sle| is_pseudo_account(&sle))
            {
                return Ok(TER::TesSuccess);
            }
            Ok(TER::TecNoAuth)
        }
        Issue::Mpt { mpt_id } => is_mpt_authorized(view, account, mpt_id, false),
    }
}

/// Under `fixCleanup3_5_0`, if `issuer` is an AMM pseudo-account (`sf::AMMID`),
/// verifies that `account` is authorized for BOTH underlying AMM pool assets
/// whenever either asset issuer has `lsfRequireAuth` (or MPT auth) enabled.
pub(crate) fn check_amm_lpt_auth(
    view: &dyn ReadView,
    issuer: &AccountId,
    account: &AccountId,
) -> Result<TER, TxEngineError> {
    if !view.rules().enabled(&feature_ids::FIX_CLEANUP3_5_0) || issuer == account {
        return Ok(TER::TesSuccess);
    }
    let Some(sle_issuer) = read_account(view, issuer)? else {
        return Ok(TER::TesSuccess);
    };
    let Some(amm_id) = sle_issuer.get_h256(&sf::AMMID) else {
        return Ok(TER::TesSuccess);
    };
    let Some(sle_amm) = view.read(&Keylet::new(amm_id, LedgerEntryType::Amm))? else {
        return Ok(TER::TesSuccess);
    };
    for field in [&sf::ASSET, &sf::ASSET2] {
        if let Some(asset) = sle_amm.get_issue(field) {
            let ter = require_auth_asset(view, &asset, account)?;
            if !ter.is_tes_success() {
                return Ok(TER::TecNoAuth);
            }
        }
    }
    Ok(TER::TesSuccess)
}

fn check_asset_auth_for_deposit(
    view: &dyn ReadView,
    issue: &Issue,
    depositor: &AccountId,
    amm_acct: &AccountId,
) -> Result<TER, TxEngineError> {
    match issue {
        Issue::Xrp => Ok(TER::TesSuccess),
        Issue::Iou { .. } => {
            let ter = require_auth_asset(view, issue, depositor)?;
            if ter != TER::TesSuccess {
                return Ok(ter);
            }
            require_auth_asset(view, issue, amm_acct)
        }
        Issue::Mpt { mpt_id } => {
            let t1 = can_mpt_trade(view, mpt_id)?;
            if t1 != TER::TesSuccess {
                return Ok(t1);
            }
            let t2 = can_mpt_transfer(view, mpt_id, depositor, amm_acct)?;
            if t2 != TER::TesSuccess {
                return Ok(t2);
            }
            is_mpt_authorized(view, depositor, mpt_id, false)
        }
    }
}

fn check_freeze_for_deposit(
    view: &dyn ReadView,
    issue: &Issue,
    depositor: &AccountId,
    amm_acct: Option<&AccountId>,
) -> Result<TER, TxEngineError> {
    match issue {
        Issue::Xrp => Ok(TER::TesSuccess),
        Issue::Iou { currency, issuer } => {
            if is_global_frozen(view, issuer)?
                || is_individual_frozen(view, depositor, currency, issuer)?
                || is_deep_frozen(view, depositor, currency, issuer)?
            {
                return Ok(TER::TecFrozen);
            }
            if let Some(amm) = amm_acct {
                if is_individual_frozen(view, amm, currency, issuer)?
                    || is_deep_frozen(view, amm, currency, issuer)?
                {
                    return Ok(TER::TecFrozen);
                }
            }
            Ok(TER::TesSuccess)
        }
        Issue::Mpt { mpt_id } => {
            if is_mpt_global_frozen(view, mpt_id)? || is_mpt_frozen(view, depositor, mpt_id)? {
                return Ok(TER::TecLocked);
            }
            if let Some(amm) = amm_acct {
                if is_mpt_frozen(view, amm, mpt_id)? {
                    return Ok(TER::TecLocked);
                }
            }
            Ok(TER::TesSuccess)
        }
    }
}

fn check_freeze_for_withdraw(
    view: &dyn ReadView,
    issue: &Issue,
    holder: &AccountId,
    amm_acct: &AccountId,
) -> Result<TER, TxEngineError> {
    match issue {
        Issue::Xrp => Ok(TER::TesSuccess),
        Issue::Iou { currency, issuer } => {
            if is_global_frozen(view, issuer)?
                || is_individual_frozen(view, holder, currency, issuer)?
                || is_deep_frozen(view, holder, currency, issuer)?
                || is_individual_frozen(view, amm_acct, currency, issuer)?
                || is_deep_frozen(view, amm_acct, currency, issuer)?
            {
                return Ok(TER::TecFrozen);
            }
            Ok(TER::TesSuccess)
        }
        Issue::Mpt { mpt_id } => {
            if is_mpt_global_frozen(view, mpt_id)?
                || is_mpt_frozen(view, holder, mpt_id)?
                || is_mpt_frozen(view, amm_acct, mpt_id)?
            {
                return Ok(TER::TecLocked);
            }
            Ok(TER::TesSuccess)
        }
    }
}

fn adjust_xrp_balance(
    view: &mut dyn ApplyView,
    account: &AccountId,
    delta_drops: i64,
) -> Result<TER, TxEngineError> {
    if delta_drops == 0 {
        return Ok(TER::TesSuccess);
    }
    let Some(mut sle) = view.peek(&Keylet::account(account))? else {
        return Ok(TER::TerNoAccount);
    };
    let cur_drops = sle.get_amount(&sf::BALANCE).map_or(0u64, |a| a.mantissa());
    let new_drops = if delta_drops > 0 {
        cur_drops.saturating_add(delta_drops as u64)
    } else {
        let sub = delta_drops.unsigned_abs();
        if cur_drops < sub {
            return Ok(TER::TecUnfundedAmm);
        }
        cur_drops - sub
    };
    sle.set_amount(sf::BALANCE, STAmount::xrp(new_drops)?)?;
    view.update(Keylet::account(account).key, sle)?;
    Ok(TER::TesSuccess)
}

fn create_mptoken_if_missing(
    view: &mut dyn ApplyView,
    mpt_id: &[u8; 24],
    holder: &AccountId,
    flags: u32,
) -> Result<TER, TxEngineError> {
    let iss_k = Keylet::mptoken_issuance(mpt_id);
    if view.read(&iss_k)?.is_none() {
        return Ok(TER::TecObjectNotFound);
    }
    let tok_k = Keylet::mptoken(&iss_k.key, holder);
    if view.read(&tok_k)?.is_some() {
        return Ok(TER::TesSuccess);
    }
    let Some(node) = owner_dir_add(view, holder, tok_k.key)? else {
        return Ok(TER::TecDirFull);
    };
    let mut sle = STObject::new();
    sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())?;
    sle.set_account(sf::ACCOUNT, *holder)?;
    sle.set_h192(sf::MPTOKEN_ISSUANCE_ID, xrpl_codec::Hash192(*mpt_id))?;
    sle.set_u32(sf::FLAGS, flags)?;
    sle.set_u64(sf::OWNER_NODE, node)?;
    view.insert(tok_k.key, sle)?;

    // Increment OwnerCount on `holder`
    let _ = adjust_owner_count(view, holder, 1)?;
    Ok(TER::TesSuccess)
}

fn mark_amm_pool_node(
    view: &mut dyn ApplyView,
    amm_acct: &AccountId,
    issue: &Issue,
) -> Result<(), TxEngineError> {
    match issue {
        Issue::Xrp => Ok(()),
        Issue::Iou { currency, issuer } => {
            if amm_acct == issuer {
                return Ok(());
            }
            let kl = Keylet::ripple_state(amm_acct, issuer, currency);
            if let Some(mut sle) = view.peek(&kl)? {
                let flags = sle.flags();
                if (flags & LSF_AMM_NODE) == 0 {
                    sle.set_u32(sf::FLAGS, flags | LSF_AMM_NODE)?;
                    view.update(kl.key, sle)?;
                }
            }
            Ok(())
        }
        Issue::Mpt { mpt_id } => {
            let iss_k = Keylet::mptoken_issuance(mpt_id);
            let tok_k = Keylet::mptoken(&iss_k.key, amm_acct);
            if let Some(mut sle) = view.peek(&tok_k)? {
                let flags = sle.flags();
                if (flags & LSF_MPT_AMM) == 0 {
                    sle.set_u32(sf::FLAGS, flags | LSF_MPT_AMM)?;
                    view.update(tok_k.key, sle)?;
                }
            }
            Ok(())
        }
    }
}

fn account_send(
    view: &mut dyn ApplyView,
    sender: &AccountId,
    receiver: &AccountId,
    amount: &STAmount,
    amm_acct: &AccountId,
    waive_fee: WaiveFee,
) -> Result<TER, TxEngineError> {
    if sender == receiver || amount.is_zero() {
        return Ok(TER::TesSuccess);
    }
    match amount.issue() {
        Issue::Xrp => {
            let drops = i64::try_from(amount.mantissa())
                .map_err(|_| TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow))?;
            let t1 = adjust_xrp_balance(view, sender, -drops)?;
            if t1 != TER::TesSuccess {
                return Ok(t1);
            }
            adjust_xrp_balance(view, receiver, drops)
        }
        Issue::Mpt { mpt_id } => {
            if receiver == amm_acct {
                let t = create_mptoken_if_missing(view, &mpt_id, amm_acct, LSF_MPT_AMM)?;
                if t != TER::TesSuccess {
                    return Ok(t);
                }
            } else {
                // Ensure receiver's MPToken exists when receiving from AMM (e.g. issuer? issuer doesn't need MPToken; other accounts do if missing? Create if missing for AMMWithdraw/Clawback after reserve check)
                let issuer = mpt_issuer(&mpt_id)?;
                if *receiver != issuer {
                    let iss_k = Keylet::mptoken_issuance(&mpt_id);
                    if view.read(&Keylet::mptoken(&iss_k.key, receiver))?.is_none() {
                        let t = create_mptoken_if_missing(view, &mpt_id, receiver, 0)?;
                        if t != TER::TesSuccess {
                            return Ok(t);
                        }
                    }
                }
            }
            let send_amt = if waive_fee == WaiveFee::No {
                let rate = crate::helpers::mpt_transfer_rate(view, &mpt_id)?;
                multiply_rate(amount, rate as u32, true)?
            } else {
                *amount
            };
            let ter = mpt_send(view, sender, receiver, &send_amt)?;
            if ter != TER::TesSuccess {
                return Ok(ter);
            }
            if receiver == amm_acct {
                mark_amm_pool_node(view, amm_acct, &amount.issue())?;
            }
            Ok(TER::TesSuccess)
        }
        Issue::Iou { currency, issuer } => {
            let amt_with_iss = match *amount {
                STAmount::Iou { value, .. } => STAmount::Iou {
                    value,
                    currency,
                    issuer,
                },
                other => other,
            };
            if *sender == issuer || *receiver == issuer {
                let ter = direct_send_no_fee(view, sender, receiver, &amt_with_iss)?;
                if ter != TER::TesSuccess {
                    return Ok(ter);
                }
            } else {
                let actual = if waive_fee == WaiveFee::Yes {
                    amt_with_iss
                } else {
                    let rate = transfer_rate(view, &issuer)?;
                    multiply_rate(&amt_with_iss, rate, true)?
                };
                // 3rd-party routing through issuer: sender -> issuer (actual), issuer -> receiver (amt_with_iss)
                let t1 = ripple_credit(view, sender, &issuer, &actual)?;
                if t1 != TER::TesSuccess {
                    return Ok(t1);
                }
                let t2 = ripple_credit(view, &issuer, receiver, &amt_with_iss)?;
                if t2 != TER::TesSuccess {
                    return Ok(t2);
                }
            }
            // Mark pool asset RippleState with LSF_AMM_NODE when AMM is not the LP token issuer
            if issuer != *amm_acct && (sender == amm_acct || receiver == amm_acct) {
                mark_amm_pool_node(view, amm_acct, &amount.issue())?;
            }
            Ok(TER::TesSuccess)
        }
    }
}

fn initialize_fee_auction_vote(
    view: &dyn ReadView,
    amm_sle: &mut STObject,
    account: &AccountId,
    lp_issue: Issue,
    trading_fee: u16,
) -> Result<(), TxEngineError> {
    let mut vote_entry = STObject::new();
    vote_entry.set_account(sf::ACCOUNT, *account)?;
    if trading_fee != 0 {
        vote_entry.set_u16(sf::TRADING_FEE, trading_fee)?;
    }
    vote_entry.set_u32(sf::VOTE_WEIGHT, VOTE_WEIGHT_TOTAL)?;
    let mut vote_slots = STArray::new();
    vote_slots.push(sf::VOTE_ENTRY, vote_entry)?;
    amm_sle.set_array(sf::VOTE_SLOTS, vote_slots)?;

    let mut auction_slot = STObject::new();
    auction_slot.set_account(sf::ACCOUNT, *account)?;
    auction_slot.set_u32(
        sf::EXPIRATION,
        view.parent_close_time()
            .saturating_add(AUCTION_TOTAL_TIME_SECS),
    )?;
    auction_slot.set_amount(sf::PRICE, STAmount::zero_for_issue(lp_issue))?;
    let dfee = trading_fee / 10;
    if dfee != 0 {
        auction_slot.set_u16(sf::DISCOUNTED_FEE, dfee)?;
    }
    amm_sle.set_object(sf::AUCTION_SLOT, auction_slot)?;
    Ok(())
}

fn set_amm_trading_fee(amm_sle: &mut STObject, trading_fee: u16) -> Result<(), TxEngineError> {
    if trading_fee != 0 {
        amm_sle.set_u16(sf::TRADING_FEE, trading_fee)?;
    } else {
        let _ = amm_sle.remove(&sf::TRADING_FEE);
    }
    Ok(())
}

/// Checks if `lp_account` is the only liquidity provider in `amm_issue` by scanning AMM `OwnerDir`.
pub fn is_only_liquidity_provider(
    view: &dyn ReadView,
    lp_issue: &Issue,
    lp_account: &AccountId,
) -> Result<bool, TxEngineError> {
    let Issue::Iou {
        currency: lp_cur,
        issuer: amm_acct,
    } = lp_issue
    else {
        return Ok(false);
    };
    let mut lp_lines = 0usize;
    let mut found_self = false;
    dir_for_each(view, &Keylet::owner_dir(amm_acct), |_, sle| {
        if LedgerEntryType::from_u16(sle.get_u16(&sf::LEDGER_ENTRY_TYPE).unwrap_or(0))
            == Some(LedgerEntryType::RippleState)
        {
            let bal = sle.get_amount(&sf::BALANCE);
            if bal.and_then(|a| a.currency()) == Some(*lp_cur) && bal.is_some_and(|a| !a.is_zero())
            {
                lp_lines += 1;
                let low = sle
                    .get_amount(&sf::LOW_LIMIT)
                    .and_then(|a| issue_issuer(&a.issue()));
                let high = sle
                    .get_amount(&sf::HIGH_LIMIT)
                    .and_then(|a| issue_issuer(&a.issue()));
                if low == Some(*lp_account) || high == Some(*lp_account) {
                    found_self = true;
                }
                if lp_lines > 1 {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    })?;
    Ok(lp_lines == 1 && found_self)
}

fn sync_sole_lp_token_balance(
    view: &mut dyn ApplyView,
    lp_holds: &STAmount,
    amm_sle: &mut STObject,
    amm_kl: &Keylet,
    lp_account: &AccountId,
) -> Result<Result<STAmount, TER>, TxEngineError> {
    let Some(lpt_bal) = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE) else {
        return Ok(Err(TER::TecInternal));
    };
    if is_only_liquidity_provider(view, &lp_holds.issue(), lp_account)? {
        let tol = Number::new(1, -3)?;
        if within_relative_distance(
            Number::from_amount(lp_holds),
            Number::from_amount(&lpt_bal),
            tol,
        ) {
            if *lp_holds != lpt_bal {
                amm_sle.set_amount(sf::LP_TOKEN_BALANCE, *lp_holds)?;
                view.update(amm_kl.key, amm_sle.clone())?;
            }
            return Ok(Ok(*lp_holds));
        }
        return Ok(Err(TER::TecAmmInvalidTokens));
    }
    Ok(Ok(lpt_bal))
}

fn verify_and_adjust_lp_token_balance(
    lp_holds: &STAmount,
    lp_tokens_withdraw: &STAmount,
    lpt_amm_balance: &STAmount,
    withdraw_all: bool,
    rules: &Rules,
) -> Result<Result<STAmount, TER>, TxEngineError> {
    if lp_holds.is_zero() {
        return Ok(Err(TER::TecAmmBalance));
    }
    if withdraw_all {
        return Ok(Ok(*lp_holds));
    }
    if lp_tokens_withdraw.is_zero() {
        return Ok(Err(TER::TecAmmInvalidTokens));
    }
    if *lp_tokens_withdraw > *lp_holds {
        return Ok(Err(TER::TecAmmInvalidTokens));
    }
    if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
        if *lp_tokens_withdraw == *lp_holds {
            return Ok(Ok(*lp_holds));
        }
        return Ok(Ok(*lp_tokens_withdraw));
    }
    // Pre-fixAMMv1_3 dust adjustment
    let rem = lp_holds.sub(lp_tokens_withdraw)?;
    if rem.is_zero() {
        return Ok(Ok(*lp_holds));
    }
    let _ = lpt_amm_balance;
    Ok(Ok(*lp_tokens_withdraw))
}

/// Deletes up to 512 AMM trustlines, remaining empty MPTokens, `ltAMM`, its ownerDir, and AMM pseudo-account.
/// Returns `TER::TecIncomplete` if `> 512` `RippleState` trustlines remain (caller's `Sandbox` handling in
/// `transactor.rs` persists the partial `RippleState` deletions cleanly).
pub(crate) fn delete_amm_account(
    view: &mut dyn ApplyView,
    amm_sle: &STObject,
    amm_keylet: &Keylet,
    asset1: &Issue,
    asset2: &Issue,
) -> Result<TER, TxEngineError> {
    let amm_acct = amm_sle
        .get_account(&sf::ACCOUNT)
        .ok_or(TxEngineError::MissingField("Account"))?;
    let amm_owner_dir = Keylet::owner_dir(&amm_acct);

    // Collect RippleState and MPToken entries in AMM's owner directory
    let mut lp_lines = Vec::new();
    let mut pool_lines = Vec::new();
    let mut mptokens = Vec::new();
    let mut more_than_limit = false;
    dir_for_each(view, &amm_owner_dir, |k, sle| {
        if *k == amm_keylet.key {
            return Ok(true);
        }
        match LedgerEntryType::from_u16(sle.get_u16(&sf::LEDGER_ENTRY_TYPE).unwrap_or(0)) {
            Some(LedgerEntryType::RippleState) => {
                if sle.is_flag(LSF_AMM_NODE) {
                    pool_lines.push((*k, sle.clone()));
                } else {
                    lp_lines.push((*k, sle.clone()));
                    if lp_lines.len() > MAX_DELETABLE_AMM_TRUSTLINES {
                        more_than_limit = true;
                        return Ok(false);
                    }
                }
            }
            Some(LedgerEntryType::MPToken) => mptokens.push((*k, sle.clone())),
            _ => {}
        }
        Ok(true)
    })?;

    // Delete LP trustlines first so >512 TecIncomplete replay only sees standard LP lines
    let mut ripple_states = lp_lines;
    ripple_states.extend(pool_lines);
    let more_than_limit = more_than_limit || ripple_states.len() > MAX_DELETABLE_AMM_TRUSTLINES;
    let to_delete_rs = ripple_states.into_iter().take(MAX_DELETABLE_AMM_TRUSTLINES);

    for (_k, sle_rs) in to_delete_rs {
        if sle_rs.is_flag(LSF_AMM_NODE) {
            if !sle_rs.get_amount(&sf::BALANCE).is_none_or(|b| b.is_zero()) {
                return Ok(TER::TecAmmNotEmpty);
            }
            let low = sle_rs
                .get_amount(&sf::LOW_LIMIT)
                .and_then(|a| match a.issue() {
                    Issue::Iou { issuer, .. } => Some(issuer),
                    _ => None,
                })
                .ok_or(TxEngineError::MissingField("LowLimit"))?;
            let high = sle_rs
                .get_amount(&sf::HIGH_LIMIT)
                .and_then(|a| match a.issue() {
                    Issue::Iou { issuer, .. } => Some(issuer),
                    _ => None,
                })
                .ok_or(TxEngineError::MissingField("HighLimit"))?;
            let has_low_res = sle_rs.is_flag(LSF_LOW_RESERVE);
            let has_high_res = sle_rs.is_flag(LSF_HIGH_RESERVE);
            let kept = sle_rs.clone();
            let ter = trust_delete(view, sle_rs, &low, &high)?;
            if ter != TER::TesSuccess {
                return Ok(ter);
            }
            if has_low_res {
                crate::tx::sponsor::release_side_sponsor(view, &low, &kept, &sf::LOW_SPONSOR)?;
            }
            if has_high_res {
                crate::tx::sponsor::release_side_sponsor(view, &high, &kept, &sf::HIGH_SPONSOR)?;
            }
        } else {
            let ter = delete_amm_trust_line(view, sle_rs, Some(&amm_acct))?;
            if ter != TER::TesSuccess {
                return Ok(ter);
            }
        }
    }

    if more_than_limit {
        return Ok(TER::TecIncomplete);
    }

    // Remove pool asset MPTokens held by AMM (must be empty) and decrement AMM OwnerCount
    for (k, sle_mpt) in mptokens {
        let bal = sle_mpt.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
        if bal != 0 {
            return Ok(TER::TecAmmNotEmpty);
        }
        let node = sle_mpt.get_u64(&sf::OWNER_NODE).unwrap_or(0);
        let _ = owner_dir_remove(view, &amm_acct, node, &k, false)?;
        view.erase(k, sle_mpt)?;
        let _ = adjust_owner_count(view, &amm_acct, -1)?;
    }

    // Verify AMM pseudo-account has zero XRP balance before deleting AMM & AccountRoot
    let acct_kl = Keylet::account(&amm_acct);
    if let Some(acct_sle) = view.peek(&acct_kl)? {
        if !acct_sle
            .get_amount(&sf::BALANCE)
            .is_none_or(|b| b.is_zero())
        {
            return Ok(TER::TecAmmNotEmpty);
        }
    }

    // Remove ltAMM from amm_acct ownerDir
    let amm_node = amm_sle.get_u64(&sf::OWNER_NODE).unwrap_or(0);
    let _ = owner_dir_remove(view, &amm_acct, amm_node, &amm_keylet.key, false)?;
    let _ = empty_dir_delete(view, &amm_owner_dir)?;

    // Erase ltAMM SLE
    let fresh_amm = view
        .peek(amm_keylet)?
        .ok_or(TxEngineError::MissingField("AMM"))?;
    view.erase(amm_keylet.key, fresh_amm)?;

    // Erase AMM pseudo-account AccountRoot
    if let Some(acct_sle) = view.peek(&acct_kl)? {
        view.erase(acct_kl.key, acct_sle)?;
    }

    let _ = (asset1, asset2);
    Ok(TER::TesSuccess)
}

fn create_new_lp_trustline_reserve_ok(
    view: &dyn ApplyView,
    lp_acct: &AccountId,
    asset1: &Issue,
    asset2: &Issue,
    amm_acct: &AccountId,
    xrp_spent_drops: u64,
) -> Result<bool, TxEngineError> {
    let lp_cur = lp_token_currency(asset1, asset2);
    if view
        .read(&Keylet::ripple_state(lp_acct, amm_acct, &lp_cur))?
        .is_some()
    {
        // Existing trustline: just verify account isn't short for XRP spend
        if xrp_spent_drops > 0 {
            let liq = xrp_liquid_apply(view, lp_acct, 0)?;
            return Ok(liq >= xrp_spent_drops);
        }
        return Ok(true);
    }
    let liq = xrp_liquid_apply(view, lp_acct, 1)?;
    if xrp_spent_drops == 0 {
        // Matches `AMMDeposit.cpp`: `if (xrpLiquid(view, account, 1) <= beast::kZero) return tecINSUF_RESERVE_LINE`.
        Ok(liq > 0)
    } else {
        Ok(liq >= xrp_spent_drops)
    }
}
