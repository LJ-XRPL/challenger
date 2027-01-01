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
    amm_asset_out, amm_auction_effective_bid_price, amm_auction_time_slot, amm_lp_tokens,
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
                // Matches `rippled` `RippleStateHelpers.cpp::requireAuth`: when the
                // issuer has `lsfRequireAuth` and the account has no trust line,
                // return `tecNO_LINE` (not `tecNO_AUTH`).
                return Ok(TER::TecNoLine);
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
        Issue::Mpt { mpt_id } => is_mpt_authorized(view, account, mpt_id, true),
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
    is_deposited: bool,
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
            if is_deposited {
                let t2 = can_mpt_transfer(view, mpt_id, depositor, amm_acct)?;
                if t2 != TER::TesSuccess {
                    return Ok(t2);
                }
            }
            is_mpt_authorized(view, depositor, mpt_id, true)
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

/// Checks if `lp_account` is the only liquidity provider in `amm_issue` by scanning AMM `OwnerDir`,
/// matching `xrpld` `AMMHelpers.cpp::isOnlyLiquidityProvider` (counting every LP trust line
/// including zero-balance ones, with a 10-page limit).
fn is_only_liquidity_provider_checked(
    view: &dyn ReadView,
    lp_issue: &Issue,
    lp_account: &AccountId,
) -> Result<Result<bool, TER>, TxEngineError> {
    let Issue::Iou {
        issuer: amm_acct, ..
    } = lp_issue
    else {
        return Ok(Ok(false));
    };
    let mut n_lp_token_trust_lines = 0u8;
    let mut n_iou_trust_lines = 0u8;
    let mut n_mpt = 0u8;
    let mut has_amm = false;
    let root = Keylet::owner_dir(amm_acct);
    let mut current_index = root;

    for _ in 0..10u8 {
        let Some(owner_dir) = view.read(&current_index)? else {
            return Ok(Err(TER::TecInternal));
        };
        if let Some(indexes) = owner_dir.get_vector256(&sf::INDEXES) {
            for key in indexes {
                let Some(sle) = view.read(&Keylet::child(*key))? else {
                    return Ok(Err(TER::TecInternal));
                };
                match LedgerEntryType::from_u16(sle.get_u16(&sf::LEDGER_ENTRY_TYPE).unwrap_or(0)) {
                    Some(LedgerEntryType::Amm) => {
                        if has_amm {
                            return Ok(Err(TER::TecInternal));
                        }
                        has_amm = true;
                        continue;
                    }
                    Some(LedgerEntryType::MPToken) => {
                        n_mpt = n_mpt.saturating_add(1);
                        continue;
                    }
                    Some(LedgerEntryType::RippleState) => {}
                    _ => return Ok(Err(TER::TecInternal)),
                }
                let low_limit = sle.get_amount(&sf::LOW_LIMIT);
                let high_limit = sle.get_amount(&sf::HIGH_LIMIT);
                let is_lp_trustline = low_limit.and_then(|a| issue_issuer(&a.issue()))
                    == Some(*lp_account)
                    || high_limit.and_then(|a| issue_issuer(&a.issue())) == Some(*lp_account);
                let is_lp_token_trustline = low_limit.map(|a| a.issue()) == Some(*lp_issue)
                    || high_limit.map(|a| a.issue()) == Some(*lp_issue);

                if is_lp_trustline {
                    if is_lp_token_trustline {
                        n_lp_token_trust_lines = n_lp_token_trust_lines.saturating_add(1);
                        if n_lp_token_trust_lines > 1 {
                            return Ok(Err(TER::TecInternal));
                        }
                    } else {
                        n_iou_trust_lines = n_iou_trust_lines.saturating_add(1);
                        if n_iou_trust_lines > 2 {
                            return Ok(Err(TER::TecInternal));
                        }
                    }
                } else if is_lp_token_trustline {
                    return Ok(Ok(false));
                } else {
                    n_iou_trust_lines = n_iou_trust_lines.saturating_add(1);
                    if n_iou_trust_lines > 2 {
                        return Ok(Err(TER::TecInternal));
                    }
                }
            }
        }
        let next_page = owner_dir.get_u64(&sf::INDEX_NEXT).unwrap_or(0);
        if next_page == 0 {
            if n_lp_token_trust_lines != 1
                || (n_iou_trust_lines == 0 && n_mpt == 0)
                || n_iou_trust_lines > 2
                || n_mpt > 2
                || n_iou_trust_lines.saturating_add(n_mpt) > 2
            {
                return Ok(Err(TER::TecInternal));
            }
            return Ok(Ok(true));
        }
        current_index = Keylet::page(root.key, next_page);
    }
    Ok(Err(TER::TecInternal))
}

/// Checks if `lp_account` is the only liquidity provider in `amm_issue` by scanning AMM `OwnerDir`.
pub fn is_only_liquidity_provider(
    view: &dyn ReadView,
    lp_issue: &Issue,
    lp_account: &AccountId,
) -> Result<bool, TxEngineError> {
    Ok(is_only_liquidity_provider_checked(view, lp_issue, lp_account)?.unwrap_or(false))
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
    let is_only = match is_only_liquidity_provider_checked(view, &lp_holds.issue(), lp_account)? {
        Ok(b) => b,
        Err(ter) => return Ok(Err(ter)),
    };
    if is_only {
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

#[cfg(test)]
pub(super) mod test_helpers {
    use super::*;
    use crate::amendments::{Rules, AMENDMENTS_96};
    use crate::fees::FeeSettings;
    use crate::flags::{ApplyFlags, ASF_DEFAULT_RIPPLE, TF_FULLY_CANONICAL_SIG};
    use crate::helpers::{create_account_root, read_account};
    use crate::tx::apply_transaction;
    use crate::view::OpenView;
    use xrpl_codec::{Currency, TransactionType};
    use xrpl_crypto::{Hash256, KeyType, PublicKey, SecretKey, Seed};

    pub const XRP: u64 = 1_000_000;

    pub struct Acct {
        pub pk: PublicKey,
        pub sk: SecretKey,
        pub id: AccountId,
    }

    pub fn acct(byte: u8) -> Acct {
        let seed = Seed::from_bytes([byte; 16]);
        let (apk, ask) = seed.derive_account_keypair(KeyType::Ed25519).unwrap();
        Acct {
            id: apk.account_id(),
            pk: apk.0,
            sk: ask.as_secret_key().clone(),
        }
    }

    pub fn amm_rules() -> Rules {
        let mut ids: Vec<Hash256> = AMENDMENTS_96.iter().map(|a| a.id).collect();
        for id in [
            feature_ids::AMM,
            feature_ids::FIX_AM_MV1_1,
            feature_ids::FIX_AM_MV1_2,
            feature_ids::FIX_AM_MV1_3,
            feature_ids::AMM_CLAWBACK,
            feature_ids::FIX_AMM_CLAWBACK_ROUNDING,
            feature_ids::FIX_CLEANUP3_2_0,
            feature_ids::FIX_CLEANUP3_3_0,
            feature_ids::FIX_CLEANUP3_4_0,
            feature_ids::FIX_UNIVERSAL_NUMBER,
            feature_ids::MP_TOKENS_V2,
        ] {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        Rules::from_ids(ids)
    }

    pub fn setup_view(accounts: &[(&Acct, u64)]) -> OpenView {
        let mut view = OpenView::genesis(amm_rules(), FeeSettings::default(), true);
        for (a, bal) in accounts {
            let sle = create_account_root(a.id, *bal, 1).unwrap();
            view.raw_insert(Keylet::account(&a.id).key, &sle).unwrap();
        }
        view
    }

    pub fn next_seq(view: &OpenView, a: &AccountId) -> u32 {
        read_account(view, a)
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE)
            .unwrap()
    }

    pub fn base_tx(tt: TransactionType, acct: AccountId, seq: u32, fee: u64) -> STObject {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, tt.as_u16()).unwrap();
        tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(fee).unwrap()).unwrap();
        tx
    }

    pub fn sign_and_apply(view: &mut OpenView, mut tx: STObject, a: &Acct) -> TER {
        xrpl_codec::sign_transaction(&mut tx, &a.pk, &a.sk).unwrap();
        apply_transaction(view, tx, ApplyFlags::NONE).unwrap().ter
    }

    pub fn set_flag(view: &mut OpenView, a: &Acct, flag: u32) {
        let mut tx = base_tx(TransactionType::AccountSet, a.id, next_seq(view, &a.id), 10);
        tx.set_u32(sf::SET_FLAG, flag).unwrap();
        assert_eq!(sign_and_apply(view, tx, a), TER::TesSuccess);
    }

    pub fn trust_and_fund(
        view: &mut OpenView,
        holder: &Acct,
        issuer: &Acct,
        cur: Currency,
        limit: i128,
        amount: i128,
    ) {
        let mut ts = base_tx(
            TransactionType::TrustSet,
            holder.id,
            next_seq(view, &holder.id),
            10,
        );
        ts.set_amount(
            sf::LIMIT_AMOUNT,
            STAmount::iou(limit, 0, cur, issuer.id).unwrap(),
        )
        .unwrap();
        assert_eq!(sign_and_apply(view, ts, holder), TER::TesSuccess);

        if amount > 0 {
            let mut pay = base_tx(
                TransactionType::Payment,
                issuer.id,
                next_seq(view, &issuer.id),
                10,
            );
            pay.set_account(sf::DESTINATION, holder.id).unwrap();
            pay.set_amount(
                sf::AMOUNT,
                STAmount::iou(amount, 0, cur, issuer.id).unwrap(),
            )
            .unwrap();
            assert_eq!(sign_and_apply(view, pay, issuer), TER::TesSuccess);
        }
    }

    pub fn setup_xrp_usd_amm(
        gw: &Acct,
        alice: &Acct,
        extra: &[(&Acct, u64)],
        xrp_drops: u64,
        usd_amt: i128,
        tfee: u16,
    ) -> (OpenView, Issue, Currency, AccountId) {
        let usd = Currency::from_iso("USD").unwrap();
        let usd_issue = Issue::Iou {
            currency: usd,
            issuer: gw.id,
        };
        let mut accts: Vec<(&Acct, u64)> = vec![(gw, 1_000 * XRP), (alice, 5_000 * XRP)];
        accts.extend_from_slice(extra);
        let mut view = setup_view(&accts);
        set_flag(&mut view, gw, ASF_DEFAULT_RIPPLE);
        trust_and_fund(&mut view, alice, gw, usd, 10_000_000, usd_amt * 2);

        let inc = view.fees().reserve_increment_drops;
        let mut create = base_tx(
            TransactionType::AMMCreate,
            alice.id,
            next_seq(&view, &alice.id),
            inc,
        );
        create
            .set_amount(sf::AMOUNT, STAmount::xrp(xrp_drops).unwrap())
            .unwrap();
        create
            .set_amount(sf::AMOUNT2, STAmount::iou(usd_amt, 0, usd, gw.id).unwrap())
            .unwrap();
        create.set_u16(sf::TRADING_FEE, tfee).unwrap();
        assert_eq!(sign_and_apply(&mut view, create, alice), TER::TesSuccess);

        let amm_sle = view
            .read(&Keylet::amm(&Issue::Xrp, &usd_issue))
            .unwrap()
            .unwrap();
        let amm_acct = amm_sle.get_account(&sf::ACCOUNT).unwrap();
        let lp_cur = lp_token_currency(&Issue::Xrp, &usd_issue);
        (view, usd_issue, lp_cur, amm_acct)
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::*;
    use super::*;
    use xrpl_codec::TransactionType;

    #[test]
    fn empty_lp_trustline_is_counted_and_ten_page_limit_enforced() {
        let gw = acct(101);
        let alice = acct(102);
        let bob = acct(103);
        let (mut view, usd_issue, lp_cur, amm_acct) =
            setup_xrp_usd_amm(&gw, &alice, &[(&bob, 1_000 * XRP)], 100 * XRP, 1_000, 0);
        let lp_issue = Issue::Iou {
            currency: lp_cur,
            issuer: amm_acct,
        };

        // Initially alice is the sole LP.
        assert_eq!(
            is_only_liquidity_provider_checked(&view, &lp_issue, &alice.id).unwrap(),
            Ok(true)
        );

        // Bob creates an empty (zero-balance) LP trust line to the AMM.
        let mut ts = base_tx(
            TransactionType::TrustSet,
            bob.id,
            next_seq(&view, &bob.id),
            10,
        );
        ts.set_amount(
            sf::LIMIT_AMOUNT,
            STAmount::iou(1_000, 0, lp_cur, amm_acct).unwrap(),
        )
        .unwrap();
        assert_eq!(sign_and_apply(&mut view, ts, &bob), TER::TesSuccess);

        // xrpld 3.5.0 counts every LP trust line (including zero-balance ones), so alice is
        // no longer considered the sole LP.
        assert_eq!(
            is_only_liquidity_provider_checked(&view, &lp_issue, &alice.id).unwrap(),
            Ok(false)
        );
        assert!(!is_only_liquidity_provider(&view, &lp_issue, &alice.id).unwrap());

        // Verify 10-page limit: chain 11 empty directory pages on a synthetic AMM ownerDir.
        let fake_amm = acct(104).id;
        let fake_lp_issue = Issue::Iou {
            currency: lp_cur,
            issuer: fake_amm,
        };
        let root = Keylet::owner_dir(&fake_amm);
        for page_idx in 0u64..11 {
            let mut dir_node = STObject::new();
            dir_node
                .set_u16(
                    sf::LEDGER_ENTRY_TYPE,
                    LedgerEntryType::DirectoryNode.as_u16(),
                )
                .unwrap();
            dir_node.set_vector256(sf::INDEXES, Vec::new()).unwrap();
            if page_idx < 10 {
                dir_node.set_u64(sf::INDEX_NEXT, page_idx + 1).unwrap();
            }
            view.raw_insert(Keylet::page(root.key, page_idx).key, &dir_node)
                .unwrap();
        }
        assert_eq!(
            is_only_liquidity_provider_checked(&view, &fake_lp_issue, &alice.id).unwrap(),
            Err(TER::TecInternal)
        );
        let _ = usd_issue;
    }

    #[test]
    fn amm_preflights_reject_xrp_exceeding_legal_net() {
        use crate::transactor::run_preflight;
        use crate::ApplyFlags;
        use xrpl_codec::Currency;
        use xrpl_crypto::Hash256;

        let oversized = STAmount::Xrp {
            drops: 100_000_000_000_000_001,
            negative: false,
        };
        let issuer = acct(110).id;
        let usd_cur = Currency::from_iso("USD").unwrap();
        let usd_issue = Issue::Iou {
            currency: usd_cur,
            issuer,
        };
        let usd_amt = STAmount::iou(100, 0, usd_cur, issuer).unwrap();
        let rules_with_fix = Rules::from_ids([feature_ids::AMM, feature_ids::FIX_CLEANUP3_2_0]);
        let rules_without_fix = Rules::from_ids([feature_ids::AMM]);

        let pf = |tx: &STObject, t: &dyn Transactor, rules: &Rules| {
            run_preflight(
                t,
                &PreflightContext {
                    tx,
                    tx_id: Hash256([0x99u8; 32]),
                    rules,
                    flags: ApplyFlags::PREVERIFIED_SIG,
                    network_id: None,
                    parent_batch_id: None,
                },
            )
        };

        // AMMCreate with oversized XRP Amount
        let mut create_tx = base_tx(TransactionType::AMMCreate, acct(111).id, 1, 10);
        create_tx.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        create_tx.set_amount(sf::AMOUNT, oversized).unwrap();
        create_tx.set_amount(sf::AMOUNT2, usd_amt).unwrap();
        create_tx.set_u16(sf::TRADING_FEE, 100).unwrap();
        assert_eq!(
            pf(&create_tx, &AMMCreate, &rules_with_fix),
            TER::TemBadAmount
        );
        assert_eq!(
            pf(&create_tx, &AMMCreate, &rules_without_fix),
            TER::TesSuccess
        );

        // AMMDeposit with oversized XRP Amount / EPrice
        let mut dep_tx = base_tx(TransactionType::AMMDeposit, acct(111).id, 1, 10);
        dep_tx.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        dep_tx.set_u32(sf::FLAGS, TF_LIMIT_LP_TOKEN).unwrap();
        dep_tx.set_issue(sf::ASSET, Issue::Xrp).unwrap();
        dep_tx.set_issue(sf::ASSET2, usd_issue).unwrap();
        dep_tx
            .set_amount(sf::AMOUNT, STAmount::xrp(100).unwrap())
            .unwrap();
        dep_tx.set_amount(sf::E_PRICE, oversized).unwrap();
        assert_eq!(pf(&dep_tx, &AMMDeposit, &rules_with_fix), TER::TemBadAmount);
        assert_eq!(
            pf(&dep_tx, &AMMDeposit, &rules_without_fix),
            TER::TesSuccess
        );

        // AMMWithdraw with oversized XRP Amount
        let mut wd_tx = base_tx(TransactionType::AMMWithdraw, acct(111).id, 1, 10);
        wd_tx.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        wd_tx.set_u32(sf::FLAGS, TF_SINGLE_ASSET).unwrap();
        wd_tx.set_issue(sf::ASSET, Issue::Xrp).unwrap();
        wd_tx.set_issue(sf::ASSET2, usd_issue).unwrap();
        wd_tx.set_amount(sf::AMOUNT, oversized).unwrap();
        assert_eq!(pf(&wd_tx, &AMMWithdraw, &rules_with_fix), TER::TemBadAmount);
        assert_eq!(
            pf(&wd_tx, &AMMWithdraw, &rules_without_fix),
            TER::TesSuccess
        );
    }

    #[test]
    fn amm_deposit_require_auth_returns_tec_no_line_without_trustline_and_tec_no_auth_when_unauth()
    {
        use crate::flags::{
            ASF_DEFAULT_RIPPLE, ASF_REQUIRE_AUTH, TF_FULLY_CANONICAL_SIG, TF_SET_F_AUTH,
        };
        use crate::OpenView;
        use xrpl_codec::Currency;

        let gw = acct(120);
        let alice = acct(121);
        let bob = acct(122);
        let mut view = setup_view(&[
            (&gw, 1_000 * XRP),
            (&alice, 1_000 * XRP),
            (&bob, 1_000 * XRP),
        ]);

        // Enable DefaultRipple and RequireAuth on the IOU issuer before any lines exist.
        let mut set_dr = base_tx(
            TransactionType::AccountSet,
            gw.id,
            next_seq(&view, &gw.id),
            10,
        );
        set_dr.set_u32(sf::SET_FLAG, ASF_DEFAULT_RIPPLE).unwrap();
        assert_eq!(sign_and_apply(&mut view, set_dr, &gw), TER::TesSuccess);

        let mut set_auth = base_tx(
            TransactionType::AccountSet,
            gw.id,
            next_seq(&view, &gw.id),
            10,
        );
        set_auth.set_u32(sf::SET_FLAG, ASF_REQUIRE_AUTH).unwrap();
        assert_eq!(sign_and_apply(&mut view, set_auth, &gw), TER::TesSuccess);

        let usd_cur = Currency::from_iso("USD").unwrap();
        let usd_issue = Issue::Iou {
            currency: usd_cur,
            issuer: gw.id,
        };

        // Alice sets up an authorized USD trustline, receives USD, and creates the XRP/USD AMM.
        let mut alice_ts = base_tx(
            TransactionType::TrustSet,
            alice.id,
            next_seq(&view, &alice.id),
            10,
        );
        alice_ts
            .set_amount(
                sf::LIMIT_AMOUNT,
                STAmount::iou(10_000, 0, usd_cur, gw.id).unwrap(),
            )
            .unwrap();
        assert_eq!(sign_and_apply(&mut view, alice_ts, &alice), TER::TesSuccess);

        let mut auth_alice = base_tx(
            TransactionType::TrustSet,
            gw.id,
            next_seq(&view, &gw.id),
            10,
        );
        auth_alice
            .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SET_F_AUTH)
            .unwrap();
        auth_alice
            .set_amount(
                sf::LIMIT_AMOUNT,
                STAmount::iou(0, 0, usd_cur, alice.id).unwrap(),
            )
            .unwrap();
        assert_eq!(sign_and_apply(&mut view, auth_alice, &gw), TER::TesSuccess);

        let mut pay = base_tx(TransactionType::Payment, gw.id, next_seq(&view, &gw.id), 10);
        pay.set_account(sf::DESTINATION, alice.id).unwrap();
        pay.set_amount(sf::AMOUNT, STAmount::iou(2_000, 0, usd_cur, gw.id).unwrap())
            .unwrap();
        assert_eq!(sign_and_apply(&mut view, pay, &gw), TER::TesSuccess);

        let mut create = base_tx(
            TransactionType::AMMCreate,
            alice.id,
            next_seq(&view, &alice.id),
            2_000_000,
        );
        create
            .set_amount(sf::AMOUNT, STAmount::xrp(100 * XRP).unwrap())
            .unwrap();
        create
            .set_amount(
                sf::AMOUNT2,
                STAmount::iou(1_000, 0, usd_cur, gw.id).unwrap(),
            )
            .unwrap();
        create.set_u16(sf::TRADING_FEE, 0).unwrap();
        assert_eq!(sign_and_apply(&mut view, create, &alice), TER::TesSuccess);

        let make_single_xrp_deposit = |view: &OpenView| {
            let mut dep = base_tx(
                TransactionType::AMMDeposit,
                bob.id,
                next_seq(view, &bob.id),
                10,
            );
            dep.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
                .unwrap();
            dep.set_issue(sf::ASSET, Issue::Xrp).unwrap();
            dep.set_issue(sf::ASSET2, usd_issue).unwrap();
            dep.set_amount(sf::AMOUNT, STAmount::xrp(4 * XRP).unwrap())
                .unwrap();
            dep
        };

        // 1. Bob has NO USD trustline -> must return tecNO_LINE (not tecNO_AUTH).
        let dep1 = make_single_xrp_deposit(&view);
        assert_eq!(sign_and_apply(&mut view, dep1, &bob), TER::TecNoLine);

        // 2. Bob creates a USD trustline, still unauthorized -> must return tecNO_AUTH.
        let mut ts = base_tx(
            TransactionType::TrustSet,
            bob.id,
            next_seq(&view, &bob.id),
            10,
        );
        ts.set_amount(
            sf::LIMIT_AMOUNT,
            STAmount::iou(1_000, 0, usd_cur, gw.id).unwrap(),
        )
        .unwrap();
        assert_eq!(sign_and_apply(&mut view, ts, &bob), TER::TesSuccess);
        let dep2 = make_single_xrp_deposit(&view);
        assert_eq!(sign_and_apply(&mut view, dep2, &bob), TER::TecNoAuth);

        // 3. Issuer authorizes Bob's trustline -> single-asset XRP deposit succeeds.
        let mut auth = base_tx(
            TransactionType::TrustSet,
            gw.id,
            next_seq(&view, &gw.id),
            10,
        );
        auth.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SET_F_AUTH)
            .unwrap();
        auth.set_amount(
            sf::LIMIT_AMOUNT,
            STAmount::iou(0, 0, usd_cur, bob.id).unwrap(),
        )
        .unwrap();
        assert_eq!(sign_and_apply(&mut view, auth, &gw), TER::TesSuccess);
        let dep3 = make_single_xrp_deposit(&view);
        assert_eq!(sign_and_apply(&mut view, dep3, &bob), TER::TesSuccess);
    }
}
