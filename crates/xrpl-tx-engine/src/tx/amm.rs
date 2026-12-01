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
    account_funds, account_holds_mpt, account_reserve_apply, account_reserve_read, can_mpt_trade,
    can_mpt_transfer, delete_amm_trust_line, direct_send_no_fee, empty_dir_delete, is_deep_frozen,
    is_frozen, is_global_frozen, is_individual_frozen, is_mpt_authorized, is_mpt_frozen,
    is_mpt_global_frozen, is_pseudo_account, mpt_send, multiply_rate, read_account, ripple_credit,
    transfer_rate, trust_delete, xrp_liquid, xrp_liquid_apply, FreezeHandling, SpendableHandling,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::amm_math::{
    adjust_amounts_by_lp_tokens, adjust_asset_in_by_tokens, adjust_asset_out_by_tokens,
    adjust_frac_by_tokens, adjust_lp_tokens, amm_asset_in, amm_asset_out,
    amm_auction_effective_bid_price, amm_auction_time_slot, amm_lp_tokens,
    check_amm_precision_loss, fee_mult, fee_mult_half, get_fee, get_rounded_asset,
    get_rounded_asset_cb, get_rounded_lp_tokens, get_rounded_lp_tokens_cb, lp_token_currency,
    lp_token_issue, lp_tokens_in, lp_tokens_out, pseudo_account_address, solve_quadratic_eq,
    within_relative_distance, IsDeposit, Number, AUCTION_TIME_SLOTS, AUCTION_TOTAL_TIME_SECS,
    MAX_AUTH_ACCOUNTS, MAX_DELETABLE_AMM_TRUSTLINES, MAX_VOTE_SLOTS, VOTE_WEIGHT_TOTAL,
};
use crate::view::{ApplyView, ReadView};

/// Maximum AMM trading fee in 1/100_000 units (`1000` = `1%`).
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
                sle_rs.is_flag(LSF_HIGH_AUTH)
            } else {
                sle_rs.is_flag(LSF_LOW_AUTH)
            };
            Ok(if authorized {
                TER::TesSuccess
            } else {
                TER::TecNoAuth
            })
        }
        Issue::Mpt { mpt_id } => is_mpt_authorized(view, account, mpt_id, false),
    }
}

fn check_asset_auth_for_deposit(
    view: &dyn ReadView,
    issue: &Issue,
    depositor: &AccountId,
    amm_acct: &AccountId,
) -> Result<TER, TxEngineError> {
    match issue {
        Issue::Xrp => Ok(TER::TesSuccess),
        Issue::Iou { currency, issuer } => {
            if depositor != issuer {
                let ter = require_auth_asset(view, issue, depositor)?;
                if ter != TER::TesSuccess {
                    return Ok(ter);
                }
            }
            if amm_acct != issuer {
                let Some(sle_iss) = read_account(view, issuer)? else {
                    return Ok(TER::TerNoAccount);
                };
                if sle_iss.is_flag(LSF_REQUIRE_AUTH) {
                    // If AMM already holds a trustline, verify auth; otherwise fail TecNoAuth.
                    let Some(sle_rs) =
                        view.read(&Keylet::ripple_state(amm_acct, issuer, currency))?
                    else {
                        return Ok(TER::TecNoAuth);
                    };
                    let auth = if amm_acct > issuer {
                        sle_rs.is_flag(LSF_HIGH_AUTH)
                    } else {
                        sle_rs.is_flag(LSF_LOW_AUTH)
                    };
                    if !auth {
                        return Ok(TER::TecNoAuth);
                    }
                }
            }
            Ok(TER::TesSuccess)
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
fn delete_amm_account(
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
            let ter = trust_delete(view, sle_rs, &low, &high)?;
            if ter != TER::TesSuccess {
                return Ok(ter);
            }
            if has_low_res {
                let _ = adjust_owner_count(view, &low, -1)?;
            }
            if has_high_res {
                let _ = adjust_owner_count(view, &high, -1)?;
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
    let acct_kl = Keylet::account(&amm_acct);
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

// ---------------------------------------------------------------------------
// 1. AMMCreate (TransactionType = 35)
// ---------------------------------------------------------------------------

/// `AMMCreate` transactor (`tt = 35`) — creates an AMM pool, pseudo-account, initial votes & auction slot.
#[derive(Debug, Clone, Copy, Default)]
pub struct AMMCreate;

impl Transactor for AMMCreate {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::AMM) {
            return TER::TemDisabled;
        }
        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V2) && amm_has_mpt_asset(ctx.tx) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_UNIVERSAL_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(amt1) = ctx.tx.get_amount(&sf::AMOUNT) else {
            return TER::TemBadAmount;
        };
        let Some(amt2) = ctx.tx.get_amount(&sf::AMOUNT2) else {
            return TER::TemBadAmount;
        };
        if invalid_amm_amount(&amt1, false) || invalid_amm_amount(&amt2, false) {
            return TER::TemBadAmount;
        }
        if amt1.issue() == amt2.issue() {
            return TER::TemBadAmmTokens;
        }
        let Some(tfee) = ctx.tx.get_u16(&sf::TRADING_FEE) else {
            return TER::TemBadFee;
        };
        if tfee > TRADING_FEE_MAX {
            return TER::TemBadFee;
        }
        TER::TesSuccess
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        ctx.view.fees().reserve_increment_drops
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TefInternal;
        };
        let Some(amt1) = ctx.tx.get_amount(&sf::AMOUNT) else {
            return TER::TemBadAmount;
        };
        let Some(amt2) = ctx.tx.get_amount(&sf::AMOUNT2) else {
            return TER::TemBadAmount;
        };
        let a1 = amt1.issue();
        let a2 = amt2.issue();

        let amm_kl = Keylet::amm(&a1, &a2);
        match ctx.view.read(&amm_kl) {
            Ok(Some(_)) => return TER::TecDuplicate,
            Ok(None) => {}
            Err(_) => return TER::TefInternal,
        }

        // Verify reserve for new LP trustline (+1 OwnerCount)
        let Ok(Some(acct_sle)) = read_account(ctx.view, &account) else {
            return TER::TerNoAccount;
        };
        let mut xrp_needed = 0u64;
        if let STAmount::Xrp { drops, .. } = amt1 {
            xrp_needed = xrp_needed.saturating_add(drops);
        }
        if let STAmount::Xrp { drops, .. } = amt2 {
            xrp_needed = xrp_needed.saturating_add(drops);
        }
        let Ok(liq_after_line) = xrp_liquid(ctx.view, &account, 1) else {
            return TER::TefInternal;
        };
        if liq_after_line == 0 && xrp_needed == 0 {
            let bal_drops = acct_sle
                .get_amount(&sf::BALANCE)
                .map_or(0u64, |a| a.mantissa());
            if bal_drops < account_reserve_read(ctx.view, &acct_sle, 1) {
                return TER::TecInsufReserveLine;
            }
        }
        if liq_after_line < xrp_needed {
            let Ok(liq_0) = xrp_liquid(ctx.view, &account, 0) else {
                return TER::TefInternal;
            };
            if liq_0 < xrp_needed {
                return TER::TecUnfundedAmm;
            }
            return TER::TecInsufReserveLine;
        }

        for (issue, amt) in [(&a1, &amt1), (&a2, &amt2)] {
            match issue {
                Issue::Xrp => {}
                Issue::Iou { currency, issuer } => {
                    let Ok(Some(iss_sle)) = read_account(ctx.view, issuer) else {
                        return TER::TerNoAccount;
                    };
                    if !iss_sle.is_flag(LSF_DEFAULT_RIPPLE) {
                        return TER::TerNoRipple;
                    }
                    if account != *issuer && iss_sle.is_flag(LSF_REQUIRE_AUTH) {
                        // AMM pseudo-account cannot be pre-authorized when RequireAuth is enabled on issuer
                        return TER::TecNoAuth;
                    }
                    match require_auth_asset(ctx.view, issue, &account) {
                        Ok(TER::TesSuccess) => {}
                        Ok(err) => return err,
                        Err(_) => return TER::TefInternal,
                    }
                    match is_global_frozen(ctx.view, issuer) {
                        Ok(true) => return TER::TecFrozen,
                        Ok(false) => {}
                        Err(_) => return TER::TefInternal,
                    }
                    if account != *issuer {
                        match is_individual_frozen(ctx.view, &account, currency, issuer) {
                            Ok(true) => return TER::TecFrozen,
                            Ok(false) => {}
                            Err(_) => return TER::TefInternal,
                        }
                        match is_deep_frozen(ctx.view, &account, currency, issuer) {
                            Ok(true) => return TER::TecFrozen,
                            Ok(false) => {}
                            Err(_) => return TER::TefInternal,
                        }
                    }
                    if account != *issuer {
                        if let Ok(funds) = amm_pool_holds(ctx.view, &account, issue) {
                            if funds < *amt {
                                return TER::TecUnfundedAmm;
                            }
                        } else {
                            return TER::TefInternal;
                        }
                    }
                    if iss_sle.contains(&sf::AMMID) {
                        return TER::TecAmmInvalidTokens;
                    }
                    if !ctx.view.rules().enabled(&feature_ids::AMM_CLAWBACK)
                        && iss_sle.is_flag(LSF_ALLOW_TRUST_LINE_CLAWBACK)
                    {
                        return TER::TecNoPermission;
                    }
                }
                Issue::Mpt { mpt_id } => {
                    match can_mpt_trade(ctx.view, mpt_id) {
                        Ok(TER::TesSuccess) => {}
                        Ok(err) => return err,
                        Err(_) => return TER::TefInternal,
                    }
                    let Ok(issuer) = mpt_issuer(mpt_id) else {
                        return TER::TemBadMpt;
                    };
                    let iss_k = Keylet::mptoken_issuance(mpt_id);
                    let iss_sle = ctx.view.read(&iss_k).ok().flatten();
                    if let Some(ref iss_obj) = iss_sle {
                        if iss_obj.is_flag(crate::flags::LSF_MPT_REQUIRE_AUTH) {
                            return TER::TecNoAuth;
                        }
                    }
                    if let Ok(TER::TesSuccess) =
                        is_mpt_authorized(ctx.view, &account, mpt_id, false)
                    {
                    } else {
                        return TER::TecNoAuth;
                    }
                    match is_mpt_frozen(ctx.view, &account, mpt_id) {
                        Ok(true) => return TER::TecLocked,
                        Ok(false) => {}
                        Err(_) => return TER::TefInternal,
                    }
                    if let Ok(funds) = account_holds_mpt(
                        ctx.view,
                        &account,
                        mpt_id,
                        FreezeHandling::ZeroIfFrozen,
                        true,
                        SpendableHandling::FullBalance,
                    ) {
                        if funds < *amt {
                            return TER::TecUnfundedAmm;
                        }
                    } else {
                        return TER::TefInternal;
                    }
                    if ctx.view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT) {
                        if pseudo_account_address(ctx.view, &amm_kl.key)
                            .ok()
                            .flatten()
                            .is_none()
                        {
                            return TER::TerAddressCollision;
                        }
                        if read_account(ctx.view, &issuer)
                            .ok()
                            .flatten()
                            .is_some_and(|s| is_pseudo_account(&s))
                        {
                            return TER::TecWrongAsset;
                        }
                    }
                    if !ctx.view.rules().enabled(&feature_ids::AMM_CLAWBACK)
                        && iss_sle
                            .as_ref()
                            .is_some_and(|s| s.is_flag(LSF_MPT_CAN_CLAWBACK))
                    {
                        return TER::TecNoPermission;
                    }
                }
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let amt1 = ctx
            .tx
            .get_amount(&sf::AMOUNT)
            .ok_or(TxEngineError::MissingField("Amount"))?;
        let amt2 = ctx
            .tx
            .get_amount(&sf::AMOUNT2)
            .ok_or(TxEngineError::MissingField("Amount2"))?;
        let tfee = ctx
            .tx
            .get_u16(&sf::TRADING_FEE)
            .ok_or(TxEngineError::MissingField("TradingFee"))?;

        let a1 = amt1.issue();
        let a2 = amt2.issue();
        let amm_kl = Keylet::amm(&a1, &a2);
        if ctx.view.read(&amm_kl)?.is_some() {
            return Ok(TER::TecDuplicate);
        }

        let Some(amm_acct) = pseudo_account_address(ctx.view, &amm_kl.key)? else {
            return Ok(TER::TecDuplicate);
        };

        // Insert pseudo-account AccountRoot
        let mut amm_root = STObject::new();
        amm_root.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())?;
        amm_root.set_account(sf::ACCOUNT, amm_acct)?;
        amm_root.set_amount(sf::BALANCE, STAmount::zero_xrp())?;
        let seqno = if ctx.view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT)
            || ctx.view.rules().enabled(&feature_ids::LENDING_PROTOCOL)
        {
            0
        } else {
            ctx.view.seq()
        };
        amm_root.set_u32(sf::SEQUENCE, seqno)?;
        amm_root.set_u32(
            sf::FLAGS,
            LSF_DISABLE_MASTER | LSF_DEFAULT_RIPPLE | LSF_DEPOSIT_AUTH,
        )?;
        amm_root.set_u32(sf::OWNER_COUNT, 0)?;
        amm_root.set_h256(sf::AMMID, amm_kl.key)?;
        ctx.view.insert(Keylet::account(&amm_acct).key, amm_root)?;

        // Calculate LP tokens
        let lp_issue = lp_token_issue(&a1, &a2, amm_acct);
        let lp_tokens = amm_lp_tokens(&amt1, &amt2, lp_issue, ctx.view.rules())?;
        if lp_tokens.is_zero() {
            return Ok(TER::TecAmmInvalidTokens);
        }

        // Transfer pool assets from creator -> AMM pseudo-account (waiving transfer fees)
        let t1 = account_send(
            ctx.view,
            &account,
            &amm_acct,
            &amt1,
            &amm_acct,
            WaiveFee::Yes,
        )?;
        if t1 != TER::TesSuccess {
            return Ok(t1);
        }
        let t2 = account_send(
            ctx.view,
            &account,
            &amm_acct,
            &amt2,
            &amm_acct,
            WaiveFee::Yes,
        )?;
        if t2 != TER::TesSuccess {
            return Ok(t2);
        }

        // Verify creator still meets XRP reserve after creating LP trustline
        let ok_res =
            create_new_lp_trustline_reserve_ok(ctx.view, &account, &a1, &a2, &amm_acct, 0)?;
        if !ok_res {
            return Ok(TER::TecInsufReserveLine);
        }

        // Issue LP tokens from AMM pseudo-account -> creator
        let t_lp = account_send(
            ctx.view,
            &amm_acct,
            &account,
            &lp_tokens,
            &amm_acct,
            WaiveFee::Yes,
        )?;
        if t_lp != TER::TesSuccess {
            return Ok(t_lp);
        }

        // Insert ltAMM SLE
        let mut amm_sle = STObject::new();
        amm_sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Amm.as_u16())?;
        amm_sle.set_u32(sf::FLAGS, 0)?;
        amm_sle.set_account(sf::ACCOUNT, amm_acct)?;
        let (ord1, ord2) =
            if crate::tx::amm_math::asset_cmp(&a1, &a2) != std::cmp::Ordering::Greater {
                (a1, a2)
            } else {
                (a2, a1)
            };
        amm_sle.set_issue(sf::ASSET, ord1)?;
        amm_sle.set_issue(sf::ASSET2, ord2)?;
        amm_sle.set_amount(sf::LP_TOKEN_BALANCE, lp_tokens)?;
        set_amm_trading_fee(&mut amm_sle, tfee)?;
        initialize_fee_auction_vote(ctx.view, &mut amm_sle, &account, lp_issue, tfee)?;

        let Some(owner_node) = owner_dir_add(ctx.view, &amm_acct, amm_kl.key)? else {
            return Ok(TER::TecDirFull);
        };
        amm_sle.set_u64(sf::OWNER_NODE, owner_node)?;
        ctx.view.insert(amm_kl.key, amm_sle)?;

        Ok(TER::TesSuccess)
    }
}

// ---------------------------------------------------------------------------
// 2. AMMDeposit (TransactionType = 36)
// ---------------------------------------------------------------------------

/// `AMMDeposit` transactor (`tt = 36`) — supports all 6 XLS-30 deposit modes.
#[derive(Debug, Clone, Copy, Default)]
pub struct AMMDeposit;

impl Transactor for AMMDeposit {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::AMM) {
            return TER::TemDisabled;
        }
        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V2) && amm_has_mpt_asset(ctx.tx) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_AMM_DEPOSIT_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };
        let err = invalid_amm_asset_pair(&asset1, &asset2, None);
        if err != TER::TesSuccess {
            return err;
        }

        let sub_tx = ctx.tx.flags() & TF_DEPOSIT_SUB_TX;
        if sub_tx.count_ones() != 1 {
            return TER::TemMalformed;
        }

        let amount = ctx.tx.get_amount(&sf::AMOUNT);
        let amount2 = ctx.tx.get_amount(&sf::AMOUNT2);
        let lp_out = ctx.tx.get_amount(&sf::LP_TOKEN_OUT);
        let eprice = ctx.tx.get_amount(&sf::E_PRICE);
        let tfee = ctx.tx.get_u16(&sf::TRADING_FEE);

        if tfee.is_some() && sub_tx != TF_TWO_ASSET_IF_EMPTY {
            return TER::TemMalformed;
        }
        if let Some(f) = tfee {
            if f > TRADING_FEE_MAX {
                return TER::TemBadFee;
            }
        }

        let pair = Some((&asset1, &asset2));
        if let Some(a) = amount {
            if invalid_amm_amount(&a, sub_tx == TF_LIMIT_LP_TOKEN)
                || invalid_amm_asset(&a.issue(), pair) != TER::TesSuccess
            {
                return TER::TemBadAmount;
            }
        }
        if let Some(a2) = amount2 {
            if invalid_amm_amount(&a2, false)
                || invalid_amm_asset(&a2.issue(), pair) != TER::TesSuccess
            {
                return TER::TemBadAmount;
            }
        }
        if let (Some(a1), Some(a2)) = (amount, amount2) {
            if a1.issue() == a2.issue() {
                return TER::TemBadAmmTokens;
            }
        }
        if let Some(lp) = lp_out {
            if invalid_amm_amount(&lp, false) {
                return TER::TemBadAmmTokens;
            }
            let expected_cur = lp_token_currency(&asset1, &asset2);
            if lp.currency() != Some(expected_cur) {
                return TER::TemBadAmmTokens;
            }
        }
        if let Some(ep) = eprice {
            if invalid_amm_amount(&ep, false) {
                return TER::TemBadAmount;
            }
        }

        match sub_tx {
            TF_LP_TOKEN => {
                if lp_out.is_none() || amount.is_some() || amount2.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_SINGLE_ASSET => {
                if amount.is_none() || amount2.is_some() || lp_out.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_TWO_ASSET => {
                if amount.is_none() || amount2.is_none() || lp_out.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_ONE_ASSET_LP_TOKEN => {
                if amount.is_none() || lp_out.is_none() || amount2.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_LIMIT_LP_TOKEN => {
                if amount.is_none() || eprice.is_none() || amount2.is_some() || lp_out.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_TWO_ASSET_IF_EMPTY => {
                if amount.is_none() || amount2.is_none() || lp_out.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            _ => return TER::TemMalformed,
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TefInternal;
        };
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };
        let amm_kl = Keylet::amm(&asset1, &asset2);
        let Ok(Some(amm_sle)) = ctx.view.read(&amm_kl) else {
            return TER::TerNoAmm;
        };
        let Some(amm_acct) = amm_sle.get_account(&sf::ACCOUNT) else {
            return TER::TecInternal;
        };
        let Some(lpt_bal) = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE) else {
            return TER::TecInternal;
        };

        let sub_tx = ctx.tx.flags() & TF_DEPOSIT_SUB_TX;
        if sub_tx == TF_TWO_ASSET_IF_EMPTY {
            if !lpt_bal.is_zero() {
                return TER::TecAmmNotEmpty;
            }
        } else if lpt_bal.is_zero() {
            return TER::TecAmmEmpty;
        }

        if let Some(lp) = ctx.tx.get_amount(&sf::LP_TOKEN_OUT) {
            if issue_issuer(&lp.issue()) != Some(amm_acct) {
                return TER::TemBadAmmTokens;
            }
        }
        if let Some(ep) = ctx.tx.get_amount(&sf::E_PRICE) {
            if let Some(amt) = ctx.tx.get_amount(&sf::AMOUNT) {
                if ep.issue() != amt.issue() {
                    return TER::TemBadAmount;
                }
            }
        }

        // Check auth & freeze on deposited assets. With `featureAMMClawback` or
        // `fixCleanup3_3_0`, `AMMDeposit` is disallowed if either pool asset is
        // frozen or unauthorized, even for single-asset deposits (`AMMDeposit.cpp`).
        let assets_to_check: Vec<Issue> = if ctx.view.rules().enabled(&feature_ids::AMM_CLAWBACK)
            || ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_3_0)
        {
            vec![asset1, asset2]
        } else {
            match sub_tx {
                TF_LP_TOKEN | TF_TWO_ASSET | TF_TWO_ASSET_IF_EMPTY => vec![asset1, asset2],
                _ => {
                    if let Some(amt) = ctx.tx.get_amount(&sf::AMOUNT) {
                        vec![amt.issue()]
                    } else {
                        vec![asset1, asset2]
                    }
                }
            }
        };
        for iss in &assets_to_check {
            match check_asset_auth_for_deposit(ctx.view, iss, &account, &amm_acct) {
                Ok(TER::TesSuccess) => {}
                Ok(err) => return err,
                Err(_) => return TER::TefInternal,
            }
            match check_freeze_for_deposit(ctx.view, iss, &account, Some(&amm_acct)) {
                Ok(TER::TesSuccess) => {}
                Ok(err) => return err,
                Err(_) => return TER::TefInternal,
            }
        }

        // Check LP token trustline freeze
        let lp_cur = lp_token_currency(&asset1, &asset2);
        match is_frozen(ctx.view, &account, &lp_cur, &amm_acct) {
            Ok(true) => return TER::TecFrozen,
            Ok(false) => {}
            Err(_) => return TER::TefInternal,
        }

        // Check depositor balance for explicit deposit amounts (`AMMDeposit.cpp::preclaim`).
        // Under `tfLPToken`, `Amount`/`Amount2` are minimum bounds rather than exact deposits.
        if (ctx.tx.flags() & TF_LP_TOKEN) == 0 {
            let check_balance = |deposit: &STAmount| -> TER {
                match deposit.issue() {
                    Issue::Xrp => {
                        let has_lp_line = matches!(
                            ctx.view
                                .read(&Keylet::ripple_state(&account, &amm_acct, &lp_cur)),
                            Ok(Some(_))
                        );
                        let extra_owners = i32::from(!has_lp_line);
                        let Ok(liq) = xrp_liquid(ctx.view, &account, extra_owners) else {
                            return TER::TefInternal;
                        };
                        if liq >= deposit.mantissa() {
                            TER::TesSuccess
                        } else if has_lp_line {
                            TER::TecUnfundedAmm
                        } else {
                            TER::TecInsufReserveLine
                        }
                    }
                    issue => {
                        if issue_issuer(&issue) == Some(account) {
                            return TER::TesSuccess;
                        }
                        let Ok(funds) = amm_pool_holds(ctx.view, &account, &issue) else {
                            return TER::TefInternal;
                        };
                        if funds >= *deposit {
                            TER::TesSuccess
                        } else {
                            TER::TecUnfundedAmm
                        }
                    }
                }
            };
            if let Some(amt) = ctx.tx.get_amount(&sf::AMOUNT) {
                let ter = check_balance(&amt);
                if ter != TER::TesSuccess {
                    return ter;
                }
            }
            if let Some(amt2) = ctx.tx.get_amount(&sf::AMOUNT2) {
                let ter = check_balance(&amt2);
                if ter != TER::TesSuccess {
                    return ter;
                }
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let asset1 = ctx
            .tx
            .get_issue(&sf::ASSET)
            .ok_or(TxEngineError::MissingField("Asset"))?;
        let asset2 = ctx
            .tx
            .get_issue(&sf::ASSET2)
            .ok_or(TxEngineError::MissingField("Asset2"))?;
        let amm_kl = Keylet::amm(&asset1, &asset2);
        let mut amm_sle = ctx
            .view
            .peek(&amm_kl)?
            .ok_or(TxEngineError::MissingField("AMM"))?;
        let amm_acct = amm_sle
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;

        let (bal1, bal2, lpt_bal) = amm_holds(
            ctx.view,
            &amm_sle,
            &asset1,
            &asset2,
            FreezeHandling::IgnoreFreeze,
        )?;
        let tfee = get_trading_fee(ctx.view, &amm_sle, &account);
        let sub_tx = ctx.tx.flags() & TF_DEPOSIT_SUB_TX;
        let rules = ctx.view.rules().clone();

        let (dep1, dep2, lp_minted, is_empty_reinit) = match sub_tx {
            TF_TWO_ASSET_IF_EMPTY => {
                if !lpt_bal.is_zero() {
                    return Ok(TER::TecAmmNotEmpty);
                }
                let amt1 = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let amt2 = ctx
                    .tx
                    .get_amount(&sf::AMOUNT2)
                    .ok_or(TxEngineError::MissingField("Amount2"))?;
                let lp_issue = lp_token_issue(&asset1, &asset2, amm_acct);
                let tokens = amm_lp_tokens(&amt1, &amt2, lp_issue, &rules)?;
                if tokens.is_zero() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                let new_fee = ctx.tx.get_u16(&sf::TRADING_FEE).unwrap_or(0);
                set_amm_trading_fee(&mut amm_sle, new_fee)?;
                initialize_fee_auction_vote(ctx.view, &mut amm_sle, &account, lp_issue, new_fee)?;
                (amt1, Some(amt2), tokens, true)
            }
            TF_LP_TOKEN => {
                let lp_out = ctx
                    .tx
                    .get_amount(&sf::LP_TOKEN_OUT)
                    .ok_or(TxEngineError::MissingField("LPTokenOut"))?;
                let tokens_adj = if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                    adjust_lp_tokens(&lpt_bal, &lp_out, IsDeposit::Yes)?
                } else {
                    lp_out
                };
                if tokens_adj.is_zero() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                let frac_st = tokens_adj.div(&lpt_bal, Some(lpt_bal.issue()))?;
                let frac = Number::from_amount(&frac_st);
                let a1 = get_rounded_asset(&rules, &bal1, frac, IsDeposit::Yes)?;
                let a2 = get_rounded_asset(&rules, &bal2, frac, IsDeposit::Yes)?;
                let (a1, a2, tok) = adjust_amounts_by_lp_tokens(
                    &a1,
                    &a2,
                    &lpt_bal,
                    &tokens_adj,
                    IsDeposit::Yes,
                    &rules,
                )?;
                if tok.is_zero() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                (a1, Some(a2), tok, false)
            }
            TF_TWO_ASSET => {
                let amt1 = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let amt2 = ctx
                    .tx
                    .get_amount(&sf::AMOUNT2)
                    .ok_or(TxEngineError::MissingField("Amount2"))?;
                let (b1, b2) = if amt1.issue() == bal1.issue() {
                    (bal1, bal2)
                } else {
                    (bal2, bal1)
                };
                // Try matching on amt1 first
                let mut frac = Number::from_amount(&amt1) / Number::from_amount(&b1);
                let mut tok = get_rounded_lp_tokens(&rules, &lpt_bal, frac, IsDeposit::Yes)?;
                if tok.is_zero() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                frac = adjust_frac_by_tokens(&rules, &lpt_bal, &tok, frac);
                let a2_calc = get_rounded_asset(&rules, &b2, frac, IsDeposit::Yes)?;
                if a2_calc <= amt2 {
                    let (d1, d2, tok_f) = adjust_amounts_by_lp_tokens(
                        &amt1,
                        &a2_calc,
                        &lpt_bal,
                        &tok,
                        IsDeposit::Yes,
                        &rules,
                    )?;
                    if tok_f.is_zero() {
                        return Ok(TER::TecAmmInvalidTokens);
                    }
                    (d1, Some(d2), tok_f, false)
                } else {
                    // Match on amt2
                    let mut frac2 = Number::from_amount(&amt2) / Number::from_amount(&b2);
                    tok = get_rounded_lp_tokens(&rules, &lpt_bal, frac2, IsDeposit::Yes)?;
                    if tok.is_zero() {
                        return Ok(TER::TecAmmInvalidTokens);
                    }
                    frac2 = adjust_frac_by_tokens(&rules, &lpt_bal, &tok, frac2);
                    let a1_calc = get_rounded_asset(&rules, &b1, frac2, IsDeposit::Yes)?;
                    if a1_calc > amt1 {
                        return Ok(TER::TecAmmFailed);
                    }
                    let (d1, d2, tok_f) = adjust_amounts_by_lp_tokens(
                        &a1_calc,
                        &amt2,
                        &lpt_bal,
                        &tok,
                        IsDeposit::Yes,
                        &rules,
                    )?;
                    if tok_f.is_zero() {
                        return Ok(TER::TecAmmInvalidTokens);
                    }
                    (d1, Some(d2), tok_f, false)
                }
            }
            TF_SINGLE_ASSET => {
                let amt = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let bal = if amt.issue() == bal1.issue() {
                    bal1
                } else {
                    bal2
                };
                let raw_tokens = lp_tokens_out(&bal, &amt, &lpt_bal, tfee, &rules)?;
                let tokens = if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                    crate::tx::amm_math::adjust_lp_tokens(&lpt_bal, &raw_tokens, IsDeposit::Yes)?
                } else {
                    raw_tokens
                };
                if tokens.is_zero() {
                    return Ok(if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                        TER::TecAmmInvalidTokens
                    } else {
                        TER::TecAmmFailed
                    });
                }
                let (tokens_adj, amt_adj) =
                    adjust_asset_in_by_tokens(&rules, &bal, &amt, &lpt_bal, &tokens, tfee)?;
                if tokens_adj.is_zero() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                (amt_adj, None, tokens_adj, false)
            }
            TF_ONE_ASSET_LP_TOKEN => {
                let amt = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let lp_out = ctx
                    .tx
                    .get_amount(&sf::LP_TOKEN_OUT)
                    .ok_or(TxEngineError::MissingField("LPTokenOut"))?;
                let bal = if amt.issue() == bal1.issue() {
                    bal1
                } else {
                    bal2
                };
                if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                    // Match `AMMDeposit::singleDepositTokens` (`AMMDeposit.cpp:920-926`):
                    // adjust `lp_out` via `adjustLPTokensOut` first under `fixAMMv1_3`.
                    let tokens_adj = adjust_lp_tokens(&lpt_bal, &lp_out, IsDeposit::Yes)?;
                    if tokens_adj.is_zero() {
                        return Ok(TER::TecAmmInvalidTokens);
                    }
                    let dep_amt = amm_asset_in(&bal, &lpt_bal, &tokens_adj, tfee, &rules)?;
                    if dep_amt > amt || dep_amt.is_zero() {
                        return Ok(TER::TecAmmFailed);
                    }
                    (dep_amt, None, tokens_adj, false)
                } else {
                    let dep_amt = amm_asset_in(&bal, &lpt_bal, &lp_out, tfee, &rules)?;
                    if dep_amt > amt || dep_amt.is_zero() {
                        return Ok(TER::TecAmmFailed);
                    }
                    let (tokens_adj, amt_adj) =
                        adjust_asset_in_by_tokens(&rules, &bal, &amt, &lpt_bal, &lp_out, tfee)?;
                    if tokens_adj.is_zero() || amt_adj > amt {
                        return Ok(TER::TecAmmFailed);
                    }
                    (amt_adj, None, tokens_adj, false)
                }
            }
            TF_LIMIT_LP_TOKEN => {
                let amt = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let ep_max = ctx
                    .tx
                    .get_amount(&sf::E_PRICE)
                    .ok_or(TxEngineError::MissingField("EPrice"))?;
                let bal = if amt.issue() == bal1.issue() {
                    bal1
                } else {
                    bal2
                };
                if !amt.is_zero() {
                    let raw_tokens = lp_tokens_out(&bal, &amt, &lpt_bal, tfee, &rules)?;
                    let tokens = if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                        crate::tx::amm_math::adjust_lp_tokens(
                            &lpt_bal,
                            &raw_tokens,
                            IsDeposit::Yes,
                        )?
                    } else {
                        raw_tokens
                    };
                    if tokens.is_zero() {
                        return Ok(if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                            TER::TecAmmInvalidTokens
                        } else {
                            TER::TecAmmFailed
                        });
                    }
                    let (tokens_adj, amt_adj) =
                        adjust_asset_in_by_tokens(&rules, &bal, &amt, &lpt_bal, &tokens, tfee)?;
                    if tokens_adj.is_zero() {
                        return Ok(TER::TecAmmInvalidTokens);
                    }
                    let ep = Number::from_amount(&amt_adj) / Number::from_amount(&tokens_adj);
                    if ep <= Number::from_amount(&ep_max) {
                        (amt_adj, None, tokens_adj, false)
                    } else {
                        // Solve quadratic for max deposit satisfying assetIn / lpTokensOut <= ePrice
                        let Some((a, t)) =
                            solve_deposit_eprice(&bal, &lpt_bal, &ep_max, tfee, &rules)?
                        else {
                            return Ok(TER::TecAmmFailed);
                        };
                        if a > amt {
                            return Ok(TER::TecAmmFailed);
                        }
                        (a, None, t, false)
                    }
                } else {
                    let Some((a, t)) = solve_deposit_eprice(&bal, &lpt_bal, &ep_max, tfee, &rules)?
                    else {
                        return Ok(TER::TecAmmFailed);
                    };
                    (a, None, t, false)
                }
            }
            _ => return Ok(TER::TemMalformed),
        };

        // Check depositor funds for dep1 and dep2
        for amt_dep in [Some(dep1), dep2].into_iter().flatten() {
            let funds = match amt_dep.issue() {
                Issue::Xrp => {
                    let liq = xrp_liquid_apply(ctx.view, &account, 0)?;
                    STAmount::xrp(liq)?
                }
                Issue::Mpt { mpt_id } => account_holds_mpt(
                    ctx.view,
                    &account,
                    &mpt_id,
                    FreezeHandling::ZeroIfFrozen,
                    true,
                    SpendableHandling::FullBalance,
                )?,
                Issue::Iou { .. } => {
                    account_funds(ctx.view, &account, &amt_dep, FreezeHandling::ZeroIfFrozen)?
                }
            };
            if funds < amt_dep {
                return Ok(TER::TecUnfundedAmm);
            }
        }

        // Compute total XRP spent to verify new LP trustline reserve
        let mut xrp_spent = 0u64;
        if let STAmount::Xrp { drops, .. } = dep1 {
            xrp_spent = xrp_spent.saturating_add(drops);
        }
        if let Some(STAmount::Xrp { drops, .. }) = dep2 {
            xrp_spent = xrp_spent.saturating_add(drops);
        }
        if !create_new_lp_trustline_reserve_ok(
            ctx.view, &account, &asset1, &asset2, &amm_acct, xrp_spent,
        )? {
            return Ok(TER::TecInsufReserveLine);
        }

        // Transfer assets depositor -> AMM (waive transfer fee)
        let r1 = account_send(
            ctx.view,
            &account,
            &amm_acct,
            &dep1,
            &amm_acct,
            WaiveFee::Yes,
        )?;
        if r1 != TER::TesSuccess {
            return Ok(r1);
        }
        if let Some(d2) = dep2 {
            let r2 = account_send(ctx.view, &account, &amm_acct, &d2, &amm_acct, WaiveFee::Yes)?;
            if r2 != TER::TesSuccess {
                return Ok(r2);
            }
        }

        // Issue LP tokens AMM -> depositor
        let r_lp = account_send(
            ctx.view,
            &amm_acct,
            &account,
            &lp_minted,
            &amm_acct,
            WaiveFee::Yes,
        )?;
        if r_lp != TER::TesSuccess {
            return Ok(r_lp);
        }

        let new_lpt = lpt_bal.add(&lp_minted)?;
        amm_sle.set_amount(sf::LP_TOKEN_BALANCE, new_lpt)?;
        ctx.view.update(amm_kl.key, amm_sle)?;

        if !is_empty_reinit
            && rules.enabled(&feature_ids::FIX_CLEANUP3_3_0)
            && rules.enabled(&feature_ids::FIX_AM_MV1_3)
        {
            let nb1 = amm_pool_holds(ctx.view, &amm_acct, &asset1)?;
            let nb2 = amm_pool_holds(ctx.view, &amm_acct, &asset2)?;
            let pcheck = check_amm_precision_loss(&nb1, &nb2, &new_lpt);
            if pcheck != TER::TesSuccess {
                return Ok(pcheck);
            }
        }

        Ok(TER::TesSuccess)
    }
}

fn solve_deposit_eprice(
    bal: &STAmount,
    lpt_bal: &STAmount,
    ep_max: &STAmount,
    tfee: u16,
    rules: &Rules,
) -> Result<Option<(STAmount, STAmount)>, TxEngineError> {
    let f1 = fee_mult(tfee);
    let f2 = fee_mult_half(tfee) / f1;
    let b_num = Number::from_amount(bal);
    let lpt_num = Number::from_amount(lpt_bal);
    let ep_num = Number::from_amount(ep_max);
    let c = f1 * b_num / (ep_num * lpt_num);
    let d = f1 + c * f2 - c;
    let a1 = c * c;
    let b1 = c * c * f2 * f2 + Number::TWO * c - d * d;
    let c1 = Number::TWO * c * f2 * f2 + Number::ONE - Number::TWO * d * f2;
    let amt_dep = get_rounded_asset_cb(
        rules,
        || Ok(f1 * b_num * solve_quadratic_eq(a1, b1, c1, RoundingMode::ToNearest)?),
        bal,
        |rm| {
            let q = solve_quadratic_eq(a1, b1, c1, rm)?;
            f1.mul_round(b_num.mul_round(q, rm)?, rm)
        },
        IsDeposit::Yes,
    )?;
    if amt_dep.is_zero() || amt_dep.is_negative() {
        return Ok(None);
    }
    let tokens = lp_tokens_out(bal, &amt_dep, lpt_bal, tfee, rules)?;
    if tokens.is_zero() {
        return Ok(None);
    }
    let (tokens_adj, amt_adj) =
        adjust_asset_in_by_tokens(rules, bal, &amt_dep, lpt_bal, &tokens, tfee)?;
    if tokens_adj.is_zero() {
        return Ok(None);
    }
    Ok(Some((amt_adj, tokens_adj)))
}

// ---------------------------------------------------------------------------
// 3. AMMWithdraw (TransactionType = 37)
// ---------------------------------------------------------------------------

/// `AMMWithdraw` transactor (`tt = 37`) — supports all 7 XLS-30 withdrawal modes and empty pool deletion.
#[derive(Debug, Clone, Copy, Default)]
pub struct AMMWithdraw;

impl Transactor for AMMWithdraw {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::AMM) {
            return TER::TemDisabled;
        }
        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V2) && amm_has_mpt_asset(ctx.tx) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_AMM_WITHDRAW_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };
        let err = invalid_amm_asset_pair(&asset1, &asset2, None);
        if err != TER::TesSuccess {
            return err;
        }

        let sub_tx = ctx.tx.flags() & TF_WITHDRAW_SUB_TX;
        if sub_tx.count_ones() != 1 {
            return TER::TemMalformed;
        }

        let amount = ctx.tx.get_amount(&sf::AMOUNT);
        let amount2 = ctx.tx.get_amount(&sf::AMOUNT2);
        let lp_in = ctx.tx.get_amount(&sf::LP_TOKEN_IN);
        let eprice = ctx.tx.get_amount(&sf::E_PRICE);

        let pair = Some((&asset1, &asset2));
        let zero_amt_ok = matches!(
            sub_tx,
            TF_ONE_ASSET_WITHDRAW_ALL | TF_ONE_ASSET_LP_TOKEN | TF_LIMIT_LP_TOKEN
        );
        if let Some(a) = amount {
            if invalid_amm_amount(&a, zero_amt_ok)
                || invalid_amm_asset(&a.issue(), pair) != TER::TesSuccess
            {
                return TER::TemBadAmount;
            }
        }
        if let Some(a2) = amount2 {
            if invalid_amm_amount(&a2, false)
                || invalid_amm_asset(&a2.issue(), pair) != TER::TesSuccess
            {
                return TER::TemBadAmount;
            }
        }
        if let (Some(a1), Some(a2)) = (amount, amount2) {
            if a1.issue() == a2.issue() {
                return TER::TemBadAmmTokens;
            }
        }
        if let Some(lp) = lp_in {
            if invalid_amm_amount(&lp, false) {
                return TER::TemBadAmmTokens;
            }
            if lp.currency() != Some(lp_token_currency(&asset1, &asset2)) {
                return TER::TemBadAmmTokens;
            }
        }
        if let Some(ep) = eprice {
            if invalid_amm_amount(&ep, false) {
                return TER::TemBadAmount;
            }
        }

        match sub_tx {
            TF_LP_TOKEN => {
                if lp_in.is_none() || amount.is_some() || amount2.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_WITHDRAW_ALL => {
                if lp_in.is_some() || amount.is_some() || amount2.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_ONE_ASSET_WITHDRAW_ALL => {
                if amount.is_none() || amount2.is_some() || lp_in.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_SINGLE_ASSET => {
                if amount.is_none() || amount2.is_some() || lp_in.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_TWO_ASSET => {
                if amount.is_none() || amount2.is_none() || lp_in.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_ONE_ASSET_LP_TOKEN => {
                if amount.is_none() || lp_in.is_none() || amount2.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_LIMIT_LP_TOKEN => {
                if amount.is_none() || eprice.is_none() || amount2.is_some() || lp_in.is_some() {
                    return TER::TemMalformed;
                }
            }
            _ => return TER::TemMalformed,
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TefInternal;
        };
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };
        let amm_kl = Keylet::amm(&asset1, &asset2);
        let Ok(Some(amm_sle)) = ctx.view.read(&amm_kl) else {
            return TER::TerNoAmm;
        };
        let Some(amm_acct) = amm_sle.get_account(&sf::ACCOUNT) else {
            return TER::TecInternal;
        };
        let Some(lpt_bal) = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE) else {
            return TER::TecInternal;
        };
        if lpt_bal.is_zero() {
            return TER::TecAmmEmpty;
        }

        if let Some(lp) = ctx.tx.get_amount(&sf::LP_TOKEN_IN) {
            if issue_issuer(&lp.issue()) != Some(amm_acct) {
                return TER::TemBadAmmTokens;
            }
        }
        if let Some(ep) = ctx.tx.get_amount(&sf::E_PRICE) {
            if ep.currency() != Some(lp_token_currency(&asset1, &asset2))
                || issue_issuer(&ep.issue()) != Some(amm_acct)
            {
                return TER::TemBadAmmTokens;
            }
        }

        let Ok(lp_holds) = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &account, false)
        else {
            return TER::TefInternal;
        };
        if lp_holds.is_zero() {
            return TER::TecAmmBalance;
        }

        let sub_tx = ctx.tx.flags() & TF_WITHDRAW_SUB_TX;
        let assets_to_check: Vec<Issue> = match sub_tx {
            TF_LP_TOKEN | TF_WITHDRAW_ALL | TF_TWO_ASSET => vec![asset1, asset2],
            _ => {
                if let Some(amt) = ctx.tx.get_amount(&sf::AMOUNT) {
                    vec![amt.issue()]
                } else {
                    vec![asset1, asset2]
                }
            }
        };

        for iss in &assets_to_check {
            match check_freeze_for_withdraw(ctx.view, iss, &account, &amm_acct) {
                Ok(TER::TesSuccess) => {}
                Ok(err) => return err,
                Err(_) => return TER::TefInternal,
            }
            // Auth check for recipient when withdrawing non-XRP asset
            match iss {
                Issue::Xrp => {}
                Issue::Iou { .. } => match require_auth_asset(ctx.view, iss, &account) {
                    Ok(TER::TesSuccess) => {}
                    Ok(err) => return err,
                    Err(_) => return TER::TefInternal,
                },
                Issue::Mpt { mpt_id } => {
                    match is_mpt_authorized(ctx.view, &account, mpt_id, false) {
                        Ok(TER::TesSuccess) => {}
                        Ok(err) => return err,
                        Err(_) => return TER::TefInternal,
                    }
                }
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let asset1 = ctx
            .tx
            .get_issue(&sf::ASSET)
            .ok_or(TxEngineError::MissingField("Asset"))?;
        let asset2 = ctx
            .tx
            .get_issue(&sf::ASSET2)
            .ok_or(TxEngineError::MissingField("Asset2"))?;
        let amm_kl = Keylet::amm(&asset1, &asset2);
        let mut amm_sle = ctx
            .view
            .peek(&amm_kl)?
            .ok_or(TxEngineError::MissingField("AMM"))?;
        let amm_acct = amm_sle
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;

        let (bal1, bal2, lpt_bal_raw) = amm_holds(
            ctx.view,
            &amm_sle,
            &asset1,
            &asset2,
            FreezeHandling::IgnoreFreeze,
        )?;
        let lp_holds = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &account, false)?;
        let lpt_bal =
            match sync_sole_lp_token_balance(ctx.view, &lp_holds, &mut amm_sle, &amm_kl, &account)?
            {
                Ok(b) => b,
                Err(e) => return Ok(e),
            };
        let _ = lpt_bal_raw;
        let tfee = get_trading_fee(ctx.view, &amm_sle, &account);
        let sub_tx = ctx.tx.flags() & TF_WITHDRAW_SUB_TX;
        let rules = ctx.view.rules().clone();

        let (w1, w2_opt, lp_burn): (STAmount, Option<STAmount>, STAmount) = match sub_tx {
            TF_WITHDRAW_ALL => {
                let tok = match verify_and_adjust_lp_token_balance(
                    &lp_holds, &lp_holds, &lpt_bal, true, &rules,
                )? {
                    Ok(t) => t,
                    Err(e) => return Ok(e),
                };
                if tok == lpt_bal {
                    (bal1, Some(bal2), tok)
                } else {
                    let frac_st = tok.div(&lpt_bal, Some(lpt_bal.issue()))?;
                    let frac = Number::from_amount(&frac_st);
                    let a1 = get_rounded_asset(&rules, &bal1, frac, IsDeposit::No)?;
                    let a2 = get_rounded_asset(&rules, &bal2, frac, IsDeposit::No)?;
                    (a1, Some(a2), tok)
                }
            }
            TF_LP_TOKEN => {
                let lp_in = ctx
                    .tx
                    .get_amount(&sf::LP_TOKEN_IN)
                    .ok_or(TxEngineError::MissingField("LPTokenIn"))?;
                let tok = match verify_and_adjust_lp_token_balance(
                    &lp_holds, &lp_in, &lpt_bal, false, &rules,
                )? {
                    Ok(t) => t,
                    Err(e) => return Ok(e),
                };
                if tok == lpt_bal {
                    (bal1, Some(bal2), tok)
                } else {
                    let frac_st = tok.div(&lpt_bal, Some(lpt_bal.issue()))?;
                    let frac = Number::from_amount(&frac_st);
                    let a1 = get_rounded_asset(&rules, &bal1, frac, IsDeposit::No)?;
                    let a2 = get_rounded_asset(&rules, &bal2, frac, IsDeposit::No)?;
                    let (a1, a2, tok_f) = adjust_amounts_by_lp_tokens(
                        &a1,
                        &a2,
                        &lpt_bal,
                        &tok,
                        IsDeposit::No,
                        &rules,
                    )?;
                    if tok_f.is_zero() {
                        return Ok(TER::TecAmmInvalidTokens);
                    }
                    (a1, Some(a2), tok_f)
                }
            }
            TF_TWO_ASSET => {
                let amt1 = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let amt2 = ctx
                    .tx
                    .get_amount(&sf::AMOUNT2)
                    .ok_or(TxEngineError::MissingField("Amount2"))?;
                let (b1, b2) = if amt1.issue() == bal1.issue() {
                    (bal1, bal2)
                } else {
                    (bal2, bal1)
                };
                if amt1 >= b1
                    && amt2 >= b2
                    && is_only_liquidity_provider(ctx.view, &lp_holds.issue(), &account)?
                {
                    (b1, Some(b2), lpt_bal)
                } else {
                    let mut frac = Number::from_amount(&amt1) / Number::from_amount(&b1);
                    let mut tok = get_rounded_lp_tokens(&rules, &lpt_bal, frac, IsDeposit::No)?;
                    if tok.is_zero() {
                        return Ok(TER::TecAmmInvalidTokens);
                    }
                    frac = adjust_frac_by_tokens(&rules, &lpt_bal, &tok, frac);
                    let a2_calc = get_rounded_asset(&rules, &b2, frac, IsDeposit::No)?;
                    if a2_calc <= amt2 {
                        if tok > lp_holds {
                            return Ok(TER::TecAmmInvalidTokens);
                        }
                        let (w1, w2, tok_f) = adjust_amounts_by_lp_tokens(
                            &amt1,
                            &a2_calc,
                            &lpt_bal,
                            &tok,
                            IsDeposit::No,
                            &rules,
                        )?;
                        if tok_f.is_zero() || tok_f > lp_holds {
                            return Ok(TER::TecAmmInvalidTokens);
                        }
                        (w1, Some(w2), tok_f)
                    } else {
                        let mut frac2 = Number::from_amount(&amt2) / Number::from_amount(&b2);
                        tok = get_rounded_lp_tokens(&rules, &lpt_bal, frac2, IsDeposit::No)?;
                        if tok.is_zero() || tok > lp_holds {
                            return Ok(TER::TecAmmInvalidTokens);
                        }
                        frac2 = adjust_frac_by_tokens(&rules, &lpt_bal, &tok, frac2);
                        let a1_calc = get_rounded_asset(&rules, &b1, frac2, IsDeposit::No)?;
                        if a1_calc > amt1 {
                            return Ok(TER::TecAmmFailed);
                        }
                        let (w1, w2, tok_f) = adjust_amounts_by_lp_tokens(
                            &a1_calc,
                            &amt2,
                            &lpt_bal,
                            &tok,
                            IsDeposit::No,
                            &rules,
                        )?;
                        if tok_f.is_zero() || tok_f > lp_holds {
                            return Ok(TER::TecAmmInvalidTokens);
                        }
                        (w1, Some(w2), tok_f)
                    }
                }
            }
            TF_ONE_ASSET_WITHDRAW_ALL => {
                let amt_min = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let bal = if amt_min.issue() == bal1.issue() {
                    bal1
                } else {
                    bal2
                };
                let tok = lp_holds;
                let a_out = if tok == lpt_bal {
                    // Cannot drain whole pool single-sided while other asset remains non-zero
                    let other_bal = if amt_min.issue() == bal1.issue() {
                        bal2
                    } else {
                        bal1
                    };
                    if !other_bal.is_zero() {
                        return Ok(TER::TecAmmBalance);
                    }
                    bal
                } else {
                    amm_asset_out(&bal, &lpt_bal, &tok, tfee, &rules)?
                };
                if a_out.is_zero() || a_out < amt_min {
                    return Ok(TER::TecAmmFailed);
                }
                (a_out, None, tok)
            }
            TF_SINGLE_ASSET => {
                let amt = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let bal = if amt.issue() == bal1.issue() {
                    bal1
                } else {
                    bal2
                };
                if amt > bal {
                    return Ok(TER::TecAmmFailed);
                }
                let raw_tokens = lp_tokens_in(&bal, &amt, &lpt_bal, tfee, &rules)?;
                let tokens = if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                    crate::tx::amm_math::adjust_lp_tokens(&lpt_bal, &raw_tokens, IsDeposit::No)?
                } else {
                    raw_tokens
                };
                if tokens.is_zero() {
                    return Ok(if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                        TER::TecAmmInvalidTokens
                    } else {
                        TER::TecAmmFailed
                    });
                }
                let (tokens_adj, amt_adj) =
                    adjust_asset_out_by_tokens(&rules, &bal, &amt, &lpt_bal, &tokens, tfee)?;
                if tokens_adj.is_zero() || tokens_adj > lp_holds {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                if tokens_adj == lpt_bal {
                    let other_bal = if amt.issue() == bal1.issue() {
                        bal2
                    } else {
                        bal1
                    };
                    if !other_bal.is_zero() {
                        return Ok(TER::TecAmmBalance);
                    }
                }
                (amt_adj, None, tokens_adj)
            }
            TF_ONE_ASSET_LP_TOKEN => {
                let amt_min = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let lp_in = ctx
                    .tx
                    .get_amount(&sf::LP_TOKEN_IN)
                    .ok_or(TxEngineError::MissingField("LPTokenIn"))?;
                let tok = match verify_and_adjust_lp_token_balance(
                    &lp_holds, &lp_in, &lpt_bal, false, &rules,
                )? {
                    Ok(t) => t,
                    Err(e) => return Ok(e),
                };
                let bal = if amt_min.issue() == bal1.issue() {
                    bal1
                } else {
                    bal2
                };
                if tok == lpt_bal {
                    let other_bal = if amt_min.issue() == bal1.issue() {
                        bal2
                    } else {
                        bal1
                    };
                    if !other_bal.is_zero() {
                        return Ok(TER::TecAmmBalance);
                    }
                }
                let a_out = amm_asset_out(&bal, &lpt_bal, &tok, tfee, &rules)?;
                if a_out.is_zero() || (!amt_min.is_zero() && a_out < amt_min) {
                    return Ok(TER::TecAmmFailed);
                }
                (a_out, None, tok)
            }
            TF_LIMIT_LP_TOKEN => {
                let amt_min = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let ep_max = ctx
                    .tx
                    .get_amount(&sf::E_PRICE)
                    .ok_or(TxEngineError::MissingField("EPrice"))?;
                let bal = if amt_min.issue() == bal1.issue() {
                    bal1
                } else {
                    bal2
                };
                let b_num = Number::from_amount(&bal);
                let lpt_num = Number::from_amount(&lpt_bal);
                let ep_num = Number::from_amount(&ep_max);
                let f = get_fee(tfee);
                let ae = b_num * ep_num;
                let denom = lpt_num * f - ae;
                if denom.is_zero() {
                    return Ok(TER::TecAmmFailed);
                }
                let num_factor = lpt_num + ae * (f - Number::TWO);
                let tok_calc = get_rounded_lp_tokens_cb(
                    &rules,
                    || Ok(lpt_num * num_factor / denom),
                    &lpt_bal,
                    |rm| lpt_num.mul_round(num_factor.div_round(denom, rm)?, rm),
                    IsDeposit::No,
                )?;
                if tok_calc.is_zero() || tok_calc.is_negative() || tok_calc > lp_holds {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                let a_out = get_rounded_asset_cb(
                    &rules,
                    || Ok(Number::from_amount(&tok_calc) / ep_num),
                    &amt_min,
                    |rm| Number::from_amount(&tok_calc).div_round(ep_num, rm),
                    IsDeposit::No,
                )?;
                if a_out.is_zero() || (!amt_min.is_zero() && a_out < amt_min) {
                    return Ok(TER::TecAmmFailed);
                }
                (a_out, None, tok_calc)
            }
            _ => return Ok(TER::TemMalformed),
        };

        // Check reserve if withdrawing an asset creates a new RippleState/MPToken for `account`
        let mut new_owner_objs = 0i32;
        for w_amt in [Some(w1), w2_opt].into_iter().flatten() {
            match w_amt.issue() {
                Issue::Xrp => {}
                Issue::Iou { currency, issuer } => {
                    if account != issuer
                        && ctx
                            .view
                            .read(&Keylet::ripple_state(&account, &issuer, &currency))?
                            .is_none()
                    {
                        new_owner_objs += 1;
                    }
                }
                Issue::Mpt { mpt_id } => {
                    let issuer = mpt_issuer(&mpt_id)?;
                    if account != issuer
                        && ctx
                            .view
                            .read(&Keylet::mptoken(
                                &Keylet::mptoken_issuance(&mpt_id).key,
                                &account,
                            ))?
                            .is_none()
                    {
                        new_owner_objs += 1;
                    }
                }
            }
        }
        if new_owner_objs > 0 {
            let liq = xrp_liquid_apply(ctx.view, &account, new_owner_objs)?;
            if liq == 0 {
                let acct_sle = read_account(ctx.view, &account)?
                    .ok_or(TxEngineError::MissingField("Account"))?;
                let bal_drops = acct_sle
                    .get_amount(&sf::BALANCE)
                    .map_or(0u64, |a| a.mantissa());
                if bal_drops < account_reserve_apply(ctx.view, &acct_sle, new_owner_objs) {
                    return Ok(TER::TecInsufficientReserve);
                }
            }
        }

        // Burn LP tokens (account -> AMM)
        let r_lp = account_send(
            ctx.view,
            &account,
            &amm_acct,
            &lp_burn,
            &amm_acct,
            WaiveFee::Yes,
        )?;
        if r_lp != TER::TesSuccess {
            return Ok(r_lp);
        }

        // Send withdrawn assets (AMM -> account, waive transfer fee)
        let r1 = account_send(ctx.view, &amm_acct, &account, &w1, &amm_acct, WaiveFee::Yes)?;
        if r1 != TER::TesSuccess {
            return Ok(r1);
        }
        if let Some(w2) = w2_opt {
            let r2 = account_send(ctx.view, &amm_acct, &account, &w2, &amm_acct, WaiveFee::Yes)?;
            if r2 != TER::TesSuccess {
                return Ok(r2);
            }
        }

        let new_lpt = lpt_bal.sub(&lp_burn)?;
        if rules.enabled(&feature_ids::FIX_CLEANUP3_3_0)
            && rules.enabled(&feature_ids::FIX_AM_MV1_3)
            && !new_lpt.is_zero()
        {
            let nb1 = amm_pool_holds(ctx.view, &amm_acct, &asset1)?;
            let nb2 = amm_pool_holds(ctx.view, &amm_acct, &asset2)?;
            let pcheck = check_amm_precision_loss(&nb1, &nb2, &new_lpt);
            if pcheck != TER::TesSuccess {
                return Ok(pcheck);
            }
        }

        // Match `AMMWithdraw::deleteAMMAccountIfEmpty`: only update `sfLPTokenBalance`
        // when the AMM survives (non-zero LP tokens or partial `tecINCOMPLETE` deletion),
        // so a deleted AMM node keeps its pre-delete `LPTokenBalance` in metadata.
        let mut update_balance = true;
        if new_lpt.is_zero() {
            let ter = delete_amm_account(ctx.view, &amm_sle, &amm_kl, &asset1, &asset2)?;
            if ter != TER::TesSuccess && ter != TER::TecIncomplete {
                return Ok(ter);
            }
            update_balance = ter == TER::TecIncomplete;
        }
        if update_balance {
            amm_sle.set_amount(sf::LP_TOKEN_BALANCE, new_lpt)?;
            ctx.view.update(amm_kl.key, amm_sle)?;
        }

        Ok(TER::TesSuccess)
    }
}

// ---------------------------------------------------------------------------
// 4. AMMVote (TransactionType = 38)
// ---------------------------------------------------------------------------

/// `AMMVote` transactor (`tt = 38`) — manages up to 8 weighted LP fee votes.
#[derive(Debug, Clone, Copy, Default)]
pub struct AMMVote;

impl Transactor for AMMVote {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::AMM) {
            return TER::TemDisabled;
        }
        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V2) && amm_has_mpt_asset(ctx.tx) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_UNIVERSAL_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };
        let err = invalid_amm_asset_pair(&asset1, &asset2, None);
        if err != TER::TesSuccess {
            return err;
        }
        let Some(tfee) = ctx.tx.get_u16(&sf::TRADING_FEE) else {
            return TER::TemBadFee;
        };
        if tfee > TRADING_FEE_MAX {
            return TER::TemBadFee;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TefInternal;
        };
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };
        let Ok(Some(amm_sle)) = ctx.view.read(&Keylet::amm(&asset1, &asset2)) else {
            return TER::TerNoAmm;
        };
        let Some(amm_acct) = amm_sle.get_account(&sf::ACCOUNT) else {
            return TER::TecInternal;
        };
        let Some(lpt_bal) = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE) else {
            return TER::TecInternal;
        };
        if lpt_bal.is_zero() {
            return TER::TecAmmEmpty;
        }
        let Ok(lp_holds) = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &account, false)
        else {
            return TER::TefInternal;
        };
        if lp_holds.is_zero() {
            return TER::TecAmmInvalidTokens;
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let asset1 = ctx
            .tx
            .get_issue(&sf::ASSET)
            .ok_or(TxEngineError::MissingField("Asset"))?;
        let asset2 = ctx
            .tx
            .get_issue(&sf::ASSET2)
            .ok_or(TxEngineError::MissingField("Asset2"))?;
        let fee_val = ctx
            .tx
            .get_u16(&sf::TRADING_FEE)
            .ok_or(TxEngineError::MissingField("TradingFee"))?;

        let amm_kl = Keylet::amm(&asset1, &asset2);
        let mut amm_sle = ctx
            .view
            .peek(&amm_kl)?
            .ok_or(TxEngineError::MissingField("AMM"))?;
        let amm_acct = amm_sle
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let lpt_bal = amm_sle
            .get_amount(&sf::LP_TOKEN_BALANCE)
            .ok_or(TxEngineError::MissingField("LPTokenBalance"))?;
        let lp_holds = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &account, false)?;
        if lp_holds.is_zero() {
            return Ok(TER::TecAmmInvalidTokens);
        }

        let my_weight_num = (Number::from_amount(&lp_holds)
            * Number::from_u64(u64::from(VOTE_WEIGHT_TOTAL)))
            / Number::from_amount(&lpt_bal);
        let my_weight = u32::try_from(my_weight_num.to_int128(RoundingMode::ToNearest)?.max(0))
            .unwrap_or(VOTE_WEIGHT_TOTAL)
            .min(VOTE_WEIGHT_TOTAL);

        // Rebuild vote slots, pruning holders with 0 LP tokens and updating weights
        let existing = amm_sle
            .get_array(&sf::VOTE_SLOTS)
            .cloned()
            .unwrap_or_default();
        let mut active: Vec<(AccountId, u16, u32, STAmount)> = Vec::with_capacity(MAX_VOTE_SLOTS);
        let mut found_self = false;
        for (_, entry) in existing.iter() {
            let Some(voter) = entry.get_account(&sf::ACCOUNT) else {
                continue;
            };
            let v_fee = entry.get_u16(&sf::TRADING_FEE).unwrap_or(0);
            if voter == account {
                found_self = true;
                active.push((voter, fee_val, my_weight, lp_holds));
                continue;
            }
            let holds = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &voter, false)?;
            if holds.is_zero() {
                continue;
            }
            let w_num = (Number::from_amount(&holds)
                * Number::from_u64(u64::from(VOTE_WEIGHT_TOTAL)))
                / Number::from_amount(&lpt_bal);
            let w = u32::try_from(w_num.to_int128(RoundingMode::ToNearest)?.max(0))
                .unwrap_or(VOTE_WEIGHT_TOTAL)
                .min(VOTE_WEIGHT_TOTAL);
            active.push((voter, v_fee, w, holds));
        }

        if !found_self {
            if active.len() < MAX_VOTE_SLOTS {
                active.push((account, fee_val, my_weight, lp_holds));
            } else if let Some((min_idx, &(_, min_fee, _, min_holds))) =
                active.iter().enumerate().min_by(|(_, a), (_, b)| {
                    a.3.partial_cmp(&b.3)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| (a.1, a.0).cmp(&(b.1, b.0)))
                })
            {
                if lp_holds > min_holds || (lp_holds == min_holds && fee_val > min_fee) {
                    active[min_idx] = (account, fee_val, my_weight, lp_holds);
                }
            }
        }

        // Compute weighted average TradingFee = round_to_nearest(sum(fee_i * lp_holds_i) / sum(lp_holds_i))
        let mut num_sum = Number::ZERO;
        let mut den_sum = Number::ZERO;
        let mut new_slots = STArray::new();
        for (voter, v_fee, v_weight, v_holds) in active {
            let lp_n = Number::from_amount(&v_holds);
            num_sum = num_sum + (Number::from_u16(v_fee) * lp_n);
            den_sum = den_sum + lp_n;
            let mut ve = STObject::new();
            ve.set_account(sf::ACCOUNT, voter)?;
            if v_fee != 0 {
                ve.set_u16(sf::TRADING_FEE, v_fee)?;
            }
            ve.set_u32(sf::VOTE_WEIGHT, v_weight)?;
            new_slots.push(sf::VOTE_ENTRY, ve)?;
        }
        amm_sle.set_array(sf::VOTE_SLOTS, new_slots)?;

        let new_trading_fee = if den_sum.is_zero() {
            0
        } else {
            (num_sum / den_sum)
                .to_int128(RoundingMode::ToNearest)?
                .clamp(0, i128::from(TRADING_FEE_MAX)) as u16
        };
        set_amm_trading_fee(&mut amm_sle, new_trading_fee)?;

        if let Some(mut slot) = amm_sle.get_object(&sf::AUCTION_SLOT).cloned() {
            let discounted = new_trading_fee / 10;
            if discounted > 0 {
                slot.set_u16(sf::DISCOUNTED_FEE, discounted)?;
            } else {
                let _ = slot.remove(&sf::DISCOUNTED_FEE);
            }
            amm_sle.set_object(sf::AUCTION_SLOT, slot)?;
        }

        ctx.view.update(amm_kl.key, amm_sle)?;
        Ok(TER::TesSuccess)
    }
}

// ---------------------------------------------------------------------------
// 5. AMMBid (TransactionType = 39)
// ---------------------------------------------------------------------------

/// `AMMBid` transactor (`tt = 39`) — 24h continuous auction for discounted trading fee.
#[derive(Debug, Clone, Copy, Default)]
pub struct AMMBid;

impl Transactor for AMMBid {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::AMM) {
            return TER::TemDisabled;
        }
        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V2) && amm_has_mpt_asset(ctx.tx) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_UNIVERSAL_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemMalformed;
        };
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };
        let err = invalid_amm_asset_pair(&asset1, &asset2, None);
        if err != TER::TesSuccess {
            return err;
        }

        let bid_min = ctx.tx.get_amount(&sf::BID_MIN);
        let bid_max = ctx.tx.get_amount(&sf::BID_MAX);
        if let Some(bm) = bid_min {
            if invalid_amm_amount(&bm, false) {
                return TER::TemBadAmount;
            }
        }
        if let Some(bx) = bid_max {
            if invalid_amm_amount(&bx, false) {
                return TER::TemBadAmount;
            }
        }

        if let Some(auth) = ctx.tx.get_array(&sf::AUTH_ACCOUNTS) {
            if auth.len() > MAX_AUTH_ACCOUNTS {
                return TER::TemMalformed;
            }
            if ctx.rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                let mut seen = BTreeSet::new();
                for (_, obj) in auth.iter() {
                    let Some(a) = obj.get_account(&sf::ACCOUNT) else {
                        return TER::TemMalformed;
                    };
                    if a == account || !seen.insert(a) {
                        return TER::TemMalformed;
                    }
                }
            }
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TefInternal;
        };
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };
        let Ok(Some(amm_sle)) = ctx.view.read(&Keylet::amm(&asset1, &asset2)) else {
            return TER::TerNoAmm;
        };
        let Some(amm_acct) = amm_sle.get_account(&sf::ACCOUNT) else {
            return TER::TecInternal;
        };
        let Some(lpt_bal) = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE) else {
            return TER::TecInternal;
        };
        if lpt_bal.is_zero() {
            return TER::TecAmmEmpty;
        }
        if let Some(auth) = ctx.tx.get_array(&sf::AUTH_ACCOUNTS) {
            for (_, obj) in auth.iter() {
                let Some(a) = obj.get_account(&sf::ACCOUNT) else {
                    return TER::TemMalformed;
                };
                match read_account(ctx.view, &a) {
                    Ok(Some(_)) => {}
                    Ok(None) => return TER::TerNoAccount,
                    Err(_) => return TER::TefInternal,
                }
            }
        }
        let Ok(lp_holds) = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &account, false)
        else {
            return TER::TefInternal;
        };
        if lp_holds.is_zero() {
            return TER::TecAmmInvalidTokens;
        }
        let lp_issue = lp_holds.issue();
        let bid_min = ctx.tx.get_amount(&sf::BID_MIN);
        if let Some(bm) = bid_min {
            if bm.issue() != lp_issue {
                return TER::TemBadAmmTokens;
            }
            if bm > lp_holds || bm >= lpt_bal {
                return TER::TecAmmInvalidTokens;
            }
        }
        let bid_max = ctx.tx.get_amount(&sf::BID_MAX);
        if let Some(bx) = bid_max {
            if bx.issue() != lp_issue {
                return TER::TemBadAmmTokens;
            }
            if bx > lp_holds || bx >= lpt_bal {
                return TER::TecAmmInvalidTokens;
            }
        }
        if let (Some(bm), Some(bx)) = (bid_min, bid_max) {
            if bm > bx {
                return TER::TecAmmInvalidTokens;
            }
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let asset1 = ctx
            .tx
            .get_issue(&sf::ASSET)
            .ok_or(TxEngineError::MissingField("Asset"))?;
        let asset2 = ctx
            .tx
            .get_issue(&sf::ASSET2)
            .ok_or(TxEngineError::MissingField("Asset2"))?;
        let amm_kl = Keylet::amm(&asset1, &asset2);
        let mut amm_sle = ctx
            .view
            .peek(&amm_kl)?
            .ok_or(TxEngineError::MissingField("AMM"))?;
        let amm_acct = amm_sle
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let lpt_bal = amm_sle
            .get_amount(&sf::LP_TOKEN_BALANCE)
            .ok_or(TxEngineError::MissingField("LPTokenBalance"))?;
        let trading_fee = amm_sle.get_u16(&sf::TRADING_FEE).unwrap_or(0);
        let lp_holds = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &account, false)?;

        let lp_issue = lp_token_issue(&asset1, &asset2, amm_acct);
        let mut auction_slot = amm_sle
            .get_object(&sf::AUCTION_SLOT)
            .cloned()
            .unwrap_or_default();
        let prev_exp = auction_slot.get_u32(&sf::EXPIRATION).unwrap_or(0);
        let prev_owner = auction_slot.get_account(&sf::ACCOUNT);
        let prev_price = auction_slot
            .get_amount(&sf::PRICE)
            .unwrap_or_else(|| STAmount::zero_for_issue(lp_issue));

        let parent_close_time = ctx.view.parent_close_time();
        let time_slot = amm_auction_time_slot(parent_close_time, prev_exp);
        let prev_owner_valid =
            prev_owner.is_some_and(|o| read_account(ctx.view, &o).ok().flatten().is_some());
        let active_slot = if prev_owner_valid {
            time_slot.filter(|&s| s < AUCTION_TIME_SLOTS - 1)
        } else {
            None
        };

        let effective_num = amm_auction_effective_bid_price(
            &lpt_bal,
            trading_fee,
            &prev_price,
            active_slot,
            ctx.view.rules(),
        )?;

        let bid_min_n = ctx
            .tx
            .get_amount(&sf::BID_MIN)
            .map(|a| Number::from_amount(&a));
        let bid_max_n = ctx
            .tx
            .get_amount(&sf::BID_MAX)
            .map(|a| Number::from_amount(&a));
        let pay_price_num = match (bid_min_n, bid_max_n) {
            (Some(bm), Some(bx)) => {
                if effective_num > bx {
                    return Ok(TER::TecAmmFailed);
                }
                if effective_num > bm {
                    effective_num
                } else {
                    bm
                }
            }
            (Some(bm), None) => {
                if effective_num > bm {
                    effective_num
                } else {
                    bm
                }
            }
            (None, Some(bx)) => {
                if effective_num > bx {
                    return Ok(TER::TecAmmFailed);
                }
                effective_num
            }
            (None, None) => effective_num,
        };
        if pay_price_num > Number::from_amount(&lp_holds) {
            return Ok(TER::TecAmmInvalidTokens);
        }
        let pay_price = pay_price_num.to_stamount(lp_issue, RoundingMode::ToNearest)?;

        // Compute refund to previous slot owner if still active (time_slot < 19)
        let (refund_owner, refund_num, r_amt) =
            if let (Some(slot), Some(owner)) = (active_slot, prev_owner) {
                let frac_used = Number::from_u64(u64::from(slot) + 1)
                    / Number::from_u64(u64::from(AUCTION_TIME_SLOTS));
                let frac_rem = Number::ONE - frac_used;
                let ref_n = frac_rem * Number::from_amount(&prev_price);
                if ref_n > pay_price_num {
                    return Ok(TER::TecInternal);
                }
                let r_st = ref_n.to_stamount(lp_issue, RoundingMode::ToNearest)?;
                (Some(owner), ref_n, r_st)
            } else {
                (None, Number::ZERO, STAmount::zero_for_issue(lp_issue))
            };

        let burn_num = pay_price_num - refund_num;
        let burn_amt = burn_num.to_stamount(lp_issue, RoundingMode::ToNearest)?;
        let burn_adj = adjust_lp_tokens(&lpt_bal, &burn_amt, IsDeposit::No)?;
        if burn_adj >= lpt_bal {
            return Ok(TER::TecAmmInvalidTokens);
        }

        // Send refund LP tokens to prior owner if applicable
        if let Some(owner) = refund_owner {
            if !r_amt.is_zero() && owner != account {
                let r_ref =
                    account_send(ctx.view, &account, &owner, &r_amt, &amm_acct, WaiveFee::Yes)?;
                if r_ref != TER::TesSuccess {
                    return Ok(r_ref);
                }
            }
        }

        // Burn remaining bid LP tokens
        if !burn_adj.is_zero() {
            let r_burn = account_send(
                ctx.view,
                &account,
                &amm_acct,
                &burn_adj,
                &amm_acct,
                WaiveFee::Yes,
            )?;
            if r_burn != TER::TesSuccess {
                return Ok(r_burn);
            }
            let new_lpt = lpt_bal.sub(&burn_adj)?;
            amm_sle.set_amount(sf::LP_TOKEN_BALANCE, new_lpt)?;
        }

        // Update AuctionSlot
        auction_slot.set_account(sf::ACCOUNT, account)?;
        auction_slot.set_u32(
            sf::EXPIRATION,
            parent_close_time.saturating_add(AUCTION_TOTAL_TIME_SECS),
        )?;
        auction_slot.set_amount(sf::PRICE, pay_price)?;
        let discounted = trading_fee / 10;
        if discounted > 0 {
            auction_slot.set_u16(sf::DISCOUNTED_FEE, discounted)?;
        } else {
            let _ = auction_slot.remove(&sf::DISCOUNTED_FEE);
        }
        if let Some(auth) = ctx.tx.get_array(&sf::AUTH_ACCOUNTS).cloned() {
            auction_slot.set_array(sf::AUTH_ACCOUNTS, auth)?;
        } else {
            let _ = auction_slot.remove(&sf::AUTH_ACCOUNTS);
        }
        amm_sle.set_object(sf::AUCTION_SLOT, auction_slot)?;
        ctx.view.update(amm_kl.key, amm_sle)?;

        Ok(TER::TesSuccess)
    }
}

// ---------------------------------------------------------------------------
// 6. AMMDelete (TransactionType = 40)
// ---------------------------------------------------------------------------

/// `AMMDelete` transactor (`tt = 40`) — cleans up an empty AMM (`LPTokenBalance == 0`), returning
/// `TecIncomplete` after deleting 512 trustlines if more remain.
#[derive(Debug, Clone, Copy, Default)]
pub struct AMMDelete;

impl Transactor for AMMDelete {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::AMM) {
            return TER::TemDisabled;
        }
        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V2) && amm_has_mpt_asset(ctx.tx) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_UNIVERSAL_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };
        invalid_amm_asset_pair(&asset1, &asset2, None)
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };
        let Ok(Some(amm_sle)) = ctx.view.read(&Keylet::amm(&asset1, &asset2)) else {
            return TER::TerNoAmm;
        };
        let Some(lpt_bal) = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE) else {
            return TER::TecInternal;
        };
        if !lpt_bal.is_zero() {
            return TER::TecAmmNotEmpty;
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let asset1 = ctx
            .tx
            .get_issue(&sf::ASSET)
            .ok_or(TxEngineError::MissingField("Asset"))?;
        let asset2 = ctx
            .tx
            .get_issue(&sf::ASSET2)
            .ok_or(TxEngineError::MissingField("Asset2"))?;
        let amm_kl = Keylet::amm(&asset1, &asset2);
        let amm_sle = ctx
            .view
            .peek(&amm_kl)?
            .ok_or(TxEngineError::MissingField("AMM"))?;
        delete_amm_account(ctx.view, &amm_sle, &amm_kl, &asset1, &asset2)
    }
}

// ---------------------------------------------------------------------------
// 7. AMMClawback (TransactionType = 31)
// ---------------------------------------------------------------------------

/// `AMMClawback` transactor (`tt = 31`, `featureAMMClawback`) — lets an issuer claw back
/// issued/MPT assets from an AMM holder's LP position, ignoring freeze/auth/reserve.
#[derive(Debug, Clone, Copy, Default)]
pub struct AMMClawback;

impl Transactor for AMMClawback {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::AMM) || !ctx.rules.enabled(&feature_ids::AMM_CLAWBACK) {
            return TER::TemDisabled;
        }
        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V2) && amm_has_mpt_asset(ctx.tx) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_AMM_CLAWBACK_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(issuer) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemMalformed;
        };
        let Some(holder) = ctx.tx.get_account(&sf::HOLDER) else {
            return TER::TemMalformed;
        };
        if issuer == holder {
            return TER::TemMalformed;
        }
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };
        let err = invalid_amm_asset_pair(&asset1, &asset2, None);
        if err != TER::TesSuccess {
            return err;
        }
        if matches!(asset1, Issue::Xrp) {
            return TER::TemMalformed;
        }
        if issue_issuer(&asset1) != Some(issuer) {
            return TER::TemMalformed;
        }
        if (ctx.tx.flags() & TF_CLAW_TWO_ASSETS) != 0 && issue_issuer(&asset2) != Some(issuer) {
            return TER::TemInvalidFlag;
        }
        if let Some(amt) = ctx.tx.get_amount(&sf::AMOUNT) {
            if invalid_amm_amount(&amt, false) || amt.issue() != asset1 {
                return TER::TemBadAmount;
            }
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(issuer) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TefInternal;
        };
        let Some(holder) = ctx.tx.get_account(&sf::HOLDER) else {
            return TER::TemMalformed;
        };
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };

        if read_account(ctx.view, &holder).ok().flatten().is_none() {
            return TER::TerNoAccount;
        }

        // Check issuer clawback permissions on Asset (and Asset2 if tfClawTwoAssets)
        let mut to_check = vec![asset1];
        if (ctx.tx.flags() & TF_CLAW_TWO_ASSETS) != 0 {
            to_check.push(asset2);
        }
        for iss in &to_check {
            match iss {
                Issue::Xrp => return TER::TemMalformed,
                Issue::Iou { .. } => {
                    let Ok(Some(iss_sle)) = read_account(ctx.view, &issuer) else {
                        return TER::TerNoAccount;
                    };
                    if !iss_sle.is_flag(LSF_ALLOW_TRUST_LINE_CLAWBACK)
                        || iss_sle.is_flag(LSF_NO_FREEZE)
                    {
                        return TER::TecNoPermission;
                    }
                }
                Issue::Mpt { mpt_id } => {
                    let Ok(Some(iss_sle)) = ctx.view.read(&Keylet::mptoken_issuance(mpt_id)) else {
                        return TER::TecObjectNotFound;
                    };
                    if !iss_sle.is_flag(LSF_MPT_CAN_CLAWBACK) {
                        return TER::TecNoPermission;
                    }
                }
            }
        }

        let Ok(Some(amm_sle)) = ctx.view.read(&Keylet::amm(&asset1, &asset2)) else {
            return TER::TerNoAmm;
        };
        let Some(amm_acct) = amm_sle.get_account(&sf::ACCOUNT) else {
            return TER::TecInternal;
        };
        let Some(lpt_bal) = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE) else {
            return TER::TecInternal;
        };
        if lpt_bal.is_zero() {
            return TER::TecAmmEmpty;
        }
        // Ignore freeze when reading holder's LP token balance
        let Ok(lp_holds) = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &holder, true)
        else {
            return TER::TefInternal;
        };
        if lp_holds.is_zero() {
            return TER::TecAmmBalance;
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let issuer = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let holder = ctx
            .tx
            .get_account(&sf::HOLDER)
            .ok_or(TxEngineError::MissingField("Holder"))?;
        let asset1 = ctx
            .tx
            .get_issue(&sf::ASSET)
            .ok_or(TxEngineError::MissingField("Asset"))?;
        let asset2 = ctx
            .tx
            .get_issue(&sf::ASSET2)
            .ok_or(TxEngineError::MissingField("Asset2"))?;
        let amm_kl = Keylet::amm(&asset1, &asset2);
        let mut amm_sle = ctx
            .view
            .peek(&amm_kl)?
            .ok_or(TxEngineError::MissingField("AMM"))?;
        let amm_acct = amm_sle
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let rules = ctx.view.rules().clone();

        let (bal1, bal2, lpt_bal_raw) = amm_holds(
            ctx.view,
            &amm_sle,
            &asset1,
            &asset2,
            FreezeHandling::IgnoreFreeze,
        )?;
        let lp_holds = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &holder, true)?;
        if lp_holds.is_zero() {
            return Ok(TER::TecAmmBalance);
        }
        let lpt_bal = match sync_sole_lp_token_balance(
            ctx.view,
            &lp_holds,
            &mut amm_sle,
            &amm_kl,
            &holder,
        )? {
            Ok(b) => b,
            Err(e) => return Ok(e),
        };
        let _ = lpt_bal_raw;

        let (w1, w2, lp_burn) = if let Some(claw_amt) = ctx.tx.get_amount(&sf::AMOUNT) {
            let mut frac = Number::from_amount(&claw_amt) / Number::from_amount(&bal1);
            let lp_est = (Number::from_amount(&lpt_bal) * frac)
                .to_stamount(lpt_bal.issue(), RoundingMode::ToNearest)?;
            let full_holder = if rules.enabled(&feature_ids::FIX_CLEANUP3_4_0) {
                lp_est >= lp_holds
            } else {
                lp_est > lp_holds
            };
            if full_holder {
                if lp_holds == lpt_bal {
                    (bal1, bal2, lp_holds)
                } else {
                    let f_full_st = lp_holds.div(&lpt_bal, Some(lpt_bal.issue()))?;
                    let f_full = Number::from_amount(&f_full_st);
                    (
                        get_rounded_asset(&rules, &bal1, f_full, IsDeposit::No)?,
                        get_rounded_asset(&rules, &bal2, f_full, IsDeposit::No)?,
                        lp_holds,
                    )
                }
            } else if rules.enabled(&feature_ids::FIX_AMM_CLAWBACK_ROUNDING) {
                let tok = get_rounded_lp_tokens(&rules, &lpt_bal, frac, IsDeposit::No)?;
                if tok.is_zero() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                frac = adjust_frac_by_tokens(&rules, &lpt_bal, &tok, frac);
                let a1 = get_rounded_asset(&rules, &bal1, frac, IsDeposit::No)?;
                let a2 = get_rounded_asset(&rules, &bal2, frac, IsDeposit::No)?;
                if rules.enabled(&feature_ids::FIX_CLEANUP3_4_0) && (a1.is_zero() || a2.is_zero()) {
                    return Ok(TER::TecAmmFailed);
                }
                (a1, a2, tok)
            } else {
                let a1 = (Number::from_amount(&bal1) * frac)
                    .to_stamount(bal1.issue(), RoundingMode::ToNearest)?;
                let a2 = (Number::from_amount(&bal2) * frac)
                    .to_stamount(bal2.issue(), RoundingMode::ToNearest)?;
                if lp_est.is_zero() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                (a1, a2, lp_est)
            }
        } else if lp_holds == lpt_bal {
            (bal1, bal2, lp_holds)
        } else {
            let frac_st = lp_holds.div(&lpt_bal, Some(lpt_bal.issue()))?;
            let frac = Number::from_amount(&frac_st);
            let a1 = get_rounded_asset(&rules, &bal1, frac, IsDeposit::No)?;
            let a2 = get_rounded_asset(&rules, &bal2, frac, IsDeposit::No)?;
            (a1, a2, lp_holds)
        };

        // Burn holder's LP tokens (holder -> AMM)
        let r_lp = account_send(
            ctx.view,
            &holder,
            &amm_acct,
            &lp_burn,
            &amm_acct,
            WaiveFee::Yes,
        )?;
        if r_lp != TER::TesSuccess {
            return Ok(r_lp);
        }

        let claw_two = (ctx.tx.flags() & TF_CLAW_TWO_ASSETS) != 0;
        let direct_mpt1 = matches!(w1.issue(), Issue::Mpt { .. });
        let direct_mpt2 = claw_two && matches!(w2.issue(), Issue::Mpt { .. });

        // Send withdrawn pool assets (directly AMM -> issuer for clawed-back MPTs to avoid
        // creating an empty MPToken on holder; otherwise AMM -> holder).
        let r1 = if direct_mpt1 {
            direct_send_no_fee(ctx.view, &amm_acct, &issuer, &w1)?
        } else {
            account_send(ctx.view, &amm_acct, &holder, &w1, &amm_acct, WaiveFee::Yes)?
        };
        if r1 != TER::TesSuccess {
            return Ok(r1);
        }
        let r2 = if direct_mpt2 {
            direct_send_no_fee(ctx.view, &amm_acct, &issuer, &w2)?
        } else {
            account_send(ctx.view, &amm_acct, &holder, &w2, &amm_acct, WaiveFee::Yes)?
        };
        if r2 != TER::TesSuccess {
            return Ok(r2);
        }

        let new_lpt = lpt_bal.sub(&lp_burn)?;

        if rules.enabled(&feature_ids::FIX_CLEANUP3_3_0)
            && rules.enabled(&feature_ids::FIX_AM_MV1_3)
            && !new_lpt.is_zero()
        {
            let nb1 = amm_pool_holds(ctx.view, &amm_acct, &asset1)?;
            let nb2 = amm_pool_holds(ctx.view, &amm_acct, &asset2)?;
            let pcheck = check_amm_precision_loss(&nb1, &nb2, &new_lpt);
            if pcheck != TER::TesSuccess {
                return Ok(pcheck);
            }
        }

        // Claw back asset1 (and asset2 if tfClawTwoAssets) from holder -> issuer via direct_send_no_fee
        if !direct_mpt1 {
            let c1 = direct_send_no_fee(ctx.view, &holder, &issuer, &w1)?;
            if c1 != TER::TesSuccess {
                return Ok(c1);
            }
        }
        if claw_two && !direct_mpt2 {
            let c2 = direct_send_no_fee(ctx.view, &holder, &issuer, &w2)?;
            if c2 != TER::TesSuccess {
                return Ok(c2);
            }
        }

        let mut update_balance = true;
        if new_lpt.is_zero() {
            let ter = delete_amm_account(ctx.view, &amm_sle, &amm_kl, &asset1, &asset2)?;
            if ter != TER::TesSuccess && ter != TER::TecIncomplete {
                return Ok(ter);
            }
            update_balance = ter == TER::TecIncomplete;
        }
        if update_balance {
            amm_sle.set_amount(sf::LP_TOKEN_BALANCE, new_lpt)?;
            ctx.view.update(amm_kl.key, amm_sle)?;
        }

        let _ = trust_delete;
        Ok(TER::TesSuccess)
    }
}
