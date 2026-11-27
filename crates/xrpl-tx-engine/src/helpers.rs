//! Typed ledger entry (`AccountRoot`, `RippleState`, `SignerList`, `Ticket`)
//! and balance/reserve/freeze helpers matching `rippled`.

use xrpl_codec::{
    sf, Currency, Issue, LedgerEntryType, SField, STAmount, STObject, MAX_IOU_EXP, MAX_IOU_MANTISSA,
};
use xrpl_crypto::{AccountId, Hash256};

use crate::directory::{adjust_owner_count, dir_remove, owner_dir_add, owner_dir_remove};
use crate::error::TxEngineError;
use crate::flags::{
    LSF_ACCEPTED, LSF_DEFAULT_RIPPLE, LSF_DISABLE_MASTER, LSF_GLOBAL_FREEZE, LSF_HIGH_AUTH,
    LSF_HIGH_DEEP_FREEZE, LSF_HIGH_FREEZE, LSF_HIGH_NO_RIPPLE, LSF_HIGH_RESERVE, LSF_LOW_AUTH,
    LSF_LOW_DEEP_FREEZE, LSF_LOW_FREEZE, LSF_LOW_NO_RIPPLE, LSF_LOW_RESERVE, LSF_REQUIRE_DEST_TAG,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::view::{ApplyView, ReadView};

/// Identity transfer rate (`1.0x` = `1_000_000_000`, `QUALITY_ONE`).
pub const QUALITY_ONE: u32 = 1_000_000_000;

/// Converts a `u32` billionths rate/quality (`QUALITY_ONE = 1_000_000_000`) into a
/// unitless IOU `STAmount`.
pub fn rate_to_amount(rate: u32) -> Result<STAmount, TxEngineError> {
    if rate == 0 {
        return Ok(STAmount::zero_iou(Currency::NO_CURRENCY, AccountId::ZERO)?);
    }
    Ok(STAmount::iou_from_u64(
        u64::from(rate),
        -9,
        false,
        Currency::NO_CURRENCY,
        AccountId::ZERO,
    )?)
}

/// Multiplies `amount` by a billionths `rate` (`QUALITY_ONE = 1_000_000_000`),
/// short-circuiting on `QUALITY_ONE` or `0`.
pub fn multiply_rate(
    amount: &STAmount,
    rate: u32,
    round_up: bool,
) -> Result<STAmount, TxEngineError> {
    if rate == 0 || rate == QUALITY_ONE || amount.is_zero() {
        return Ok(*amount);
    }
    let rate_amt = rate_to_amount(rate)?;
    Ok(amount.mul_round(&rate_amt, Some(amount.issue()), round_up)?)
}

/// Divides `amount` by a billionths `rate` (`QUALITY_ONE = 1_000_000_000`),
/// short-circuiting on `QUALITY_ONE` or `0`.
pub fn divide_rate(
    amount: &STAmount,
    rate: u32,
    round_up: bool,
) -> Result<STAmount, TxEngineError> {
    if rate == 0 || rate == QUALITY_ONE || amount.is_zero() {
        return Ok(*amount);
    }
    let rate_amt = rate_to_amount(rate)?;
    Ok(amount.div_round(&rate_amt, Some(amount.issue()), round_up)?)
}

/// Maximum entries in a `SignerList` (`kMaxMultiSigners = 32`).
pub const K_MAX_MULTI_SIGNERS: usize = 32;

/// Maximum metadata entry count before `tecOVERSIZE` (`Protocol.h::kOversizeMetaDataCap`).
pub const K_OVERSIZE_META_DATA_CAP: usize = 5200;

/// Maximum unfunded offers deleted on `tecOVERSIZE` / `tecKILLED` (`Protocol.h::kUnfundedOfferRemoveLimit`).
pub const K_UNFUNDED_OFFER_REMOVE_LIMIT: usize = 1000;

/// Controls whether frozen IOUs report `0` balance in `account_holds` / `account_funds`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreezeHandling {
    /// Return raw balance even if the line or issuer is frozen.
    IgnoreFreeze,
    /// Return zero if the line or issuer is frozen.
    ZeroIfFrozen,
}

/// Controls whether `account_holds` includes the counterparty's trust limit (`FullBalance`)
/// or only the positive/signed line balance (`OnlyBalance`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendableHandling {
    /// Return only the balance held on the trustline.
    OnlyBalance,
    /// Return balance plus counterparty credit limit (or infinite for issuer).
    FullBalance,
}

// ============================================================================
// AccountRoot helpers
// ============================================================================

/// Creates a canonical `AccountRoot` SLE with `balance_drops` and `seq`.
pub fn create_account_root(
    account: AccountId,
    balance_drops: u64,
    seq: u32,
) -> Result<STObject, TxEngineError> {
    let mut sle = STObject::new();
    sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())?;
    sle.set_u32(sf::FLAGS, 0)?;
    sle.set_account(sf::ACCOUNT, account)?;
    sle.set_amount(sf::BALANCE, STAmount::xrp(balance_drops)?)?;
    sle.set_u32(sf::SEQUENCE, seq)?;
    sle.set_u32(sf::OWNER_COUNT, 0)?;
    Ok(sle)
}

/// Reads an `AccountRoot` SLE from a [`ReadView`].
pub fn read_account(
    view: &dyn ReadView,
    account: &AccountId,
) -> Result<Option<STObject>, TxEngineError> {
    view.read(&Keylet::account(account))
}

/// Peeks (reads and caches) an `AccountRoot` SLE from an [`ApplyView`].
pub fn peek_account(
    view: &mut dyn ApplyView,
    account: &AccountId,
) -> Result<Option<STObject>, TxEngineError> {
    view.peek(&Keylet::account(account))
}

/// Returns `true` if `lsfDisableMaster` is set on `sle`.
#[must_use]
pub fn is_master_disabled(sle: &STObject) -> bool {
    sle.is_flag(LSF_DISABLE_MASTER)
}

/// Returns `true` if `sle` is a pseudo-account (AMM, Vault, LoanBroker).
#[must_use]
pub fn is_pseudo_account(sle: &STObject) -> bool {
    sle.contains(&sf::AMMID) || sle.contains(&sf::VAULT_ID) || sle.contains(&sf::LOAN_BROKER_ID)
}

/// Returns `true` if `issuer` has `lsfGlobalFreeze` set.
pub fn is_global_frozen(view: &dyn ReadView, issuer: &AccountId) -> Result<bool, TxEngineError> {
    Ok(read_account(view, issuer)?.is_some_and(|sle| sle.is_flag(LSF_GLOBAL_FREEZE)))
}

/// Computes `account`'s reserve requirement in drops from a [`ReadView`], adjusting
/// `OwnerCount` by `owner_delta`.
#[must_use]
pub fn account_reserve_read(view: &dyn ReadView, sle: &STObject, owner_delta: i32) -> u64 {
    if is_pseudo_account(sle) {
        return 0;
    }
    let owner_count = sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0);
    let adjusted = if owner_delta >= 0 {
        owner_count.saturating_add(owner_delta as u32)
    } else {
        owner_count.saturating_sub(owner_delta.unsigned_abs())
    };
    view.fees().account_reserve(adjusted, 1)
}

/// Computes `account`'s reserve requirement in drops from an [`ApplyView`], applying
/// `owner_count_hook` (for `PaymentSandbox`).
#[must_use]
pub fn account_reserve_apply(view: &dyn ApplyView, sle: &STObject, owner_delta: i32) -> u64 {
    if is_pseudo_account(sle) {
        return 0;
    }
    let raw_count = sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0);
    let adjusted = if owner_delta >= 0 {
        raw_count.saturating_add(owner_delta as u32)
    } else {
        raw_count.saturating_sub(owner_delta.unsigned_abs())
    };
    let hooked = if let Some(acct) = sle.get_account(&sf::ACCOUNT) {
        view.owner_count_hook(&acct, adjusted)
    } else {
        adjusted
    };
    view.fees().account_reserve(hooked, 1)
}

/// Computes spendable XRP drops above reserve (`xrpLiquid`) from a [`ReadView`].
pub fn xrp_liquid(
    view: &dyn ReadView,
    account: &AccountId,
    owner_delta: i32,
) -> Result<u64, TxEngineError> {
    let Some(sle) = read_account(view, account)? else {
        return Ok(0);
    };
    let balance = match sle.get_amount(&sf::BALANCE) {
        Some(STAmount::Xrp { drops, negative }) if !negative => drops,
        _ => return Ok(0),
    };
    let reserve = account_reserve_read(view, &sle, owner_delta);
    Ok(balance.saturating_sub(reserve))
}

/// Computes spendable XRP drops above reserve (`xrpLiquid`) from an [`ApplyView`]
/// (respecting `owner_count_hook`).
pub fn xrp_liquid_apply(
    view: &dyn ApplyView,
    account: &AccountId,
    owner_delta: i32,
) -> Result<u64, TxEngineError> {
    let Some(sle) = view.read(&Keylet::account(account))? else {
        return Ok(0);
    };
    let balance = match sle.get_amount(&sf::BALANCE) {
        Some(STAmount::Xrp { drops, negative }) if !negative => drops,
        _ => return Ok(0),
    };
    let reserve = account_reserve_apply(view, &sle, owner_delta);
    Ok(balance.saturating_sub(reserve))
}

/// Returns `issuer`'s `sfTransferRate` (`QUALITY_ONE = 1_000_000_000` if absent or `0`).
pub fn transfer_rate(view: &dyn ReadView, issuer: &AccountId) -> Result<u32, TxEngineError> {
    let Some(sle) = read_account(view, issuer)? else {
        return Ok(QUALITY_ONE);
    };
    Ok(sle
        .get_u32(&sf::TRANSFER_RATE)
        .filter(|&r| r != 0)
        .unwrap_or(QUALITY_ONE))
}

/// Checks `lsfRequireDestTag` on a destination `AccountRoot`.
#[must_use]
pub fn check_destination_and_tag(dst_sle: &STObject, has_dest_tag: bool) -> TER {
    if dst_sle.is_flag(LSF_REQUIRE_DEST_TAG) && !has_dest_tag {
        TER::TecDstTagNeeded
    } else {
        TER::TesSuccess
    }
}

// ============================================================================
// RippleState / TrustLine helpers
// ============================================================================

/// Returns the trust limit extended by `account` to `issuer` for `currency` (`creditLimit`).
pub fn credit_limit(
    view: &dyn ReadView,
    account: &AccountId,
    issuer: &AccountId,
    currency: &Currency,
) -> Result<STAmount, TxEngineError> {
    let mut result = STAmount::zero_iou(*currency, *account)?;
    if let Some(sle) = view.read(&Keylet::ripple_state(account, issuer, currency))? {
        let field = if account < issuer {
            &sf::LOW_LIMIT
        } else {
            &sf::HIGH_LIMIT
        };
        if let Some(STAmount::Iou {
            value, currency, ..
        }) = sle.get_amount(field)
        {
            result = STAmount::Iou {
                value,
                currency,
                issuer: *account,
            };
        }
    }
    Ok(result)
}

/// Returns the trustline balance from `creditBalance` (`RippleStateHelpers.cpp:74-98`):
/// negates `sfBalance` when `account < issuer` and sets `issuer = account`.
pub fn credit_balance(
    view: &dyn ReadView,
    account: &AccountId,
    issuer: &AccountId,
    currency: &Currency,
) -> Result<STAmount, TxEngineError> {
    let mut result = STAmount::zero_iou(*currency, *account)?;
    if let Some(sle) = view.read(&Keylet::ripple_state(account, issuer, currency))? {
        if let Some(mut bal) = sle.get_amount(&sf::BALANCE) {
            if account < issuer {
                bal = bal.neg();
            }
            if let STAmount::Iou {
                value, currency, ..
            } = bal
            {
                result = STAmount::Iou {
                    value,
                    currency,
                    issuer: *account,
                };
            }
        }
    }
    Ok(result)
}

/// Returns `true` if `issuer` individually froze the trustline with `account` (`isIndividualFrozen`).
pub fn is_individual_frozen(
    view: &dyn ReadView,
    account: &AccountId,
    currency: &Currency,
    issuer: &AccountId,
) -> Result<bool, TxEngineError> {
    if currency.is_xrp() || account == issuer {
        return Ok(false);
    }
    let Some(sle) = view.read(&Keylet::ripple_state(account, issuer, currency))? else {
        return Ok(false);
    };
    let flag = if issuer > account {
        LSF_HIGH_FREEZE
    } else {
        LSF_LOW_FREEZE
    };
    Ok(sle.is_flag(flag))
}

/// Returns `true` if `account` cannot spend `currency` issued by `issuer` due to global
/// or individual freeze (`isFrozen`).
pub fn is_frozen(
    view: &dyn ReadView,
    account: &AccountId,
    currency: &Currency,
    issuer: &AccountId,
) -> Result<bool, TxEngineError> {
    if currency.is_xrp() {
        return Ok(false);
    }
    if is_global_frozen(view, issuer)? {
        return Ok(true);
    }
    is_individual_frozen(view, account, currency, issuer)
}

/// Returns `true` if either side deep-froze the trustline (`isDeepFrozen`).
pub fn is_deep_frozen(
    view: &dyn ReadView,
    account: &AccountId,
    currency: &Currency,
    issuer: &AccountId,
) -> Result<bool, TxEngineError> {
    if currency.is_xrp() || account == issuer {
        return Ok(false);
    }
    let Some(sle) = view.read(&Keylet::ripple_state(account, issuer, currency))? else {
        return Ok(false);
    };
    Ok(sle.is_flag(LSF_HIGH_DEEP_FREEZE) || sle.is_flag(LSF_LOW_DEEP_FREEZE))
}

/// Parameters for creating a new `RippleState` trustline (`trustCreate`).
#[derive(Debug, Clone)]
pub struct TrustCreateParams {
    /// Source account initiating the trustline.
    pub src: AccountId,
    /// Peer / counterparty account.
    pub dst: AccountId,
    /// Currency code (non-XRP).
    pub currency: Currency,
    /// Initial balance from the perspective of the account being set (usually zero).
    pub balance: STAmount,
    /// Trust limit for the account being set (`issuer` identifies which side's limit this is).
    pub limit: STAmount,
    /// Set `lsfLowAuth` / `lsfHighAuth`.
    pub auth: bool,
    /// Set `lsfLowNoRipple` / `lsfHighNoRipple`.
    pub no_ripple: bool,
    /// Set `lsfLowFreeze` / `lsfHighFreeze`.
    pub freeze: bool,
    /// Set `lsfLowDeepFreeze` / `lsfHighDeepFreeze`.
    pub deep_freeze: bool,
    /// Incoming quality (`0` = omitted).
    pub quality_in: u32,
    /// Outgoing quality (`0` = omitted).
    pub quality_out: u32,
}

/// Creates a canonical `RippleState` SLE, inserts into both accounts' `OwnerDir`s,
/// increments the reserve-paying account's `OwnerCount`, and triggers `credit_hook_iou`
/// (`RippleStateHelpers.cpp:182-296`).
pub fn trust_create(
    view: &mut dyn ApplyView,
    params: &TrustCreateParams,
) -> Result<TER, TxEngineError> {
    if params.src == params.dst {
        return Ok(TER::TecInternal);
    }

    let b_src_high = params.src > params.dst;
    let (low_acct, high_acct) = if b_src_high {
        (params.dst, params.src)
    } else {
        (params.src, params.dst)
    };
    let keylet = Keylet::ripple_state(&low_acct, &high_acct, &params.currency);

    let Some(low_node) = owner_dir_add(view, &low_acct, keylet.key)? else {
        return Ok(TER::TecDirFull);
    };
    let Some(high_node) = owner_dir_add(view, &high_acct, keylet.key)? else {
        return Ok(TER::TecDirFull);
    };

    let limit_issuer = match params.limit.issue() {
        Issue::Iou { issuer, .. } => issuer,
        _ => return Ok(TER::TemBadLimit),
    };
    let b_set_dst = limit_issuer == params.dst;
    let b_set_high = b_src_high ^ b_set_dst;
    let peer_acct = if b_set_high { low_acct } else { high_acct };
    let set_acct = if b_set_high { high_acct } else { low_acct };

    let Some(sle_peer) = view.peek(&Keylet::account(&peer_acct))? else {
        return Ok(TER::TecNoTarget);
    };

    let mut sle = STObject::new();
    sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())?;
    sle.set_u64(sf::LOW_NODE, low_node)?;
    sle.set_u64(sf::HIGH_NODE, high_node)?;

    let peer_zero_limit = STAmount::zero_iou(params.currency, peer_acct)?;
    if b_set_high {
        sle.set_amount(sf::HIGH_LIMIT, params.limit)?;
        sle.set_amount(sf::LOW_LIMIT, peer_zero_limit)?;
    } else {
        sle.set_amount(sf::LOW_LIMIT, params.limit)?;
        sle.set_amount(sf::HIGH_LIMIT, peer_zero_limit)?;
    }

    if params.quality_in != 0 {
        sle.set_u32(
            if b_set_high {
                sf::HIGH_QUALITY_IN
            } else {
                sf::LOW_QUALITY_IN
            },
            params.quality_in,
        )?;
    }
    if params.quality_out != 0 {
        sle.set_u32(
            if b_set_high {
                sf::HIGH_QUALITY_OUT
            } else {
                sf::LOW_QUALITY_OUT
            },
            params.quality_out,
        )?;
    }

    let mut flags = if b_set_high {
        LSF_HIGH_RESERVE
    } else {
        LSF_LOW_RESERVE
    };
    if params.auth {
        flags |= if b_set_high {
            LSF_HIGH_AUTH
        } else {
            LSF_LOW_AUTH
        };
    }
    if params.no_ripple {
        flags |= if b_set_high {
            LSF_HIGH_NO_RIPPLE
        } else {
            LSF_LOW_NO_RIPPLE
        };
    }
    if params.freeze {
        flags |= if b_set_high {
            LSF_HIGH_FREEZE
        } else {
            LSF_LOW_FREEZE
        };
    }
    if params.deep_freeze {
        flags |= if b_set_high {
            LSF_HIGH_DEEP_FREEZE
        } else {
            LSF_LOW_DEEP_FREEZE
        };
    }
    if !sle_peer.is_flag(LSF_DEFAULT_RIPPLE) {
        flags |= if b_set_high {
            LSF_LOW_NO_RIPPLE
        } else {
            LSF_HIGH_NO_RIPPLE
        };
    }
    sle.set_u32(sf::FLAGS, flags)?;

    let stored_bal = match if b_set_high {
        params.balance.neg()
    } else {
        params.balance
    } {
        STAmount::Iou {
            value,
            currency,
            issuer,
        } => STAmount::Iou {
            value,
            currency,
            issuer: if issuer.is_zero() {
                AccountId::NO_ACCOUNT
            } else {
                issuer
            },
        },
        other => other,
    };
    sle.set_amount(sf::BALANCE, stored_bal)?;

    view.insert(keylet.key, sle)?;
    let _ = adjust_owner_count(view, &set_acct, 1)?;

    if !params.balance.is_zero() {
        let zero = STAmount::zero_for_issue(params.balance.issue());
        view.credit_hook_iou(&params.src, &params.dst, &params.balance, &zero);
    }

    Ok(TER::TesSuccess)
}

/// Deletes a `RippleState` trustline and unlinks it from both accounts' `OwnerDir`s
/// (`trustDelete` in `RippleStateHelpers.cpp:299-331`).
pub fn trust_delete(
    view: &mut dyn ApplyView,
    sle_ripple_state: STObject,
    low_account: &AccountId,
    high_account: &AccountId,
) -> Result<TER, TxEngineError> {
    let keylet = Keylet::ripple_state(
        low_account,
        high_account,
        &sle_ripple_state
            .get_amount(&sf::BALANCE)
            .and_then(|a| a.currency())
            .unwrap_or(Currency::NO_CURRENCY),
    );
    let low_node = sle_ripple_state.get_u64(&sf::LOW_NODE).unwrap_or(0);
    let high_node = sle_ripple_state.get_u64(&sf::HIGH_NODE).unwrap_or(0);

    if !owner_dir_remove(view, low_account, low_node, &keylet.key, false)? {
        return Ok(TER::TefBadLedger);
    }
    if !owner_dir_remove(view, high_account, high_node, &keylet.key, false)? {
        return Ok(TER::TefBadLedger);
    }
    view.erase(keylet.key, sle_ripple_state)?;
    Ok(TER::TesSuccess)
}

/// Returns how much `account` holds of `(currency, issuer)`, respecting `FreezeHandling`,
/// `SpendableHandling`, and `ApplyView::balance_hook_iou` (`TokenHelpers.cpp:331-397`).
pub fn account_holds(
    view: &dyn ApplyView,
    account: &AccountId,
    currency: &Currency,
    issuer: &AccountId,
    freeze_handling: FreezeHandling,
    spendable_handling: SpendableHandling,
) -> Result<STAmount, TxEngineError> {
    if currency.is_xrp() {
        let drops = xrp_liquid_apply(view, account, 0)?;
        return Ok(STAmount::xrp(drops)?);
    }

    let return_spendable = spendable_handling == SpendableHandling::FullBalance;
    if return_spendable && account == issuer {
        return Ok(STAmount::iou_from_u64(
            MAX_IOU_MANTISSA,
            i32::from(MAX_IOU_EXP),
            false,
            *currency,
            *issuer,
        )?);
    }

    let zero = STAmount::zero_iou(*currency, *issuer)?;
    let usable_sle = if freeze_handling == FreezeHandling::ZeroIfFrozen
        && (is_frozen(view, account, currency, issuer)?
            || is_deep_frozen(view, account, currency, issuer)?)
    {
        None
    } else {
        view.read(&Keylet::ripple_state(account, issuer, currency))?
    };

    let amount = if let Some(sle) = usable_sle {
        let mut bal = sle.get_amount(&sf::BALANCE).unwrap_or(zero);
        let account_high = account > issuer;
        if account_high {
            bal = bal.neg();
        }
        if return_spendable {
            let opp_field = if account_high {
                &sf::LOW_LIMIT
            } else {
                &sf::HIGH_LIMIT
            };
            if let Some(opp_limit) = sle.get_amount(opp_field) {
                bal = bal.add(&opp_limit)?;
            }
        }
        match bal {
            STAmount::Iou {
                value, currency, ..
            } => STAmount::Iou {
                value,
                currency,
                issuer: *issuer,
            },
            _ => zero,
        }
    } else {
        zero
    };

    let hooked = view.balance_hook_iou(account, issuer, &amount);
    if return_spendable && hooked.is_negative() {
        Ok(zero)
    } else {
        Ok(hooked)
    }
}

/// Returns total available funds `account` can send of `default_amt`'s asset
/// (`TokenHelpers::accountFunds`).
pub fn account_funds(
    view: &dyn ApplyView,
    account: &AccountId,
    default_amt: &STAmount,
    freeze_handling: FreezeHandling,
) -> Result<STAmount, TxEngineError> {
    match default_amt.issue() {
        Issue::Xrp => account_holds(
            view,
            account,
            &Currency::XRP,
            &AccountId::ZERO,
            freeze_handling,
            SpendableHandling::FullBalance,
        ),
        Issue::Iou { currency, issuer } => {
            if &issuer == account {
                Ok(*default_amt)
            } else {
                account_holds(
                    view,
                    account,
                    &currency,
                    &issuer,
                    freeze_handling,
                    SpendableHandling::FullBalance,
                )
            }
        }
        Issue::Mpt { .. } => Ok(*default_amt),
    }
}

/// Transfers `amount` (positive IOU) along the direct trustline from `sender` to `receiver`,
/// updating `sfBalance`, firing `credit_hook_iou`, and cleaning up empty zero-reserve lines
/// (`directSendNoFee` / `rippleCredit` in `RippleStateHelpers.cpp`).
pub fn ripple_credit(
    view: &mut dyn ApplyView,
    sender: &AccountId,
    receiver: &AccountId,
    amount: &STAmount,
) -> Result<TER, TxEngineError> {
    if sender == receiver || amount.is_zero() {
        return Ok(TER::TesSuccess);
    }
    let Issue::Iou { currency, .. } = amount.issue() else {
        return Ok(TER::TemBadAmount);
    };

    let b_sender_high = sender > receiver;
    let (low_acct, high_acct) = if b_sender_high {
        (*receiver, *sender)
    } else {
        (*sender, *receiver)
    };
    let keylet = Keylet::ripple_state(&low_acct, &high_acct, &currency);
    let Some(mut sle) = view.peek(&keylet)? else {
        let Some(sle_receiver) = view.peek(&Keylet::account(receiver))? else {
            return Ok(TER::TefInternal);
        };
        let receiver_limit = STAmount::zero_iou(currency, *receiver)?;
        let no_ripple = !sle_receiver.is_flag(LSF_DEFAULT_RIPPLE);
        let balance = match *amount {
            STAmount::Iou {
                value, currency, ..
            } => STAmount::Iou {
                value,
                currency,
                issuer: AccountId::NO_ACCOUNT,
            },
            other => other,
        };
        return trust_create(
            view,
            &TrustCreateParams {
                src: *sender,
                dst: *receiver,
                currency,
                balance,
                limit: receiver_limit,
                auth: false,
                no_ripple,
                freeze: false,
                deep_freeze: false,
                quality_in: 0,
                quality_out: 0,
            },
        );
    };

    let raw_bal = sle
        .get_amount(&sf::BALANCE)
        .ok_or(TxEngineError::MissingField("Balance"))?;
    let mut sender_bal = if b_sender_high {
        raw_bal.neg()
    } else {
        raw_bal
    };
    let start_bal = sender_bal;
    sender_bal = sender_bal.sub(amount)?;

    view.credit_hook_iou(sender, receiver, amount, &start_bal);

    // Check if sender's reserve can be cleared (and line deleted if both reserves clear).
    let sender_sle = view.peek(&Keylet::account(sender))?;
    let mut must_delete = false;
    if let Some(s_sle) = sender_sle {
        let sender_res_flag = if b_sender_high {
            LSF_HIGH_RESERVE
        } else {
            LSF_LOW_RESERVE
        };
        let sender_no_ripple = if b_sender_high {
            LSF_HIGH_NO_RIPPLE
        } else {
            LSF_LOW_NO_RIPPLE
        };
        let sender_freeze = if b_sender_high {
            LSF_HIGH_FREEZE
        } else {
            LSF_LOW_FREEZE
        };
        let receiver_res_flag = if b_sender_high {
            LSF_LOW_RESERVE
        } else {
            LSF_HIGH_RESERVE
        };
        let limit_field = if b_sender_high {
            &sf::HIGH_LIMIT
        } else {
            &sf::LOW_LIMIT
        };
        let qin_field = if b_sender_high {
            &sf::HIGH_QUALITY_IN
        } else {
            &sf::LOW_QUALITY_IN
        };
        let qout_field = if b_sender_high {
            &sf::HIGH_QUALITY_OUT
        } else {
            &sf::LOW_QUALITY_OUT
        };

        let limit_is_zero = sle.get_amount(limit_field).is_none_or(|a| a.is_zero());
        let qin_zero = sle.get_u32(qin_field).unwrap_or(0) == 0;
        let qout_zero = sle.get_u32(qout_field).unwrap_or(0) == 0;

        if !start_bal.is_negative()
            && !start_bal.is_zero()
            && (sender_bal.is_zero() || sender_bal.is_negative())
            && sle.is_flag(sender_res_flag)
            && (sle.is_flag(sender_no_ripple) != s_sle.is_flag(LSF_DEFAULT_RIPPLE))
            && !sle.is_flag(sender_freeze)
            && limit_is_zero
            && qin_zero
            && qout_zero
        {
            let _ = adjust_owner_count(view, sender, -1)?;
            sle.clear_flag(sender_res_flag);
            if sender_bal.is_zero() && !sle.is_flag(receiver_res_flag) {
                must_delete = true;
            }
        }
    }

    let final_stored = match if b_sender_high {
        sender_bal.neg()
    } else {
        sender_bal
    } {
        STAmount::Iou {
            value,
            currency,
            issuer,
        } => STAmount::Iou {
            value,
            currency,
            issuer: if issuer.is_zero() {
                AccountId::NO_ACCOUNT
            } else {
                issuer
            },
        },
        other => other,
    };
    sle.set_amount(sf::BALANCE, final_stored)?;
    view.update(keylet.key, sle.clone())?;

    if must_delete {
        return trust_delete(view, sle, &low_acct, &high_acct);
    }

    Ok(TER::TesSuccess)
}

// ============================================================================
// SignerList & Ticket helpers
// ============================================================================

/// Parsed `SignerEntry` from a `SignerList` SLE or `SignerListSet` tx (`SignerEntries.h`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerEntry {
    /// Authorized signer account ID.
    pub account: AccountId,
    /// Positive signature weight.
    pub weight: u16,
    /// Optional 256-bit wallet locator.
    pub wallet_locator: Option<Hash256>,
}

/// Parses and validates `sfSignerEntries` (`SignerEntries::deserialize`).
pub fn parse_signer_entries(obj: &STObject) -> Result<Vec<SignerEntry>, TER> {
    let Some(arr) = obj.get_array(&sf::SIGNER_ENTRIES) else {
        return Err(TER::TemMalformed);
    };
    let mut out = Vec::with_capacity(arr.len());
    for (wrapper, entry) in arr.iter() {
        if *wrapper != sf::SIGNER_ENTRY {
            return Err(TER::TemMalformed);
        }
        let Some(account) = entry.get_account(&sf::ACCOUNT) else {
            return Err(TER::TemMalformed);
        };
        let Some(weight) = entry.get_u16(&sf::SIGNER_WEIGHT) else {
            return Err(TER::TemMalformed);
        };
        if weight == 0 {
            return Err(TER::TemBadWeight);
        }
        let wallet_locator = entry.get_h256(&sf::WALLET_LOCATOR);
        out.push(SignerEntry {
            account,
            weight,
            wallet_locator,
        });
    }
    Ok(out)
}

/// Consumes and deletes a `Ticket` SLE from the ledger (`Transactor::ticketDelete`).
pub fn ticket_delete(
    view: &mut dyn ApplyView,
    account: &AccountId,
    ticket_key: Hash256,
) -> Result<TER, TxEngineError> {
    let ticket_keylet = Keylet::new(ticket_key, LedgerEntryType::Ticket);
    let Some(sle_ticket) = view.peek(&ticket_keylet)? else {
        return Ok(TER::TefBadLedger);
    };

    let page = sle_ticket.get_u64(&sf::OWNER_NODE).unwrap_or(0);
    if !dir_remove(view, &Keylet::owner_dir(account), page, &ticket_key, true)? {
        return Ok(TER::TefBadLedger);
    }

    let acct_keylet = Keylet::account(account);
    let Some(mut sle_acct) = view.peek(&acct_keylet)? else {
        return Ok(TER::TefBadLedger);
    };

    let Some(ticket_count) = sle_acct.get_u32(&sf::TICKET_COUNT) else {
        return Ok(TER::TefBadLedger);
    };
    if ticket_count <= 1 {
        sle_acct.remove(&sf::TICKET_COUNT);
    } else {
        sle_acct.set_u32(sf::TICKET_COUNT, ticket_count - 1)?;
    }
    view.update(acct_keylet.key, sle_acct)?;

    let _ = adjust_owner_count(view, account, -1)?;
    view.erase(ticket_key, sle_ticket)?;
    Ok(TER::TesSuccess)
}

/// Deletes an `Offer` SLE from the ledger, removing it from its owner directory,
/// primary book directory, optional `sfAdditionalBooks` (if hybrid), and decrementing
/// the owner's `OwnerCount` (`OfferHelpers.cpp::offerDelete`).
pub fn offer_delete(
    view: &mut dyn ApplyView,
    offer_key: Hash256,
    offer_sle: STObject,
) -> Result<TER, TxEngineError> {
    let Some(owner) = offer_sle.get_account(&sf::ACCOUNT) else {
        return Ok(TER::TesSuccess);
    };
    let owner_node = offer_sle.get_u64(&sf::OWNER_NODE).unwrap_or(0);
    if !owner_dir_remove(view, &owner, owner_node, &offer_key, false)? {
        return Ok(TER::TefBadLedger);
    }

    if let Some(book_dir) = offer_sle.get_h256(&sf::BOOK_DIRECTORY) {
        let book_node = offer_sle.get_u64(&sf::BOOK_NODE).unwrap_or(0);
        if !dir_remove(
            view,
            &Keylet::new(book_dir, LedgerEntryType::DirectoryNode),
            book_node,
            &offer_key,
            false,
        )? {
            return Ok(TER::TefBadLedger);
        }
    }

    if let Some(additional_books) = offer_sle.get_array(&sf::ADDITIONAL_BOOKS) {
        for (_wrapper, book_entry) in additional_books.iter() {
            if let Some(dir_index) = book_entry.get_h256(&sf::BOOK_DIRECTORY) {
                let dir_node = book_entry.get_u64(&sf::BOOK_NODE).unwrap_or(0);
                if !dir_remove(
                    view,
                    &Keylet::new(dir_index, LedgerEntryType::DirectoryNode),
                    dir_node,
                    &offer_key,
                    false,
                )? {
                    return Ok(TER::TefBadLedger);
                }
            }
        }
    }

    let _ = adjust_owner_count(view, &owner, -1)?;
    view.erase(offer_key, offer_sle)?;
    Ok(TER::TesSuccess)
}

/// Deletes a `Credential` SLE from the ledger, unlinking it from `Issuer` and `Subject`
/// owner directories, decrementing the appropriate owner's `OwnerCount` (`Issuer` if
/// `!lsfAccepted || subject == issuer`, else `Subject`), and erasing the SLE
/// (`CredentialHelpers.cpp::deleteSLE`).
pub fn delete_credential_sle(
    view: &mut dyn ApplyView,
    cred_key: Hash256,
    cred_sle: STObject,
) -> Result<TER, TxEngineError> {
    let Some(issuer) = cred_sle.get_account(&sf::ISSUER) else {
        return Ok(TER::TecInternal);
    };
    let Some(subject) = cred_sle.get_account(&sf::SUBJECT) else {
        return Ok(TER::TecInternal);
    };
    let accepted = cred_sle.is_flag(LSF_ACCEPTED);

    let del_side = |view: &mut dyn ApplyView,
                    account: &AccountId,
                    node_field: &SField,
                    is_owner: bool|
     -> Result<TER, TxEngineError> {
        if view.peek(&Keylet::account(account))?.is_none() {
            return Ok(TER::TecInternal);
        }
        let page = cred_sle.get_u64(node_field).unwrap_or(0);
        if !owner_dir_remove(view, account, page, &cred_key, false)? {
            return Ok(TER::TefBadLedger);
        }
        if is_owner {
            let _ = adjust_owner_count(view, account, -1)?;
        }
        Ok(TER::TesSuccess)
    };

    let err = del_side(
        view,
        &issuer,
        &sf::ISSUER_NODE,
        !accepted || (subject == issuer),
    )?;
    if !err.is_tes_success() {
        return Ok(err);
    }

    if subject != issuer {
        let err = del_side(view, &subject, &sf::SUBJECT_NODE, accepted)?;
        if !err.is_tes_success() {
            return Ok(err);
        }
    }

    view.erase(cred_key, cred_sle)?;
    Ok(TER::TesSuccess)
}
