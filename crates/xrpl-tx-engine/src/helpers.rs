//! Typed ledger entry (`AccountRoot`, `RippleState`, `SignerList`, `Ticket`)
//! and balance/reserve/freeze helpers matching `rippled`.

use std::collections::BTreeSet;

use xrpl_codec::{
    sf, Currency, Issue, LedgerEntryType, SField, STAmount, STObject, K_MAX_MP_TOKEN_AMOUNT,
    MAX_IOU_EXP, MAX_IOU_MANTISSA,
};
use xrpl_crypto::{AccountId, Hash256};

use crate::amendments::{feature_ids, Rules};
use crate::directory::{adjust_owner_count, dir_remove, owner_dir_add, owner_dir_remove};
use crate::error::TxEngineError;
use crate::flags::{
    LSF_ACCEPTED, LSF_DEFAULT_RIPPLE, LSF_DEPOSIT_AUTH, LSF_DISABLE_MASTER, LSF_GLOBAL_FREEZE,
    LSF_HIGH_AUTH, LSF_HIGH_DEEP_FREEZE, LSF_HIGH_FREEZE, LSF_HIGH_NO_RIPPLE, LSF_HIGH_RESERVE,
    LSF_LOW_AUTH, LSF_LOW_DEEP_FREEZE, LSF_LOW_FREEZE, LSF_LOW_NO_RIPPLE, LSF_LOW_RESERVE,
    LSF_MPT_AUTHORIZED, LSF_MPT_CAN_TRADE, LSF_MPT_CAN_TRANSFER, LSF_MPT_LOCKED,
    LSF_MPT_REQUIRE_AUTH, LSF_ONE_OWNER_COUNT, LSF_REQUIRE_DEST_TAG, LSF_SELL_NFTOKEN,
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

/// Multiplies `amount` by `num / den` matching `rippled`'s `mulRatio`
/// (`IOUAmount.cpp:93-218`, `XRPAmount.h:270-291`, `MPTAmount.h:155-176`).
///
/// Used in `DirectStep` and `BookStep` (`flow.rs`) where `rippled` applies transfer rates
/// via `mulRatio` rather than `STAmount::mulRound`/`divRound`.
pub fn mul_ratio(
    amount: &STAmount,
    num: u32,
    den: u32,
    round_up: bool,
) -> Result<STAmount, TxEngineError> {
    if den == 0 {
        return Err(TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow));
    }
    if num == den || amount.is_zero() {
        return Ok(*amount);
    }
    match *amount {
        STAmount::Xrp { drops, negative } => {
            if num == 0 {
                return Ok(STAmount::xrp(0)?);
            }
            let mul = u128::from(drops) * u128::from(num);
            let den128 = u128::from(den);
            let mut low = mul / den128;
            let rem = mul - low * den128;
            if rem != 0 && round_up != negative {
                low += 1;
            }
            let val = i64::try_from(low)
                .map_err(|_| TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow))?;
            Ok(STAmount::xrp_signed(if negative { -val } else { val })?)
        }
        STAmount::Mpt {
            value,
            negative,
            mpt_id,
        } => {
            if num == 0 {
                return Ok(STAmount::mpt(0, false, mpt_id)?);
            }
            let mul = u128::from(value) * u128::from(num);
            let den128 = u128::from(den);
            let mut low = mul / den128;
            let rem = mul - low * den128;
            if rem != 0 && round_up != negative {
                low += 1;
            }
            let abs = u64::try_from(low)
                .map_err(|_| TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow))?;
            Ok(STAmount::mpt(abs, negative, mpt_id)?)
        }
        STAmount::Iou {
            value,
            currency,
            issuer,
        } => {
            if num == 0 {
                return Ok(STAmount::zero_iou(currency, issuer)?);
            }
            // Powers of 10 from 10^0 to 10^29 (`kPowerTable` in `IOUAmount.cpp:103-113`).
            const POW10: [u128; 30] = {
                let mut t = [1u128; 30];
                let mut i = 1;
                while i < 30 {
                    t[i] = t[i - 1] * 10;
                    i += 1;
                }
                t
            };
            // `kLoG10Ceil(v)`: smallest index `i` such that `POW10[i] >= v`.
            let log10_ceil = |v: u128| -> usize { POW10.partition_point(|&p| p < v) };
            // `kFl64 = floor(log10(i64::MAX)) = 18`.
            const K_FL64: usize = 18;

            let neg = value.negative;
            let den128 = u128::from(den);
            let mul = u128::from(value.mantissa) * u128::from(num);
            let mut low = mul / den128;
            let mut rem = mul - low * den128;
            let mut exponent = i32::from(value.exponent);

            if rem != 0 {
                let ceil_low = log10_ceil(low);
                if K_FL64 > ceil_low {
                    let room_to_grow = K_FL64 - ceil_low;
                    exponent -= room_to_grow as i32;
                    low *= POW10[room_to_grow];
                    rem *= POW10[room_to_grow];
                }
                let add_rem = rem / den128;
                low += add_rem;
                rem -= add_rem * den128;
            }

            let mut has_rem = rem != 0;
            let ceil_low = log10_ceil(low);
            if ceil_low > K_FL64 {
                let must_shrink = ceil_low - K_FL64;
                let sav = low;
                exponent += must_shrink as i32;
                low /= POW10[must_shrink];
                if !has_rem {
                    has_rem = sav != low * POW10[must_shrink];
                }
            }

            let mut mantissa = i64::try_from(low)
                .map_err(|_| TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow))?;
            if neg {
                mantissa = -mantissa;
            }

            let issue = Issue::Iou { currency, issuer };
            let result = crate::tx::amm_math::Number::new(mantissa, exponent)?
                .to_stamount(issue, xrpl_codec::RoundingMode::ToNearest)?;

            if has_rem {
                const K_MIN_MANTISSA: u64 = 1_000_000_000_000_000;
                const K_MIN_EXPONENT: i32 = -96;
                if round_up && !neg {
                    if result.is_zero() {
                        return Ok(STAmount::iou_from_u64(
                            K_MIN_MANTISSA,
                            K_MIN_EXPONENT,
                            false,
                            currency,
                            issuer,
                        )?);
                    }
                    if let STAmount::Iou { value: rv, .. } = result {
                        return Ok(STAmount::iou_from_u64(
                            rv.mantissa + 1,
                            i32::from(rv.exponent),
                            false,
                            currency,
                            issuer,
                        )?);
                    }
                }
                if !round_up && neg {
                    if result.is_zero() {
                        return Ok(STAmount::iou_from_u64(
                            K_MIN_MANTISSA,
                            K_MIN_EXPONENT,
                            true,
                            currency,
                            issuer,
                        )?);
                    }
                    if let STAmount::Iou { value: rv, .. } = result {
                        return Ok(STAmount::iou_from_u64(
                            rv.mantissa + 1,
                            i32::from(rv.exponent),
                            true,
                            currency,
                            issuer,
                        )?);
                    }
                }
            }

            Ok(result)
        }
    }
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

/// Maximum expired NFToken offers deleted on `tecEXPIRED` (`Transactor.cpp::kExpiredOfferRemoveLimit`).
pub const K_EXPIRED_OFFER_REMOVE_LIMIT: usize = 256;

/// Maximum credential hashes in `sfCredentialIDs` (`Protocol.h::kMaxCredentialsArraySize`).
pub const K_MAX_CREDENTIALS_ARRAY_SIZE: usize = 8;

/// Returns `true` if `opt_exp` has expired inclusively against `view.parent_close_time()` (`parentCloseTime >= exp`).
#[must_use]
pub fn has_expired(view: &dyn ReadView, opt_exp: Option<u32>) -> bool {
    opt_exp.is_some_and(|exp| view.parent_close_time() >= exp)
}

/// Returns `true` if `now` is strictly greater than `mark` (`now > mark`).
#[must_use]
pub const fn after_time(now: u32, mark: u32) -> bool {
    now > mark
}

/// Saturating `u32` addition (`saturatingAdd`).
#[must_use]
pub const fn saturating_add_u32(a: u32, b: u32) -> u32 {
    a.saturating_add(b)
}

/// Converts an NFToken `TransferFee` (`0..=50000` in 1/10 bps) to a billionths rate (`fee * 10_000`,
/// where `1000` -> `10_000_000` = `1%` of `QUALITY_ONE`).
#[must_use]
pub const fn transfer_fee_as_rate(fee: u16) -> u64 {
    (fee as u64) * 10_000
}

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
    if view.rules().enabled(&feature_ids::SPONSOR) {
        return crate::tx::sponsor::sponsor_account_reserve(view, sle, owner_delta);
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
    if view.rules().enabled(&feature_ids::SPONSOR) {
        use crate::tx::sponsor::{effective_owner_count, reserve_account_count};

        let count = effective_owner_count(sle);
        let hooked = sle
            .get_account(&sf::ACCOUNT)
            .map_or(count, |acct| view.owner_count_hook(&acct, count));
        return view.fees().account_reserve(
            hooked.saturating_add_signed(owner_delta),
            reserve_account_count(sle, 0),
        );
    }
    let raw_count = sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0);
    let hooked = sle
        .get_account(&sf::ACCOUNT)
        .map_or(raw_count, |acct| view.owner_count_hook(&acct, raw_count));
    view.fees()
        .account_reserve(hooked.saturating_add_signed(owner_delta), 1)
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
/// (respecting `owner_count_hook` and `balance_hook_iou`).
pub fn xrp_liquid_apply(
    view: &dyn ApplyView,
    account: &AccountId,
    owner_delta: i32,
) -> Result<u64, TxEngineError> {
    let Some(sle) = view.read(&Keylet::account(account))? else {
        return Ok(0);
    };
    let full_balance = match sle.get_amount(&sf::BALANCE) {
        Some(
            amt @ STAmount::Xrp {
                negative: false, ..
            },
        ) => amt,
        _ => return Ok(0),
    };
    let balance = match view.balance_hook_iou(account, &AccountId::ZERO, &full_balance) {
        STAmount::Xrp {
            drops,
            negative: false,
        } => drops,
        _ => 0,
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
    trust_create_sponsored(view, params, None)
}

/// Sponsored variant of [`trust_create`]. When `sponsor` is `Some`, records
/// `LOW_SPONSOR` / `HIGH_SPONSOR` on the reserve-paying side and updates owner
/// counts via [`crate::tx::sponsor::adjust_owner_count_sponsored`].
pub(crate) fn trust_create_sponsored(
    view: &mut dyn ApplyView,
    params: &TrustCreateParams,
    sponsor: Option<&AccountId>,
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
    if let Some(sp) = sponsor {
        sle.set_account(
            if b_set_high {
                sf::HIGH_SPONSOR
            } else {
                sf::LOW_SPONSOR
            },
            *sp,
        )?;
    }

    view.insert(keylet.key, sle)?;
    crate::tx::sponsor::adjust_owner_count_sponsored(view, &set_acct, sponsor, 1)?;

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
/// Returns `true` if `issuer` is an AMM account whose LP tokens are unusable
/// by `account` because either underlying pool asset is frozen (under
/// `fixFrozenLPTokenTransfer`) or is a non-transferable MPT (`TokenHelpers.cpp`).
fn is_lp_token_unusable(
    view: &dyn ReadView,
    account: &AccountId,
    issuer: &AccountId,
) -> Result<bool, TxEngineError> {
    let Some(sle_issuer) = view.read(&Keylet::account(issuer))? else {
        return Ok(false);
    };
    let Some(amm_id) = sle_issuer.get_h256(&sf::AMMID) else {
        return Ok(false);
    };
    let sle_amm = view.read(&Keylet::new(amm_id, LedgerEntryType::Amm))?;

    if view
        .rules()
        .enabled(&feature_ids::FIX_FROZEN_LP_TOKEN_TRANSFER)
    {
        let Some(ref amm) = sle_amm else {
            return Ok(true);
        };
        for field in [&sf::ASSET, &sf::ASSET2] {
            if let Some(asset) = amm.get_issue(field) {
                match asset {
                    Issue::Xrp => {}
                    Issue::Iou { currency, issuer } => {
                        if is_frozen(view, account, &currency, &issuer)? {
                            return Ok(true);
                        }
                    }
                    Issue::Mpt { mpt_id } => {
                        if is_mpt_global_frozen(view, &mpt_id)?
                            || is_mpt_frozen(view, account, &mpt_id)?
                        {
                            return Ok(true);
                        }
                    }
                }
            }
        }
    }

    if let Some(ref amm) = sle_amm {
        for field in [&sf::ASSET, &sf::ASSET2] {
            if let Some(Issue::Mpt { mpt_id }) = amm.get_issue(field) {
                if let Some(iss_sle) = view.read(&Keylet::mptoken_issuance(&mpt_id))? {
                    if iss_sle.get_account(&sf::ISSUER) != Some(*account)
                        && !iss_sle.is_flag(LSF_MPT_CAN_TRANSFER)
                    {
                        return Ok(true);
                    }
                }
            }
        }
    }

    Ok(false)
}

/// Computes an account's spendable or held balance for `currency`/`issuer`,
/// matching `rippled`'s `accountHolds`.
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
    let usable_sle =
        if freeze_handling == FreezeHandling::ZeroIfFrozen && is_global_frozen(view, issuer)? {
            None
        } else if let Some(sle) = view.read(&Keylet::ripple_state(account, issuer, currency))? {
            let frozen = freeze_handling == FreezeHandling::ZeroIfFrozen && account != issuer && {
                let indiv_flag = if issuer > account {
                    LSF_HIGH_FREEZE
                } else {
                    LSF_LOW_FREEZE
                };
                sle.is_flag(indiv_flag)
                    || sle.is_flag(LSF_HIGH_DEEP_FREEZE)
                    || sle.is_flag(LSF_LOW_DEEP_FREEZE)
            };
            let lp_unusable = if !frozen && freeze_handling == FreezeHandling::ZeroIfFrozen {
                is_lp_token_unusable(view, account, issuer)?
            } else {
                false
            };
            if frozen || lp_unusable {
                None
            } else {
                Some(sle)
            }
        } else {
            None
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
///
/// Matches `rippled::accountFunds`:
/// - `Issue::Xrp` and `Issue::Iou` query `SpendableHandling::OnlyBalance` (i.e., `SimpleBalance`:
///   does not add opposite trustline credit limits and does not clamp negative balances to `0`).
/// - `Issue::Mpt` queries `SpendableHandling::FullBalance` so an MPT issuer reports its remaining
///   issuance capacity (`MaximumAmount - OutstandingAmount`).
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
            SpendableHandling::OnlyBalance,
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
                    SpendableHandling::OnlyBalance,
                )
            }
        }
        Issue::Mpt { mpt_id } => account_holds_mpt(
            view,
            account,
            &mpt_id,
            freeze_handling,
            true,
            SpendableHandling::FullBalance,
        ),
    }
}

// ============================================================================
// MPToken / MPTokenIssuance helpers
// ============================================================================

/// Returns `true` if `mpt_id`'s `MPTokenIssuance` exists and has `lsfMPTLocked` set.
pub fn is_mpt_global_frozen(view: &dyn ReadView, mpt_id: &[u8; 24]) -> Result<bool, TxEngineError> {
    Ok(view
        .read(&Keylet::mptoken_issuance(mpt_id))?
        .is_some_and(|sle| sle.is_flag(LSF_MPT_LOCKED)))
}

/// Returns `true` if `holder`'s `MPToken` exists and has `lsfMPTLocked` set.
pub fn is_mpt_individual_frozen(
    view: &dyn ReadView,
    holder: &AccountId,
    mpt_id: &[u8; 24],
) -> Result<bool, TxEngineError> {
    let issuance_key = Keylet::mptoken_issuance(mpt_id).key;
    Ok(view
        .read(&Keylet::mptoken(&issuance_key, holder))?
        .is_some_and(|sle| sle.is_flag(crate::flags::lsf_mptoken::LSF_MPT_LOCKED)))
}

/// Maximum recursion depth for vault-share underlying asset checks
/// (`rippled` `Protocol.h::kMaxAssetCheckDepth = 5`).
pub(crate) const MAX_ASSET_CHECK_DEPTH: u8 = 5;

/// Derives the underlying [`Issue`] from a vault share's `sfReferenceHolding` SLE
/// (`MPToken` or `RippleState`), matching `rippled`'s `assetOfHolding`.
pub(crate) fn asset_of_holding(vault_pseudo: &AccountId, sle_holding: &STObject) -> Option<Issue> {
    let letype = sle_holding
        .get_u16(&sf::LEDGER_ENTRY_TYPE)
        .and_then(LedgerEntryType::from_u16);
    match letype {
        Some(LedgerEntryType::MPToken) => sle_holding
            .get_h192(&sf::MPTOKEN_ISSUANCE_ID)
            .map(|id| Issue::Mpt { mpt_id: id.0 }),
        Some(LedgerEntryType::RippleState) => {
            let low = sle_holding.get_amount(&sf::LOW_LIMIT)?;
            let high = sle_holding.get_amount(&sf::HIGH_LIMIT)?;
            let (
                STAmount::Iou {
                    currency,
                    issuer: low_issuer,
                    ..
                },
                STAmount::Iou {
                    issuer: high_issuer,
                    ..
                },
            ) = (low, high)
            else {
                return None;
            };
            let iou_issuer = if low_issuer != *vault_pseudo {
                low_issuer
            } else {
                high_issuer
            };
            Some(Issue::Iou {
                currency,
                issuer: iou_issuer,
            })
        }
        _ => None,
    }
}

/// Checks if a vault share MPT is frozen because its vault's underlying asset is frozen
/// for either the vault pseudo-account or `holder` (`rippled` `isVaultPseudoAccountFrozen`).
fn is_vault_pseudo_account_frozen(
    view: &dyn ReadView,
    holder: &AccountId,
    mpt_id: &[u8; 24],
    depth: u8,
) -> Result<bool, TxEngineError> {
    if !view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT) {
        return Ok(false);
    }
    if depth >= MAX_ASSET_CHECK_DEPTH {
        return Ok(true);
    }
    let Some(sle_issuance) = view.read(&Keylet::mptoken_issuance(mpt_id))? else {
        return Ok(false);
    };
    let Some(issuer) = sle_issuance.get_account(&sf::ISSUER) else {
        return Ok(false);
    };
    let underlying = if let Some(ref_holding) = sle_issuance.get_h256(&sf::REFERENCE_HOLDING) {
        let Some(sle_holding) = view.read(&Keylet::unchecked(ref_holding))? else {
            return Ok(false);
        };
        let Some(issue) = asset_of_holding(&issuer, &sle_holding) else {
            return Ok(false);
        };
        issue
    } else {
        let Some(mpt_issuer) = view.read(&Keylet::account(&issuer))? else {
            return Ok(false);
        };
        let Some(vault_id) = mpt_issuer.get_h256(&sf::VAULT_ID) else {
            return Ok(false);
        };
        let Some(vault) = view.read(&Keylet::unchecked(vault_id))? else {
            return Ok(false);
        };
        let Some(issue) = vault.get_issue(&sf::ASSET) else {
            return Ok(false);
        };
        issue
    };

    match underlying {
        Issue::Xrp => Ok(false),
        Issue::Iou {
            currency,
            issuer: iou_issuer,
        } => Ok(is_global_frozen(view, &iou_issuer)?
            || is_individual_frozen(view, &issuer, &currency, &iou_issuer)?
            || is_individual_frozen(view, holder, &currency, &iou_issuer)?),
        Issue::Mpt { mpt_id: inner_id } => {
            Ok(is_mpt_frozen_depth(view, &issuer, &inner_id, depth + 1)?
                || is_mpt_frozen_depth(view, holder, &inner_id, depth + 1)?)
        }
    }
}

fn is_mpt_frozen_depth(
    view: &dyn ReadView,
    holder: &AccountId,
    mpt_id: &[u8; 24],
    depth: u8,
) -> Result<bool, TxEngineError> {
    Ok(is_mpt_global_frozen(view, mpt_id)?
        || is_mpt_individual_frozen(view, holder, mpt_id)?
        || is_vault_pseudo_account_frozen(view, holder, mpt_id, depth)?)
}

/// Returns `true` if `mpt_id` is globally locked on the issuance, individually locked on `holder`,
/// or a vault share whose underlying asset is frozen for the vault pseudo-account or `holder`.
pub fn is_mpt_frozen(
    view: &dyn ReadView,
    holder: &AccountId,
    mpt_id: &[u8; 24],
) -> Result<bool, TxEngineError> {
    is_mpt_frozen_depth(view, holder, mpt_id, 0)
}

/// Verifies whether `holder` is authorized to hold/receive `mpt_id` (`MPTokenHelpers::requireAuth`).
pub fn is_mpt_authorized(
    view: &dyn ReadView,
    holder: &AccountId,
    mpt_id: &[u8; 24],
    weak_auth: bool,
) -> Result<TER, TxEngineError> {
    let issuance_k = Keylet::mptoken_issuance(mpt_id);
    let Some(sle_issuance) = view.read(&issuance_k)? else {
        return Ok(TER::TecObjectNotFound);
    };
    if sle_issuance.get_account(&sf::ISSUER) == Some(*holder) {
        return Ok(TER::TesSuccess);
    }
    if (view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT)
        || view.rules().enabled(&feature_ids::MP_TOKENS_V2))
        && read_account(view, holder)?.is_some_and(|sle| is_pseudo_account(&sle))
    {
        return Ok(TER::TesSuccess);
    }

    let sle_token = view.read(&Keylet::mptoken(&issuance_k.key, holder))?;
    if sle_token.is_none() && !weak_auth {
        return Ok(TER::TecNoAuth);
    }
    if let Some(domain_id) = sle_issuance.get_h256(&sf::DOMAIN_ID) {
        if has_domain_credential(view, holder, domain_id)? {
            return Ok(TER::TesSuccess);
        }
        if sle_token.is_none() {
            return Ok(TER::TecNoAuth);
        }
    }
    if sle_issuance.is_flag(LSF_MPT_REQUIRE_AUTH)
        && sle_token
            .as_ref()
            .is_none_or(|sle| !sle.is_flag(LSF_MPT_AUTHORIZED))
    {
        return Ok(TER::TecNoAuth);
    }
    Ok(TER::TesSuccess)
}

/// Checks whether `mpt_id` can be transferred from `src` to `dst` (`MPTokenHelpers::canTransfer`).
pub fn can_mpt_transfer(
    view: &dyn ReadView,
    mpt_id: &[u8; 24],
    src: &AccountId,
    dst: &AccountId,
) -> Result<TER, TxEngineError> {
    let Some(sle_issuance) = view.read(&Keylet::mptoken_issuance(mpt_id))? else {
        return Ok(TER::TecObjectNotFound);
    };
    let issuer = sle_issuance.get_account(&sf::ISSUER);
    if issuer == Some(*src) || issuer == Some(*dst) {
        return Ok(TER::TesSuccess);
    }
    if !sle_issuance.is_flag(LSF_MPT_CAN_TRANSFER) {
        return Ok(TER::TecNoAuth);
    }
    Ok(TER::TesSuccess)
}

/// Checks whether `mpt_id` permits DEX trading (`lsfMPTCanTrade`, `MPTokenHelpers::canTrade`).
pub fn can_mpt_trade(view: &dyn ReadView, mpt_id: &[u8; 24]) -> Result<TER, TxEngineError> {
    let Some(sle_issuance) = view.read(&Keylet::mptoken_issuance(mpt_id))? else {
        return Ok(TER::TecObjectNotFound);
    };
    if !sle_issuance.is_flag(LSF_MPT_CAN_TRADE) {
        return Ok(TER::TecNoPermission);
    }
    Ok(TER::TesSuccess)
}

/// Returns the billionths transfer rate for `mpt_id`: `1_000_000_000 + 10_000 * transfer_fee`.
pub fn mpt_transfer_rate(view: &dyn ReadView, mpt_id: &[u8; 24]) -> Result<u64, TxEngineError> {
    let Some(sle) = view.read(&Keylet::mptoken_issuance(mpt_id))? else {
        return Ok(u64::from(QUALITY_ONE));
    };
    let fee = sle.get_u16(&sf::TRANSFER_FEE).unwrap_or(0);
    Ok(1_000_000_000u64.saturating_add(10_000u64.saturating_mul(u64::from(fee))))
}

/// Returns how much `account` holds (or can issue if `FullBalance` and `account == issuer`) of `mpt_id`.
pub fn account_holds_mpt(
    view: &dyn ReadView,
    account: &AccountId,
    mpt_id: &[u8; 24],
    freeze_handling: FreezeHandling,
    zero_if_unauthorized: bool,
    spendable_handling: SpendableHandling,
) -> Result<STAmount, TxEngineError> {
    let issuer = AccountId::from_slice(&mpt_id[4..24])?;
    let issuance_k = Keylet::mptoken_issuance(mpt_id);

    if spendable_handling == SpendableHandling::FullBalance && *account == issuer {
        let Some(sle_issuance) = view.read(&issuance_k)? else {
            return Ok(STAmount::mpt(0, false, *mpt_id)?);
        };
        let max_amt = sle_issuance
            .get_u64(&sf::MAXIMUM_AMOUNT)
            .unwrap_or(K_MAX_MP_TOKEN_AMOUNT);
        let outstanding = sle_issuance.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
        let avail = max_amt.saturating_sub(outstanding);
        if view.rules().enabled(&feature_ids::MP_TOKENS_V2) {
            return Ok(view.balance_hook_mpt(account, mpt_id, avail as i64));
        }
        return Ok(STAmount::mpt(avail, false, *mpt_id)?);
    }

    let Some(sle_mpt) = view.read(&Keylet::mptoken(&issuance_k.key, account))? else {
        return Ok(STAmount::mpt(0, false, *mpt_id)?);
    };
    if freeze_handling == FreezeHandling::ZeroIfFrozen
        && sle_mpt.is_flag(crate::flags::lsf_mptoken::LSF_MPT_LOCKED)
    {
        return Ok(STAmount::mpt(0, false, *mpt_id)?);
    }
    if freeze_handling == FreezeHandling::ZeroIfFrozen || zero_if_unauthorized {
        let sle_issuance = view.read(&issuance_k)?;
        if freeze_handling == FreezeHandling::ZeroIfFrozen
            && sle_issuance
                .as_ref()
                .is_some_and(|sle| sle.is_flag(crate::flags::lsf_mptoken_issuance::LSF_MPT_LOCKED))
        {
            return Ok(STAmount::mpt(0, false, *mpt_id)?);
        }
        if zero_if_unauthorized {
            let Some(sle_issuance) = sle_issuance else {
                return Ok(STAmount::mpt(0, false, *mpt_id)?);
            };
            if sle_issuance.get_account(&sf::ISSUER) != Some(*account) {
                let is_pseudo = (view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT)
                    || view.rules().enabled(&feature_ids::MP_TOKENS_V2))
                    && read_account(view, account)?.is_some_and(|sle| is_pseudo_account(&sle));
                if !is_pseudo {
                    let authorized_by_domain = match sle_issuance.get_h256(&sf::DOMAIN_ID) {
                        Some(domain_id) => has_domain_credential(view, account, domain_id)?,
                        None => false,
                    };
                    if !authorized_by_domain
                        && sle_issuance.is_flag(LSF_MPT_REQUIRE_AUTH)
                        && !sle_mpt.is_flag(LSF_MPT_AUTHORIZED)
                    {
                        return Ok(STAmount::mpt(0, false, *mpt_id)?);
                    }
                }
            }
        }
    }
    let bal = sle_mpt.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
    if view.rules().enabled(&feature_ids::MP_TOKENS_V2) {
        return Ok(view.balance_hook_mpt(account, mpt_id, bal as i64));
    }
    Ok(STAmount::mpt(bal, false, *mpt_id)?)
}

fn check_create_mpt(
    view: &mut dyn ApplyView,
    mpt_id: &[u8; 24],
    holder: &AccountId,
) -> Result<TER, TxEngineError> {
    let issuer = AccountId::from_slice(&mpt_id[4..24])?;
    if *holder == issuer {
        return Ok(TER::TesSuccess);
    }
    let iss_k = Keylet::mptoken_issuance(mpt_id);
    let Some(sle_issuance) = view.read(&iss_k)? else {
        return Ok(TER::TecObjectNotFound);
    };
    let tok_k = Keylet::mptoken(&iss_k.key, holder);
    if view.exists(&tok_k)? {
        return Ok(TER::TesSuccess);
    }
    if sle_issuance.is_flag(LSF_MPT_REQUIRE_AUTH) {
        return Ok(TER::TecNoAuth);
    }
    let Some(owner_node) = owner_dir_add(view, holder, tok_k.key)? else {
        return Ok(TER::TecDirFull);
    };
    let mut sle = STObject::new();
    sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())?;
    sle.set_u32(sf::FLAGS, 0)?;
    sle.set_account(sf::ACCOUNT, *holder)?;
    sle.set_h192(sf::MPTOKEN_ISSUANCE_ID, xrpl_codec::Hash192(*mpt_id))?;
    // `sfMPTAmount` is `soeDEFAULT` (default 0) on `ltMPTOKEN` — omit when zero.
    sle.set_u64(sf::OWNER_NODE, owner_node)?;
    view.insert(tok_k.key, sle)?;
    let _ = adjust_owner_count(view, holder, 1)?;
    Ok(TER::TesSuccess)
}

/// Transfers `amt` units of `mpt_id` directly from `sender` to `receiver` without transfer fee,
/// optionally allowing issuer overflow and/or auto-creating the receiver's `MPToken` if missing.
pub fn mpt_send_with_opts(
    view: &mut dyn ApplyView,
    sender: &AccountId,
    receiver: &AccountId,
    mpt_id: &[u8; 24],
    amt: u64,
    allow_overflow: bool,
    create_if_missing: bool,
) -> Result<TER, TxEngineError> {
    if sender == receiver || amt == 0 {
        return Ok(TER::TesSuccess);
    }
    let issuer = AccountId::from_slice(&mpt_id[4..24])?;
    if create_if_missing && *receiver != issuer {
        let ter = check_create_mpt(view, mpt_id, receiver)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    }

    let issuance_k = Keylet::mptoken_issuance(mpt_id);
    let Some(mut sle_issuance) = view.peek(&issuance_k)? else {
        return Ok(TER::TecObjectNotFound);
    };
    let max_amount = sle_issuance
        .get_u64(&sf::MAXIMUM_AMOUNT)
        .unwrap_or(K_MAX_MP_TOKEN_AMOUNT);
    let mut outstanding = sle_issuance.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
    let available = (max_amount as i64).saturating_sub(outstanding as i64);

    if *sender == issuer {
        if !allow_overflow {
            let mpt_v2 = view.rules().enabled(&feature_ids::MP_TOKENS_V2);
            let limit = if mpt_v2 { u64::MAX } else { max_amount };
            if amt > max_amount || outstanding > limit.saturating_sub(amt) {
                return Ok(TER::TecPathDry);
            }
        }
        let Some(new_out) = outstanding.checked_add(amt) else {
            return Ok(TER::TecInternal);
        };
        outstanding = new_out;
        sle_issuance.set_u64(sf::OUTSTANDING_AMOUNT, outstanding)?;
    } else {
        let tok_k = Keylet::mptoken(&issuance_k.key, sender);
        let Some(mut sle_tok) = view.peek(&tok_k)? else {
            return Ok(TER::TecNoAuth);
        };
        let bal = sle_tok.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
        if bal < amt {
            return Ok(TER::TecInsufficientFunds);
        }
        view.credit_hook_mpt(sender, receiver, mpt_id, amt, bal, available);
        let next_bal = bal - amt;
        if next_bal == 0 {
            sle_tok.remove(&sf::MPT_AMOUNT);
        } else {
            sle_tok.set_u64(sf::MPT_AMOUNT, next_bal)?;
        }
        view.update(tok_k.key, sle_tok)?;
    }

    if *receiver == issuer {
        if outstanding < amt {
            return Ok(TER::TecInternal);
        }
        sle_issuance.set_u64(sf::OUTSTANDING_AMOUNT, outstanding - amt)?;
    } else {
        let tok_k = Keylet::mptoken(&issuance_k.key, receiver);
        let Some(mut sle_tok) = view.peek(&tok_k)? else {
            return Ok(TER::TecNoAuth);
        };
        let bal = sle_tok.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
        let Some(new_bal) = bal.checked_add(amt) else {
            return Ok(TER::TecInternal);
        };
        if new_bal > K_MAX_MP_TOKEN_AMOUNT && !view.rules().enabled(&feature_ids::MP_TOKENS_V2) {
            return Ok(TER::TecInternal);
        }
        if *sender == issuer {
            view.credit_hook_mpt(sender, receiver, mpt_id, amt, bal, available);
        }
        sle_tok.set_u64(sf::MPT_AMOUNT, new_bal)?;
        view.update(tok_k.key, sle_tok)?;
    }

    view.update(issuance_k.key, sle_issuance)?;
    Ok(TER::TesSuccess)
}

/// Transfers `amount` (non-negative MPT) directly from `sender` to `receiver` without transfer fee
/// (`TokenHelpers::directSendNoFeeMPT`).
pub fn mpt_send(
    view: &mut dyn ApplyView,
    sender: &AccountId,
    receiver: &AccountId,
    amount: &STAmount,
) -> Result<TER, TxEngineError> {
    let STAmount::Mpt {
        value: amt,
        negative: false,
        mpt_id,
    } = *amount
    else {
        return Ok(TER::TemBadAmount);
    };
    mpt_send_with_opts(view, sender, receiver, &mpt_id, amt, false, false)
}

/// Transfers `amount` (XRP, IOU, or MPT) directly from `sender` to `receiver` without charging a
/// transfer fee (`TokenHelpers::directSendNoFee`).
pub fn direct_send_no_fee(
    view: &mut dyn ApplyView,
    sender: &AccountId,
    receiver: &AccountId,
    amount: &STAmount,
) -> Result<TER, TxEngineError> {
    if sender == receiver || amount.is_zero() {
        return Ok(TER::TesSuccess);
    }
    match *amount {
        STAmount::Xrp {
            drops,
            negative: false,
        } => {
            if !sender.is_zero() {
                let sk = Keylet::account(sender);
                let Some(mut sle_s) = view.peek(&sk)? else {
                    return Ok(TER::TerNoAccount);
                };
                let cur = match sle_s.get_amount(&sf::BALANCE) {
                    Some(STAmount::Xrp {
                        drops: d,
                        negative: false,
                    }) => d,
                    _ => return Ok(TER::TecInternal),
                };
                if cur < drops {
                    return Ok(TER::TecInsufficientFunds);
                }
                let cur_amt = STAmount::xrp(cur)?;
                view.credit_hook_iou(sender, &AccountId::ZERO, amount, &cur_amt);
                sle_s.set_amount(sf::BALANCE, STAmount::xrp(cur - drops)?)?;
                view.update(sk.key, sle_s)?;
            }
            if !receiver.is_zero() {
                let rk = Keylet::account(receiver);
                let Some(mut sle_r) = view.peek(&rk)? else {
                    return Ok(TER::TecNoDst);
                };
                let cur = match sle_r.get_amount(&sf::BALANCE) {
                    Some(STAmount::Xrp {
                        drops: d,
                        negative: false,
                    }) => d,
                    _ => return Ok(TER::TecInternal),
                };
                let cur_amt = STAmount::xrp(cur)?;
                sle_r.set_amount(sf::BALANCE, STAmount::xrp(cur.saturating_add(drops))?)?;
                view.credit_hook_iou(&AccountId::ZERO, receiver, amount, &cur_amt.neg());
                view.update(rk.key, sle_r)?;
            }
            Ok(TER::TesSuccess)
        }
        STAmount::Iou { issuer, .. } => {
            if *sender == issuer || *receiver == issuer || issuer == AccountId::NO_ACCOUNT {
                ripple_credit(view, sender, receiver, amount)
            } else {
                // Ripple through the IOU issuer (`directSendNoFee` / `rippleSend` in `View.cpp`):
                // debit `sender <-> issuer` and credit `issuer <-> receiver` without creating
                // a direct `sender <-> receiver` trustline.
                let ter = ripple_credit(view, sender, &issuer, amount)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
                ripple_credit(view, &issuer, receiver, amount)
            }
        }
        STAmount::Mpt { .. } => mpt_send(view, sender, receiver, amount),
        _ => Ok(TER::TemBadAmount),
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
            // directSendNoFeeIOU releases sponsorship only for the debited side.
            // The opposite side may still have its own reserve and sponsor.
            if view.rules().enabled(&feature_ids::SPONSOR) {
                let sponsor_field = if b_sender_high {
                    sf::HIGH_SPONSOR
                } else {
                    sf::LOW_SPONSOR
                };
                let sponsor = match sle.get_account(&sponsor_field) {
                    Some(id) if view.exists(&Keylet::account(&id))? => Some(id),
                    _ => None,
                };
                crate::tx::sponsor::adjust_owner_count_sponsored(
                    view,
                    sender,
                    sponsor.as_ref(),
                    -1,
                )?;
                sle.remove(&sponsor_field);
            } else {
                let _ = adjust_owner_count(view, sender, -1)?;
            }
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

    crate::tx::sponsor::decrease_owner_count_for_object(view, account, &sle_ticket, 1)?;
    // Match `rippled::Transactor::ticketDelete` (`Transactor.cpp:949-956`): under `featureCosign`,
    // deleting a ticket also removes any associated `TransactionProposal` SLE and releases its reserve.
    if view
        .rules()
        .enabled(&crate::amendments::feature_ids::COSIGN)
    {
        if let Some(t_seq) = sle_ticket.get_u32(&sf::TICKET_SEQUENCE) {
            let prop_k = Keylet::tx_proposal(account, t_seq);
            if let Some(sle_prop) = view.peek(&prop_k)? {
                let prop_owner = sle_prop.get_account(&sf::OWNER).unwrap_or(*account);
                let prop_page = sle_prop.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                let _ = dir_remove(
                    view,
                    &Keylet::owner_dir(&prop_owner),
                    prop_page,
                    &prop_k.key,
                    true,
                )?;
                crate::tx::sponsor::decrease_owner_count_for_object(
                    view,
                    &prop_owner,
                    &sle_prop,
                    1,
                )?;
                view.erase(prop_k.key, sle_prop)?;
            }
        }
    }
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

    crate::tx::sponsor::decrease_owner_count_for_object(view, &owner, &offer_sle, 1)?;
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
            crate::tx::sponsor::decrease_owner_count_for_object(view, account, &cred_sle, 1)?;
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

/// Removes an empty root `DirectoryNode` if present and empty (`emptyDirDelete`).
pub fn empty_dir_delete(view: &mut dyn ApplyView, dir: &Keylet) -> Result<bool, TxEngineError> {
    let root_keylet = Keylet::page(dir.key, 0);
    let Some(root) = view.peek(&root_keylet)? else {
        return Ok(true);
    };
    let next = root.get_u64(&sf::INDEX_NEXT).unwrap_or(0);
    let prev = root.get_u64(&sf::INDEX_PREVIOUS).unwrap_or(0);
    let empty = root
        .get_vector256(&sf::INDEXES)
        .is_none_or(|v| v.is_empty());
    if next == 0 && prev == 0 && empty {
        view.erase(root_keylet.key, root)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Deletes `acct`'s `SignerList` SLE if present, unlinking from `OwnerDir`, adjusting `OwnerCount`
/// (supporting both `lsfOneOwnerCount` and legacy `2 + N` entries), and erasing the SLE.
pub fn signer_list_delete(
    view: &mut dyn ApplyView,
    acct: &AccountId,
) -> Result<TER, TxEngineError> {
    let signers_k = Keylet::signers(acct);
    let Some(signers_sle) = view.peek(&signers_k)? else {
        return Ok(TER::TesSuccess);
    };

    let remove_count: i32 = if signers_sle.is_flag(LSF_ONE_OWNER_COUNT) {
        1
    } else {
        let entry_count = signers_sle
            .get_array(&sf::SIGNER_ENTRIES)
            .map_or(0, |a| a.len());
        2 + entry_count as i32
    };

    let hint = signers_sle.get_u64(&sf::OWNER_NODE).unwrap_or(0);
    if !owner_dir_remove(view, acct, hint, &signers_k.key, false)? {
        return Ok(TER::TefBadLedger);
    }

    crate::tx::sponsor::decrease_owner_count_for_object(view, acct, &signers_sle, remove_count)?;
    view.erase(signers_k.key, signers_sle)?;
    Ok(TER::TesSuccess)
}

/// Deletes a `DepositPreauth` SLE (`DepositPreauth::removeFromLedger`).
pub fn deposit_preauth_delete(
    view: &mut dyn ApplyView,
    key: Hash256,
    sle: STObject,
) -> Result<TER, TxEngineError> {
    let Some(account) = sle.get_account(&sf::ACCOUNT) else {
        return Ok(TER::TecInternal);
    };
    let page = sle.get_u64(&sf::OWNER_NODE).unwrap_or(0);
    if !owner_dir_remove(view, &account, page, &key, false)? {
        return Ok(TER::TefBadLedger);
    }
    crate::tx::sponsor::decrease_owner_count_for_object(view, &account, &sle, 1)?;
    view.erase(key, sle)?;
    Ok(TER::TesSuccess)
}

/// Deletes an `NFTokenOffer` SLE (`nft::deleteTokenOffer`): removes from `ownerDir(offer.Owner)`
/// via `OwnerNode`, removes from `nftSells`/`nftBuys` via `NFTokenOfferNode`, decrements
/// `offer.Owner`'s `OwnerCount` by 1, and erases the offer.
pub fn nftoken_offer_delete(
    view: &mut dyn ApplyView,
    offer_key: Hash256,
    offer_sle: STObject,
) -> Result<TER, TxEngineError> {
    if offer_sle.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::NFTokenOffer.as_u16()) {
        return Ok(TER::TecInternal);
    }
    let Some(owner) = offer_sle.get_account(&sf::OWNER) else {
        return Ok(TER::TecInternal);
    };
    let Some(nftoken_id) = offer_sle.get_h256(&sf::NFTOKEN_ID) else {
        return Ok(TER::TecInternal);
    };
    let owner_node = offer_sle.get_u64(&sf::OWNER_NODE).unwrap_or(0);
    if !owner_dir_remove(view, &owner, owner_node, &offer_key, false)? {
        return Ok(TER::TefBadLedger);
    }
    let offer_node = offer_sle.get_u64(&sf::NFTOKEN_OFFER_NODE).unwrap_or(0);
    let token_dir = if offer_sle.is_flag(LSF_SELL_NFTOKEN) {
        Keylet::nft_sells(&nftoken_id)
    } else {
        Keylet::nft_buys(&nftoken_id)
    };
    if !dir_remove(view, &token_dir, offer_node, &offer_key, false)? {
        return Ok(TER::TefBadLedger);
    }
    crate::tx::sponsor::decrease_owner_count_for_object(view, &owner, &offer_sle, 1)?;
    view.erase(offer_key, offer_sle)?;
    Ok(TER::TesSuccess)
}

/// Deletes a `DID` SLE (`DIDDelete::deleteSLE`).
pub fn did_delete_sle(
    view: &mut dyn ApplyView,
    key: Hash256,
    sle: STObject,
    account: &AccountId,
) -> Result<TER, TxEngineError> {
    let page = sle.get_u64(&sf::OWNER_NODE).unwrap_or(0);
    if !owner_dir_remove(view, account, page, &key, true)? {
        return Ok(TER::TefBadLedger);
    }
    crate::tx::sponsor::decrease_owner_count_for_object(view, account, &sle, 1)?;
    view.erase(key, sle)?;
    Ok(TER::TesSuccess)
}

/// Computes the owner reserve count (`1` for `<= 5` pairs, `2` for `6..=10` pairs) for an `Oracle`
/// SLE (`OracleHelpers.h::calculateOracleReserve`).
#[must_use]
pub fn calculate_oracle_reserve(sle: &STObject) -> u32 {
    let len = sle.get_array(&sf::PRICE_DATA_SERIES).map_or(0, |a| a.len());
    if len > 5 {
        2
    } else {
        1
    }
}

/// Deletes an `Oracle` SLE (`OracleDelete::deleteOracle`), adjusting `OwnerCount` by
/// `calculate_oracle_reserve(sle)`.
pub fn oracle_delete_sle(
    view: &mut dyn ApplyView,
    key: Hash256,
    sle: STObject,
    account: &AccountId,
) -> Result<TER, TxEngineError> {
    let page = sle.get_u64(&sf::OWNER_NODE).unwrap_or(0);
    if !owner_dir_remove(view, account, page, &key, true)? {
        return Ok(TER::TefBadLedger);
    }
    let count = calculate_oracle_reserve(&sle) as i32;
    crate::tx::sponsor::decrease_owner_count_for_object(view, account, &sle, count)?;
    view.erase(key, sle)?;
    Ok(TER::TesSuccess)
}

/// Deletes a `Delegate` SLE (`DelegateSet::deleteDelegate`), removing from both `ownerDir(Account)`
/// via `OwnerNode` and `ownerDir(Authorize)` via `DestinationNode`, decrementing `Account`'s
/// `OwnerCount` by 1, and erasing the SLE.
pub fn delegate_delete_sle(
    view: &mut dyn ApplyView,
    key: Hash256,
    sle: STObject,
) -> Result<TER, TxEngineError> {
    let Some(delegator) = sle.get_account(&sf::ACCOUNT) else {
        return Ok(TER::TecInternal);
    };
    let Some(delegatee) = sle.get_account(&sf::AUTHORIZE) else {
        return Ok(TER::TecInternal);
    };
    let owner_page = sle.get_u64(&sf::OWNER_NODE).unwrap_or(0);
    if !owner_dir_remove(view, &delegator, owner_page, &key, false)? {
        return Ok(TER::TefBadLedger);
    }
    if let Some(dest_page) = sle.get_u64(&sf::DESTINATION_NODE) {
        if !owner_dir_remove(view, &delegatee, dest_page, &key, false)? {
            return Ok(TER::TefBadLedger);
        }
    }
    crate::tx::sponsor::decrease_owner_count_for_object(view, &delegator, &sle, 1)?;
    view.erase(key, sle)?;
    Ok(TER::TesSuccess)
}

/// Deletes a zero-balance AMM `RippleState` trustline (`RippleStateHelpers::deleteAMMTrustLine`).
pub fn delete_amm_trust_line(
    view: &mut dyn ApplyView,
    sle_state: STObject,
    amm_account_id: Option<&AccountId>,
) -> Result<TER, TxEngineError> {
    if sle_state.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::RippleState.as_u16()) {
        return Ok(TER::TecInternal);
    }
    let Some(low_iss) = sle_state
        .get_amount(&sf::LOW_LIMIT)
        .and_then(|a| match a.issue() {
            Issue::Iou { issuer, .. } => Some(issuer),
            _ => None,
        })
    else {
        return Ok(TER::TecInternal);
    };
    let Some(high_iss) = sle_state
        .get_amount(&sf::HIGH_LIMIT)
        .and_then(|a| match a.issue() {
            Issue::Iou { issuer, .. } => Some(issuer),
            _ => None,
        })
    else {
        return Ok(TER::TecInternal);
    };
    let (low, high) = if low_iss < high_iss {
        (low_iss, high_iss)
    } else {
        (high_iss, low_iss)
    };

    let Some(sle_low) = view.peek(&Keylet::account(&low))? else {
        return Ok(TER::TecInternal);
    };
    let Some(sle_high) = view.peek(&Keylet::account(&high))? else {
        return Ok(TER::TecInternal);
    };
    let amm_low = sle_low.contains(&sf::AMMID);
    let amm_high = sle_high.contains(&sf::AMMID);
    if amm_low && amm_high {
        return Ok(TER::TecInternal);
    }
    if !amm_low && !amm_high {
        return Ok(TER::TerNoAmm);
    }
    if let Some(target) = amm_account_id {
        if &low != target && &high != target {
            return Ok(TER::TerNoAmm);
        }
    }

    let has_low_reserve = sle_state.is_flag(LSF_LOW_RESERVE);
    let has_high_reserve = sle_state.is_flag(LSF_HIGH_RESERVE);

    let kept = sle_state.clone();
    let ter = trust_delete(view, sle_state, &low, &high)?;
    if !ter.is_tes_success() {
        return Ok(ter);
    }
    if has_low_reserve {
        crate::tx::sponsor::release_side_sponsor(view, &low, &kept, &sf::LOW_SPONSOR)?;
    }
    if has_high_reserve {
        crate::tx::sponsor::release_side_sponsor(view, &high, &kept, &sf::HIGH_SPONSOR)?;
    }
    Ok(TER::TesSuccess)
}

// ============================================================================
// Credentials & DepositPreauth verification helpers
// ============================================================================

/// The success path of rippled's `credentials::validDomain`. The domain owner
/// still needs a credential here, unlike `permissioned_dex::accountInDomain`.
pub(crate) fn has_domain_credential(
    view: &dyn ReadView,
    account: &AccountId,
    domain: Hash256,
) -> Result<bool, TxEngineError> {
    let Some(sle) = view.read(&Keylet::new(domain, LedgerEntryType::PermissionedDomain))? else {
        return Ok(false);
    };
    let Some(accepted) = sle.get_array(&sf::ACCEPTED_CREDENTIALS) else {
        return Ok(false);
    };
    for (_, entry) in accepted.iter() {
        let (Some(issuer), Some(kind)) = (
            entry.get_account(&sf::ISSUER),
            entry.get_vl(&sf::CREDENTIAL_TYPE),
        ) else {
            continue;
        };
        if let Some(cred) = view.read(&Keylet::credential(account, &issuer, kind))? {
            if cred.is_flag(LSF_ACCEPTED)
                && view.parent_close_time() <= cred.get_u32(&sf::EXPIRATION).unwrap_or(u32::MAX)
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Stateless validation of `sfCredentialIDs` (`credentials::checkFields`).
#[must_use]
pub fn credentials_check_fields(tx: &STObject, rules: &Rules) -> TER {
    let Some(creds) = tx.get_vector256(&sf::CREDENTIAL_IDS) else {
        return TER::TesSuccess;
    };
    if creds.is_empty() || creds.len() > K_MAX_CREDENTIALS_ARRAY_SIZE {
        return TER::TemMalformed;
    }
    if rules.enabled(&feature_ids::FIX_CLEANUP3_4_0) && creds.iter().any(|h| h.is_zero()) {
        return TER::TemMalformed;
    }
    let mut seen = BTreeSet::new();
    for &h in creds {
        if !seen.insert(h) {
            return TER::TemMalformed;
        }
    }
    TER::TesSuccess
}

/// Read-only preclaim validation of `sfCredentialIDs` (`credentials::valid`).
pub fn credentials_valid(
    view: &dyn ReadView,
    tx: &STObject,
    acct: &AccountId,
) -> Result<TER, TxEngineError> {
    let Some(creds) = tx.get_vector256(&sf::CREDENTIAL_IDS) else {
        return Ok(TER::TesSuccess);
    };
    for &h in creds {
        let Some(sle_cred) = view.read(&Keylet::new(h, LedgerEntryType::Credential))? else {
            return Ok(TER::TecBadCredentials);
        };
        if sle_cred.get_account(&sf::SUBJECT) != Some(*acct) {
            return Ok(TER::TecBadCredentials);
        }
        if !sle_cred.is_flag(LSF_ACCEPTED) {
            return Ok(TER::TecBadCredentials);
        }
    }
    Ok(TER::TesSuccess)
}

pub(crate) fn remove_expired_credentials_list(
    view: &mut dyn ApplyView,
    cred_ids: &[Hash256],
) -> Result<Result<bool, TER>, TxEngineError> {
    let close_time = view.parent_close_time();
    let mut found_expired = false;

    for &h in cred_ids {
        if view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0) && h.is_zero() {
            return Ok(Err(TER::TecInternal));
        }

        let k = Keylet::new(h, LedgerEntryType::Credential);
        if let Some(sle_cred) = view.peek(&k)? {
            let exp = sle_cred.get_u32(&sf::EXPIRATION).unwrap_or(u32::MAX);
            if after_time(close_time, exp) {
                let err = delete_credential_sle(view, h, sle_cred)?;
                if view.rules().enabled(&feature_ids::FIX_CLEANUP3_1_3) && !err.is_tes_success() {
                    return Ok(Err(err));
                }
                found_expired = true;
            }
        }
    }

    Ok(Ok(found_expired))
}

/// Cleans up any expired `sfCredentialIDs` referenced by `tx`, returning `TER::TecExpired` if any
/// were expired and deleted (`credentials::removeExpired`).
pub fn cleanup_expired_credentials(
    tx: &STObject,
    view: &mut dyn ApplyView,
) -> Result<TER, TxEngineError> {
    let Some(cred_ids) = tx.get_vector256(&sf::CREDENTIAL_IDS) else {
        return Ok(TER::TesSuccess);
    };
    match remove_expired_credentials_list(view, cred_ids)? {
        Ok(true) => Ok(TER::TecExpired),
        Ok(false) => Ok(TER::TesSuccess),
        Err(ter) => Ok(ter),
    }
}

/// Verifies `lsfDepositAuth` preauthorization via direct `DepositPreauth(dst, src)` or accepted
/// `sfCredentialIDs` (`verifyDepositPreauth`).
pub fn verify_deposit_preauth(
    tx: &STObject,
    view: &mut dyn ApplyView,
    src: &AccountId,
    dst: &AccountId,
    dst_sle: &STObject,
) -> Result<TER, TxEngineError> {
    let cleanup_ter = cleanup_expired_credentials(tx, view)?;
    if !cleanup_ter.is_tes_success() {
        return Ok(cleanup_ter);
    }
    check_deposit_preauth(tx, view, src, dst, dst_sle)
}

/// Read-only `checkDepositPreauth`; callers handle credential expiry separately.
pub(crate) fn check_deposit_preauth(
    tx: &STObject,
    view: &dyn ReadView,
    src: &AccountId,
    dst: &AccountId,
    dst_sle: &STObject,
) -> Result<TER, TxEngineError> {
    if !dst_sle.is_flag(LSF_DEPOSIT_AUTH) || src == dst {
        return Ok(TER::TesSuccess);
    }

    if view.exists(&Keylet::deposit_preauth(dst, src))? {
        return Ok(TER::TesSuccess);
    }

    let Some(cred_ids) = tx.get_vector256(&sf::CREDENTIAL_IDS) else {
        return Ok(TER::TecNoPermission);
    };

    let mut cred_pairs: Vec<(AccountId, Vec<u8>)> = Vec::with_capacity(cred_ids.len());
    for &h in cred_ids {
        let Some(sle_cred) = view.read(&Keylet::new(h, LedgerEntryType::Credential))? else {
            return Ok(TER::TefInternal);
        };
        let Some(issuer) = sle_cred.get_account(&sf::ISSUER) else {
            return Ok(TER::TefInternal);
        };
        let Some(ctype) = sle_cred.get_vl(&sf::CREDENTIAL_TYPE) else {
            return Ok(TER::TefInternal);
        };
        cred_pairs.push((issuer, ctype.to_vec()));
    }
    cred_pairs.sort();
    if cred_pairs.windows(2).any(|pair| pair[0] == pair[1]) {
        return Ok(TER::TefInternal);
    }
    let hashes: Vec<Hash256> = cred_pairs
        .iter()
        .map(|(iss, ctype)| {
            Hash256(xrpl_crypto::sha512_half_chunks(&[
                iss.as_bytes(),
                ctype.as_slice(),
            ]))
        })
        .collect();
    if view.exists(&Keylet::deposit_preauth_creds(dst, &hashes))? {
        Ok(TER::TesSuccess)
    } else {
        Ok(TER::TecNoPermission)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amendments::Rules;
    use crate::fees::FeeSettings;
    use crate::flags::{LSF_MPT_CAN_TRANSFER, LSF_MPT_LOCKED, LSF_MPT_REQUIRE_AUTH};
    use crate::view::{OpenView, Sandbox};

    #[test]
    fn ripple_credit_releases_the_debited_sides_reserve_sponsor() {
        let alice = AccountId([2; 20]);
        let bob = AccountId([3; 20]);
        let holder_sponsor = AccountId([4; 20]);
        let issuer_sponsor = AccountId([5; 20]);
        let usd = Currency::from_iso("USD").unwrap();
        for (holder, issuer) in [(alice, bob), (bob, alice)] {
            for keep_line in [false, true] {
                let rules = Rules::from_ids([feature_ids::SPONSOR]);
                let mut view = OpenView::genesis(rules, FeeSettings::default(), true);
                for account in [holder, issuer, holder_sponsor, issuer_sponsor] {
                    let root = create_account_root(account, 100_000_000, 1).unwrap();
                    view.raw_insert(Keylet::account(&account).key, &root)
                        .unwrap();
                }
                let mut sb = Sandbox::new(&view, crate::flags::ApplyFlags::NONE);
                let amount = STAmount::iou_from_u64(5, 0, false, usd, issuer).unwrap();
                assert_eq!(
                    ripple_credit(&mut sb, &issuer, &holder, &amount).unwrap(),
                    TER::TesSuccess
                );

                let line_key = Keylet::ripple_state(&holder, &issuer, &usd);
                let mut line = sb.peek(&line_key).unwrap().unwrap();
                let (holder_field, issuer_field, holder_flag, issuer_flag, issuer_limit) =
                    if holder < issuer {
                        (
                            sf::LOW_SPONSOR,
                            sf::HIGH_SPONSOR,
                            LSF_LOW_RESERVE,
                            LSF_HIGH_RESERVE,
                            sf::HIGH_LIMIT,
                        )
                    } else {
                        (
                            sf::HIGH_SPONSOR,
                            sf::LOW_SPONSOR,
                            LSF_HIGH_RESERVE,
                            LSF_LOW_RESERVE,
                            sf::LOW_LIMIT,
                        )
                    };
                line.set_account(holder_field, holder_sponsor).unwrap();
                if keep_line {
                    line.set_flag(issuer_flag);
                    line.set_amount(issuer_limit, amount).unwrap();
                    line.set_account(issuer_field, issuer_sponsor).unwrap();
                    let _ = adjust_owner_count(&mut sb, &issuer, 1).unwrap();
                }
                sb.update(line_key.key, line).unwrap();
                for (account, field) in [
                    (holder, sf::SPONSORED_OWNER_COUNT),
                    (holder_sponsor, sf::SPONSORING_OWNER_COUNT),
                    (issuer, sf::SPONSORED_OWNER_COUNT),
                    (issuer_sponsor, sf::SPONSORING_OWNER_COUNT),
                ]
                .into_iter()
                .take(if keep_line { 4 } else { 2 })
                {
                    let key = Keylet::account(&account);
                    let mut root = sb.peek(&key).unwrap().unwrap();
                    root.set_u32(field, 1).unwrap();
                    sb.update(key.key, root).unwrap();
                }

                assert_eq!(
                    ripple_credit(&mut sb, &holder, &issuer, &amount).unwrap(),
                    TER::TesSuccess
                );
                let holder_root = sb.read(&Keylet::account(&holder)).unwrap().unwrap();
                assert_eq!(holder_root.get_u32(&sf::OWNER_COUNT), Some(0));
                assert!(!holder_root.contains(&sf::SPONSORED_OWNER_COUNT));
                let sponsor_root = sb.read(&Keylet::account(&holder_sponsor)).unwrap().unwrap();
                assert!(!sponsor_root.contains(&sf::SPONSORING_OWNER_COUNT));
                if keep_line {
                    let line = sb.read(&line_key).unwrap().unwrap();
                    assert!(!line.is_flag(holder_flag));
                    assert!(!line.contains(&holder_field));
                    assert!(line.is_flag(issuer_flag));
                    assert_eq!(line.get_account(&issuer_field), Some(issuer_sponsor));
                    assert!(line.get_amount(&sf::BALANCE).unwrap().is_zero());
                    assert_eq!(
                        sb.read(&Keylet::account(&issuer_sponsor))
                            .unwrap()
                            .unwrap()
                            .get_u32(&sf::SPONSORING_OWNER_COUNT),
                        Some(1)
                    );
                } else {
                    assert!(!sb.exists(&line_key).unwrap());
                    assert!(!sb.exists(&Keylet::owner_dir(&holder)).unwrap());
                    assert!(!sb.exists(&Keylet::owner_dir(&issuer)).unwrap());
                }
            }
        }
    }

    #[test]
    fn mpt_transfer_freeze_auth_and_direct_send_no_fee() {
        let issuer = AccountId([1u8; 20]);
        let alice = AccountId([2u8; 20]);
        let bob = AccountId([3u8; 20]);
        let mpt_id = Keylet::make_mpt_id(10, &issuer);
        let iss_k = Keylet::mptoken_issuance(&mpt_id);

        let mut view = OpenView::genesis(Rules::empty(), FeeSettings::default(), true);
        view.raw_insert(
            Keylet::account(&issuer).key,
            &create_account_root(issuer, 100_000_000, 1).unwrap(),
        )
        .unwrap();
        view.raw_insert(
            Keylet::account(&alice).key,
            &create_account_root(alice, 100_000_000, 1).unwrap(),
        )
        .unwrap();
        view.raw_insert(
            Keylet::account(&bob).key,
            &create_account_root(bob, 100_000_000, 1).unwrap(),
        )
        .unwrap();

        let mut iss_sle = STObject::new();
        iss_sle
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::MPTokenIssuance.as_u16(),
            )
            .unwrap();
        iss_sle.set_account(sf::ISSUER, issuer).unwrap();
        iss_sle.set_u32(sf::SEQUENCE, 10).unwrap();
        iss_sle
            .set_u32(sf::FLAGS, LSF_MPT_CAN_TRANSFER | LSF_MPT_REQUIRE_AUTH)
            .unwrap();
        iss_sle.set_u16(sf::TRANSFER_FEE, 5000).unwrap(); // 5% -> 1_050_000_000
        iss_sle.set_u64(sf::OUTSTANDING_AMOUNT, 1000).unwrap();
        view.raw_insert(iss_k.key, &iss_sle).unwrap();

        let mut alice_mpt = STObject::new();
        alice_mpt
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())
            .unwrap();
        alice_mpt.set_account(sf::ACCOUNT, alice).unwrap();
        alice_mpt
            .set_h192(sf::MPTOKEN_ISSUANCE_ID, xrpl_codec::Hash192(mpt_id))
            .unwrap();
        alice_mpt.set_u64(sf::MPT_AMOUNT, 500).unwrap();
        alice_mpt.set_u32(sf::FLAGS, LSF_MPT_AUTHORIZED).unwrap();
        view.raw_insert(Keylet::mptoken(&iss_k.key, &alice).key, &alice_mpt)
            .unwrap();

        let mut bob_mpt = STObject::new();
        bob_mpt
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())
            .unwrap();
        bob_mpt.set_account(sf::ACCOUNT, bob).unwrap();
        bob_mpt
            .set_h192(sf::MPTOKEN_ISSUANCE_ID, xrpl_codec::Hash192(mpt_id))
            .unwrap();
        bob_mpt.set_u64(sf::MPT_AMOUNT, 100).unwrap();
        bob_mpt.set_u32(sf::FLAGS, LSF_MPT_AUTHORIZED).unwrap();
        view.raw_insert(Keylet::mptoken(&iss_k.key, &bob).key, &bob_mpt)
            .unwrap();

        assert_eq!(mpt_transfer_rate(&view, &mpt_id).unwrap(), 1_050_000_000);
        assert_eq!(
            can_mpt_transfer(&view, &mpt_id, &alice, &bob).unwrap(),
            TER::TesSuccess
        );
        assert_eq!(
            is_mpt_authorized(&view, &alice, &mpt_id, false).unwrap(),
            TER::TesSuccess
        );
        assert!(!is_mpt_frozen(&view, &alice, &mpt_id).unwrap());

        let mpt_zero = STAmount::mpt(0, false, mpt_id).unwrap();
        let mut sb = Sandbox::new(&view, crate::flags::ApplyFlags::NONE);
        assert_eq!(
            account_funds(&sb, &alice, &mpt_zero, FreezeHandling::ZeroIfFrozen).unwrap(),
            STAmount::mpt(500, false, mpt_id).unwrap()
        );

        let send_amt = STAmount::mpt(200, false, mpt_id).unwrap();
        assert_eq!(
            direct_send_no_fee(&mut sb, &alice, &bob, &send_amt).unwrap(),
            TER::TesSuccess
        );
        assert_eq!(
            account_funds(&sb, &alice, &mpt_zero, FreezeHandling::IgnoreFreeze).unwrap(),
            STAmount::mpt(300, false, mpt_id).unwrap()
        );
        assert_eq!(
            account_funds(&sb, &bob, &mpt_zero, FreezeHandling::IgnoreFreeze).unwrap(),
            STAmount::mpt(300, false, mpt_id).unwrap()
        );

        // Lock alice's MPToken -> frozen, account_funds returns 0 under ZeroIfFrozen.
        let mut locked = sb
            .peek(&Keylet::mptoken(&iss_k.key, &alice))
            .unwrap()
            .unwrap();
        locked
            .set_u32(sf::FLAGS, LSF_MPT_AUTHORIZED | LSF_MPT_LOCKED)
            .unwrap();
        sb.update(Keylet::mptoken(&iss_k.key, &alice).key, locked)
            .unwrap();
        assert!(is_mpt_frozen(&sb, &alice, &mpt_id).unwrap());
        assert_eq!(
            account_funds(&sb, &alice, &mpt_zero, FreezeHandling::ZeroIfFrozen).unwrap(),
            mpt_zero
        );
    }

    #[test]
    fn oracle_reserve_and_delegate_delete_sle() {
        let alice = AccountId([4u8; 20]);
        let bob = AccountId([5u8; 20]);

        let mut pairs5 = xrpl_codec::STArray::new();
        for _ in 0..5 {
            pairs5.push(sf::PRICE_DATA, STObject::new()).unwrap();
        }
        let mut oracle5 = STObject::new();
        oracle5.set_array(sf::PRICE_DATA_SERIES, pairs5).unwrap();
        assert_eq!(calculate_oracle_reserve(&oracle5), 1);

        let mut pairs6 = oracle5.get_array(&sf::PRICE_DATA_SERIES).unwrap().clone();
        pairs6.push(sf::PRICE_DATA, STObject::new()).unwrap();
        oracle5.set_array(sf::PRICE_DATA_SERIES, pairs6).unwrap();
        assert_eq!(calculate_oracle_reserve(&oracle5), 2);

        let mut view = OpenView::genesis(Rules::empty(), FeeSettings::default(), true);
        let mut a_root = create_account_root(alice, 100_000_000, 1).unwrap();
        a_root.set_u32(sf::OWNER_COUNT, 1).unwrap();
        view.raw_insert(Keylet::account(&alice).key, &a_root)
            .unwrap();
        view.raw_insert(
            Keylet::account(&bob).key,
            &create_account_root(bob, 100_000_000, 1).unwrap(),
        )
        .unwrap();

        let del_k = Keylet::delegate(&alice, &bob);
        let mut owner_dir = STObject::new();
        owner_dir
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        owner_dir
            .set_vector256(sf::INDEXES, vec![del_k.key])
            .unwrap();
        view.raw_insert(Keylet::owner_dir(&alice).key, &owner_dir)
            .unwrap();
        view.raw_insert(Keylet::owner_dir(&bob).key, &owner_dir)
            .unwrap();

        let mut del_sle = STObject::new();
        del_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Delegate.as_u16())
            .unwrap();
        del_sle.set_account(sf::ACCOUNT, alice).unwrap();
        del_sle.set_account(sf::AUTHORIZE, bob).unwrap();
        del_sle.set_u64(sf::OWNER_NODE, 0).unwrap();
        del_sle.set_u64(sf::DESTINATION_NODE, 0).unwrap();
        view.raw_insert(del_k.key, &del_sle).unwrap();

        let mut sb = Sandbox::new(&view, crate::flags::ApplyFlags::NONE);
        assert_eq!(
            delegate_delete_sle(&mut sb, del_k.key, del_sle).unwrap(),
            TER::TesSuccess
        );
        assert!(!sb.exists(&del_k).unwrap());
        assert_eq!(
            sb.read(&Keylet::account(&alice))
                .unwrap()
                .unwrap()
                .get_u32(&sf::OWNER_COUNT),
            Some(0)
        );
        assert!(!sb.exists(&Keylet::owner_dir(&alice)).unwrap());
        assert!(!sb.exists(&Keylet::owner_dir(&bob)).unwrap());
    }
}
