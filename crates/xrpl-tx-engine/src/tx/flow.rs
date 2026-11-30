//! XRPL payment and DEX book-crossing flow engine (`Flow`, `PaySteps`, `BookStep`,
//! `DirectStep`, `XRPEndpointStep`, `OfferStream`, `BookTip`).
//!
//! Matches `rippled`'s `Flow.cpp`, `PaySteps.cpp`, `StrandFlow.h`, `BookStep.cpp`,
//! `DirectStep.cpp`, `XRPEndpointStep.cpp`, `OfferStream.cpp`, `BookTip.cpp`,
//! `Quality.cpp`, and `PermissionedDEXHelpers.cpp`.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::rc::Rc;

use xrpl_codec::{
    sf, Currency, Hash192, Issue, LedgerEntryType, Path, PathSet, PathStep, RoundingMode, STAmount,
    STObject, K_MAX_MP_TOKEN_AMOUNT,
};
use xrpl_crypto::{AccountId, Hash256};

use crate::amendments::feature_ids;
use crate::directory::{adjust_owner_count, owner_dir_add};
use crate::error::TxEngineError;
use crate::flags::{
    LSF_GLOBAL_FREEZE, LSF_HIGH_AUTH, LSF_HIGH_DEEP_FREEZE, LSF_HIGH_FREEZE, LSF_HIGH_NO_RIPPLE,
    LSF_HYBRID, LSF_LOW_AUTH, LSF_LOW_DEEP_FREEZE, LSF_LOW_FREEZE, LSF_LOW_NO_RIPPLE,
    LSF_MPT_REQUIRE_AUTH, LSF_REQUIRE_AUTH,
};

const LSF_ACCEPTED: u32 = 0x0001_0000;
use crate::helpers::{
    account_funds, account_holds, account_holds_mpt, can_mpt_trade, can_mpt_transfer,
    credit_balance, credit_limit, is_deep_frozen, is_mpt_authorized, is_mpt_frozen,
    is_mpt_global_frozen, is_mpt_individual_frozen, mpt_transfer_rate, mul_ratio, offer_delete,
    read_account, ripple_credit, transfer_rate, xrp_liquid_apply, FreezeHandling,
    SpendableHandling, QUALITY_ONE,
};

#[inline]
fn multiply_rate(
    amount: &STAmount,
    rate: u32,
    round_up: bool,
) -> Result<STAmount, TxEngineError> {
    if rate == 0 || rate == QUALITY_ONE || amount.is_zero() {
        return Ok(*amount);
    }
    mul_ratio(amount, rate, QUALITY_ONE, round_up)
}

#[inline]
fn divide_rate(
    amount: &STAmount,
    rate: u32,
    round_up: bool,
) -> Result<STAmount, TxEngineError> {
    if rate == 0 || rate == QUALITY_ONE || amount.is_zero() {
        return Ok(*amount);
    }
    mul_ratio(amount, QUALITY_ONE, rate, round_up)
}
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::tx::amm::{amm_pool_holds, get_trading_fee, is_issue_frozen_for_acct};
use crate::tx::amm_math::{
    amm_swap_asset_in, amm_swap_asset_out, change_spot_price_quality, fee_mult, Number,
};
use crate::view::{ApplyView, PaymentSandbox, ReadView};

/// Maximum number of outer `flow` strand-selection iterations (`StrandFlow.h::maxTries`).
const K_MAX_FLOW_TRIES: usize = 1000;
/// Maximum total offers considered across a `flow` execution (`StrandFlow.h::maxOffersToConsider`).
const K_MAX_OFFERS_TO_CONSIDER: u32 = 1500;
/// Maximum offers consumed per `BookStep` call (`BookStep.cpp::kMaxOffersToConsume`).
const K_MAX_OFFERS_PER_STEP: u32 = 1000;
/// Maximum `TickSize` value (no rounding).
pub const K_MAX_TICK_SIZE: u8 = 16;

const K_TICK_MOD: [u64; 17] = [
    10_000_000_000_000_000,
    1_000_000_000_000_000,
    100_000_000_000_000,
    10_000_000_000_000,
    1_000_000_000_000,
    100_000_000_000,
    10_000_000_000,
    1_000_000_000,
    100_000_000,
    10_000_000,
    1_000_000,
    100_000,
    10_000,
    1_000,
    100,
    10,
    1,
];

/// Controls offer-crossing behavior inside [`flow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferCrossing {
    /// Standard `Payment` flow.
    No,
    /// `OfferCreate` without `tfSell`.
    Yes,
    /// `OfferCreate` with `tfSell`.
    Sell,
}

/// Indicates whether a step issues or redeems IOUs at its input/output boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebtDirection {
    /// Step issues asset (or XRP endpoint).
    Issues,
    /// Step redeems existing debt.
    Redeems,
}

/// Encoded orderbook exchange-rate quality (`input / output` packed as `(exp + 100) << 56 | mantissa`).
///
/// Smaller numeric `u64` values represent **better** quality (fewer inputs per output).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quality(pub u64);

impl Quality {
    /// Identity quality (`1.0`).
    #[must_use]
    pub const fn one() -> Self {
        Self((100u64 - 15) << 56 | 1_000_000_000_000_000)
    }

    /// Computes `Quality` from `(offer_out, offer_in)` matching `rippled::Quality(Amounts{in, out})`.
    #[must_use]
    pub fn from_amounts(out_amt: &STAmount, in_amt: &STAmount) -> Self {
        Self(STAmount::get_rate(out_amt, in_amt))
    }

    /// Returns `true` if `self` is strictly better quality than `other` (`self.0 < other.0`).
    #[must_use]
    pub const fn is_better_than(self, other: Self) -> bool {
        self.0 < other.0
    }

    /// Returns `true` if `self` is at least as good quality as `other` (`self.0 <= other.0`).
    #[must_use]
    pub const fn is_at_least(self, other: Self) -> bool {
        self.0 <= other.0
    }

    /// Steps to the strictly better adjacent quality (`++threshold` in `rippled::Quality`).
    #[must_use]
    pub const fn next_better(self) -> Self {
        Self(self.0.saturating_sub(1))
    }

    /// Converts this packed quality key into an `STAmount` rate (`amountFromQuality`).
    pub fn rate(self) -> Result<STAmount, TxEngineError> {
        Ok(STAmount::amount_from_quality(self.0)?)
    }

    /// Rounds quality up (worse for taker, better for offer owner) to `digits` significant digits
    /// (`Quality::round`).
    #[must_use]
    pub fn round(self, digits: u8) -> Self {
        let idx = usize::from(digits).min(16);
        let exponent = self.0 >> 56;
        let mut mantissa = self.0 & 0x00ff_ffff_ffff_ffff;
        let m = K_TICK_MOD[idx];
        mantissa = mantissa.saturating_add(m - 1);
        mantissa -= mantissa % m;
        Self((exponent << 56) | mantissa)
    }

    /// Composes two qualities (`composedQuality(lhs, rhs)` in `Quality.cpp:151-168`).
    pub fn composed(lhs: Self, rhs: Self) -> Result<Self, TxEngineError> {
        let lhs_rate = lhs.rate()?;
        let rhs_rate = rhs.rate()?;
        let rate = lhs_rate.mul_round(&rhs_rate, Some(lhs_rate.issue()), true)?;
        if rate.is_zero() {
            return Ok(Self(0));
        }
        let exp = (i64::from(rate.exponent()) + 100) as u64;
        Ok(Self((exp << 56) | rate.mantissa()))
    }

    /// Clamps `(in_amt, out_amt)` so `in_amt <= limit`, computing `out = limit / quality`
    /// (`Quality::ceilIn` / `ceilInStrict`).
    pub fn ceil_in(
        self,
        in_amt: &STAmount,
        out_amt: &STAmount,
        limit: &STAmount,
        round_up: bool,
        strict: bool,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        if in_amt > limit {
            let q_rate = self.rate()?;
            let mut new_out = if strict {
                limit.div_round_strict(&q_rate, Some(out_amt.issue()), round_up)?
            } else {
                limit.div_round(&q_rate, Some(out_amt.issue()), round_up)?
            };
            if &new_out > out_amt {
                new_out = *out_amt;
            }
            Ok((*limit, new_out))
        } else {
            Ok((*in_amt, *out_amt))
        }
    }

    /// Clamps `(in_amt, out_amt)` so `out_amt <= limit`, computing `in = limit * quality`
    /// (`Quality::ceilOutStrict`).
    pub fn ceil_out_strict(
        self,
        in_amt: &STAmount,
        out_amt: &STAmount,
        limit: &STAmount,
        round_up: bool,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        if out_amt > limit {
            let q_rate = self.rate()?;
            let mut new_in = limit.mul_round_strict(&q_rate, Some(in_amt.issue()), round_up)?;
            if &new_in > in_amt {
                new_in = *in_amt;
            }
            Ok((new_in, *limit))
        } else {
            Ok((*in_amt, *out_amt))
        }
    }

    fn within_relative_distance(self, other: Self, dist: Number) -> Result<bool, TxEngineError> {
        if self == other {
            return Ok(true);
        }
        let r1 = Number::from_amount(&self.rate()?);
        let r2 = Number::from_amount(&other.rate()?);
        let max_r = r1.max(r2);
        let min_r = r1.min(r2);
        if max_r.is_zero() {
            return Ok(true);
        }
        Ok(((max_r - min_r) / max_r) < dist)
    }
}

/// Output produced by [`flow`].
#[derive(Debug, Clone)]
pub struct FlowOutput {
    /// Final result code (`TesSuccess`, `TecPathDry`, `TecPathPartial`, `TelFailedProcessing`, etc.).
    pub ter: TER,
    /// Total input amount consumed from `src`.
    pub actual_in: STAmount,
    /// Total output amount delivered to `dst`.
    pub actual_out: STAmount,
    /// Unfunded/expired/self-crossed offer keys identified for removal on `TecKilled` / `TecPathPartial`.
    pub removable_offers: Vec<Hash256>,
}

// ============================================================================
// Shared Domain & Step Checks
// ============================================================================

/// Returns `true` if `account` is authorized in `domain_id` (`permissioned_dex::accountInDomain`).
pub fn account_in_domain(
    view: &dyn ReadView,
    account: &AccountId,
    domain_id: Hash256,
) -> Result<bool, TxEngineError> {
    if view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0) && domain_id.is_zero() {
        return Ok(false);
    }
    let Some(sle_domain) =
        view.read(&Keylet::new(domain_id, LedgerEntryType::PermissionedDomain))?
    else {
        return Ok(false);
    };
    if sle_domain.get_account(&sf::OWNER) == Some(*account) {
        return Ok(true);
    }
    let Some(creds) = sle_domain.get_array(&sf::ACCEPTED_CREDENTIALS) else {
        return Ok(false);
    };
    let close_time = view.parent_close_time();
    for (_w, cred_obj) in creds.iter() {
        let Some(issuer) = cred_obj.get_account(&sf::ISSUER) else {
            continue;
        };
        let Some(cred_type) = cred_obj.get_vl(&sf::CREDENTIAL_TYPE) else {
            continue;
        };
        if let Some(sle_cred) = view.read(&Keylet::credential(account, &issuer, cred_type))? {
            if !sle_cred.is_flag(LSF_ACCEPTED) {
                continue;
            }
            let exp = sle_cred.get_u32(&sf::EXPIRATION).unwrap_or(u32::MAX);
            if close_time <= exp {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn offer_in_domain(
    view: &dyn ReadView,
    sle_offer: &STObject,
    domain_id: Hash256,
) -> Result<bool, TxEngineError> {
    if sle_offer.get_h256(&sf::DOMAIN_ID) != Some(domain_id) {
        return Ok(false);
    }
    if sle_offer.is_flag(LSF_HYBRID) {
        let valid_add = match sle_offer.get_array(&sf::ADDITIONAL_BOOKS) {
            Some(arr) if view.rules().enabled(&feature_ids::FIX_CLEANUP3_1_3) => arr.len() == 1,
            Some(_) => true,
            None => false,
        };
        if !valid_add {
            return Ok(false);
        }
    }
    let Some(owner) = sle_offer.get_account(&sf::ACCOUNT) else {
        return Ok(false);
    };
    account_in_domain(view, &owner, domain_id)
}

/// Checks freeze constraints on a direct hop `src -> dst` (`StepChecks.h::checkFreeze`).
fn check_freeze(
    view: &dyn ReadView,
    src: &AccountId,
    dst: &AccountId,
    currency: &Currency,
) -> Result<TER, TxEngineError> {
    if let Some(sle_dst) = read_account(view, dst)? {
        if sle_dst.is_flag(LSF_GLOBAL_FREEZE) {
            return Ok(TER::TerNoLine);
        }
    }
    if !currency.is_xrp() {
        if let Some(sle_line) = view.read(&Keylet::ripple_state(src, dst, currency))? {
            let freeze_bit = if dst > src {
                LSF_HIGH_FREEZE
            } else {
                LSF_LOW_FREEZE
            };
            if sle_line.is_flag(freeze_bit)
                || sle_line.is_flag(LSF_HIGH_DEEP_FREEZE)
                || sle_line.is_flag(LSF_LOW_DEEP_FREEZE)
            {
                return Ok(TER::TerNoLine);
            }
        }
    }
    if view
        .rules()
        .enabled(&feature_ids::FIX_FROZEN_LP_TOKEN_TRANSFER)
    {
        if let Some(sle_dst) = read_account(view, dst)? {
            if let Some(amm_id) = sle_dst.get_h256(&sf::AMMID) {
                let Some(sle_amm) = view.read(&Keylet::new(amm_id, LedgerEntryType::Amm))? else {
                    return Ok(TER::TecInternal);
                };
                for field in [&sf::ASSET, &sf::ASSET2] {
                    if let Some(asset) = sle_amm.get_issue(field) {
                        let frozen = match asset {
                            Issue::Xrp => false,
                            Issue::Iou { currency, issuer } => {
                                crate::helpers::is_frozen(view, src, &currency, &issuer)?
                            }
                            Issue::Mpt { mpt_id } => is_mpt_frozen(view, src, &mpt_id)?,
                        };
                        if frozen {
                            return Ok(TER::TerNoLine);
                        }
                    }
                }
            }
        }
    }
    Ok(TER::TesSuccess)
}

/// Checks `NoRipple` constraints across `prev -> cur -> next` (`StepChecks.h::checkNoRipple`).
fn check_no_ripple(
    view: &dyn ReadView,
    prev: &AccountId,
    cur: &AccountId,
    next: &AccountId,
    currency: &Currency,
) -> Result<TER, TxEngineError> {
    let Some(sle_in) = view.read(&Keylet::ripple_state(prev, cur, currency))? else {
        return Ok(TER::TerNoLine);
    };
    let Some(sle_out) = view.read(&Keylet::ripple_state(cur, next, currency))? else {
        return Ok(TER::TerNoLine);
    };
    let in_nr = sle_in.is_flag(if cur > prev {
        LSF_HIGH_NO_RIPPLE
    } else {
        LSF_LOW_NO_RIPPLE
    });
    let out_nr = sle_out.is_flag(if cur > next {
        LSF_HIGH_NO_RIPPLE
    } else {
        LSF_LOW_NO_RIPPLE
    });
    if in_nr && out_nr {
        Ok(TER::TerNoRipple)
    } else {
        Ok(TER::TesSuccess)
    }
}

fn check_require_auth_iou(
    view: &dyn ReadView,
    issue: &Issue,
    account: &AccountId,
) -> Result<bool, TxEngineError> {
    let Issue::Iou { currency, issuer } = issue else {
        return Ok(true);
    };
    if issuer == account {
        return Ok(true);
    }
    let Some(issuer_sle) = read_account(view, issuer)? else {
        return Ok(true);
    };
    if !issuer_sle.is_flag(LSF_REQUIRE_AUTH) {
        return Ok(true);
    }
    let Some(line) = view.read(&Keylet::ripple_state(account, issuer, currency))? else {
        return Ok(false);
    };
    Ok(line.is_flag(if account > issuer {
        LSF_LOW_AUTH
    } else {
        LSF_HIGH_AUTH
    }))
}

fn with_issue(amount: STAmount, issue: Issue) -> STAmount {
    match (amount, issue) {
        (STAmount::Iou { value, .. }, Issue::Iou { currency, issuer }) => STAmount::Iou {
            value,
            currency,
            issuer,
        },
        (other, _) => other,
    }
}

fn sum_amounts(items: &[STAmount], zero: STAmount) -> Result<STAmount, TxEngineError> {
    match items {
        [] => Ok(zero),
        [a] => Ok(*a),
        [a, b] => {
            if a <= b {
                Ok(a.add(b)?)
            } else {
                Ok(b.add(a)?)
            }
        }
        _ => {
            let mut sorted = items.to_vec();
            sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let mut acc = sorted[0];
            for item in &sorted[1..] {
                acc = acc.add(item)?;
            }
            Ok(acc)
        }
    }
}

// ============================================================================
// Step Implementations
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct DirectStepCache {
    in_amt: STAmount,
    src_to_dst: STAmount,
    out_amt: STAmount,
    src_debt_dir: DebtDirection,
}

#[derive(Debug, Clone)]
struct DirectStep {
    src: AccountId,
    dst: AccountId,
    currency: Currency,
    is_last: bool,
    offer_crossing: bool,
    cache: Option<DirectStepCache>,
}

impl PartialEq for DirectStep {
    fn eq(&self, other: &Self) -> bool {
        self.src == other.src
            && self.dst == other.dst
            && self.currency == other.currency
            && self.is_last == other.is_last
            && self.offer_crossing == other.offer_crossing
    }
}

impl DirectStep {
    fn max_payment_flow(
        &self,
        sb: &dyn ApplyView,
    ) -> Result<(STAmount, DebtDirection), TxEngineError> {
        let src_owed = account_holds(
            sb,
            &self.src,
            &self.currency,
            &self.dst,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )?;
        if !src_owed.is_zero() && !src_owed.is_negative() {
            return Ok((src_owed, DebtDirection::Redeems));
        }
        let limit = credit_limit(sb, &self.dst, &self.src, &self.currency)?;
        let avail = limit.add(&src_owed)?;
        Ok((
            with_issue(avail, Issue::iou(self.currency, self.src)?),
            DebtDirection::Issues,
        ))
    }

    fn max_flow(
        &self,
        sb: &dyn ApplyView,
        desired: &STAmount,
    ) -> Result<(STAmount, DebtDirection), TxEngineError> {
        if self.offer_crossing && self.is_last {
            return Ok((*desired, DebtDirection::Issues));
        }
        self.max_payment_flow(sb)
    }

    fn debt_direction_read(
        &self,
        sb: &dyn ReadView,
        forward: bool,
    ) -> Result<DebtDirection, TxEngineError> {
        if forward {
            if let Some(c) = &self.cache {
                return Ok(c.src_debt_dir);
            }
        }
        // In ReadView without PaymentSandbox adjustments, balance is read directly.
        // Callers inside rev/fwd use `debt_direction_apply`.
        let mut bal = credit_balance(sb, &self.dst, &self.src, &self.currency)?;
        bal = bal.neg();
        if !bal.is_zero() && !bal.is_negative() {
            Ok(DebtDirection::Redeems)
        } else {
            Ok(DebtDirection::Issues)
        }
    }

    fn debt_direction_apply(
        &self,
        sb: &dyn ApplyView,
        forward: bool,
    ) -> Result<DebtDirection, TxEngineError> {
        if forward {
            if let Some(c) = &self.cache {
                return Ok(c.src_debt_dir);
            }
        }
        let src_owed = account_holds(
            sb,
            &self.src,
            &self.currency,
            &self.dst,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )?;
        if !src_owed.is_zero() && !src_owed.is_negative() {
            Ok(DebtDirection::Redeems)
        } else {
            Ok(DebtDirection::Issues)
        }
    }

    fn quality_in(&self, sb: &dyn ReadView) -> Result<u32, TxEngineError> {
        if self.offer_crossing || self.src == self.dst {
            return Ok(QUALITY_ONE);
        }
        let Some(sle) = sb.read(&Keylet::ripple_state(&self.dst, &self.src, &self.currency))?
        else {
            return Ok(QUALITY_ONE);
        };
        let field = if self.dst < self.src {
            &sf::LOW_QUALITY_IN
        } else {
            &sf::HIGH_QUALITY_IN
        };
        let q = sle.get_u32(field).unwrap_or(0);
        Ok(if q == 0 { QUALITY_ONE } else { q })
    }

    fn quality_out(&self, sb: &dyn ReadView) -> Result<u32, TxEngineError> {
        if self.offer_crossing || self.src == self.dst {
            return Ok(QUALITY_ONE);
        }
        let Some(sle) = sb.read(&Keylet::ripple_state(&self.dst, &self.src, &self.currency))?
        else {
            return Ok(QUALITY_ONE);
        };
        let field = if self.src < self.dst {
            &sf::LOW_QUALITY_OUT
        } else {
            &sf::HIGH_QUALITY_OUT
        };
        let q = sle.get_u32(field).unwrap_or(0);
        Ok(if q == 0 { QUALITY_ONE } else { q })
    }

    fn qualities_src_redeems(
        &self,
        sb: &dyn ReadView,
        prev_step: Option<&Step>,
    ) -> Result<(u32, u32), TxEngineError> {
        let Some(prev) = prev_step else {
            return Ok((QUALITY_ONE, QUALITY_ONE));
        };
        let prev_qin = prev.line_quality_in(sb)?;
        let src_q_out = self.quality_out(sb)?;
        Ok((prev_qin.max(src_q_out), QUALITY_ONE))
    }

    fn qualities_src_issues(
        &self,
        sb: &dyn ReadView,
        prev_dir: DebtDirection,
    ) -> Result<(u32, u32), TxEngineError> {
        let src_q_out = if prev_dir == DebtDirection::Redeems {
            transfer_rate(sb, &self.src)?
        } else {
            QUALITY_ONE
        };
        let mut dst_q_in = self.quality_in(sb)?;
        if self.is_last && dst_q_in > QUALITY_ONE {
            dst_q_in = QUALITY_ONE;
        }
        Ok((src_q_out, dst_q_in))
    }

    fn quality_upper_bound(
        &self,
        v: &dyn ReadView,
        prev_dir: DebtDirection,
        prev_step: Option<&Step>,
    ) -> Result<(Option<Quality>, DebtDirection), TxEngineError> {
        let dir = self.debt_direction_read(v, true)?;
        let (src_q_out, dst_q_in) = if dir == DebtDirection::Redeems {
            self.qualities_src_redeems(v, prev_step)?
        } else {
            self.qualities_src_issues(v, prev_dir)?
        };
        let out_amt =
            STAmount::iou_from_u64(u64::from(dst_q_in), 0, false, self.currency, self.src)?;
        let in_amt =
            STAmount::iou_from_u64(u64::from(src_q_out), 0, false, self.currency, self.src)?;
        Ok((Some(Quality::from_amounts(&out_amt, &in_amt)), dir))
    }

    fn rev(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        prev_step: Option<&Step>,
        out: STAmount,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        self.cache = None;
        let zero = STAmount::zero_iou(self.currency, self.src)?;
        let (max_src_to_dst, src_debt_dir) = self.max_flow(sb, &out)?;
        let (src_q_out, dst_q_in) = if src_debt_dir == DebtDirection::Redeems {
            self.qualities_src_redeems(sb, prev_step)?
        } else {
            let prev_dir = match prev_step {
                Some(p) => p.debt_direction_apply(sb, false)?,
                None => DebtDirection::Issues,
            };
            self.qualities_src_issues(sb, prev_dir)?
        };

        if max_src_to_dst.is_zero() || max_src_to_dst.is_negative() {
            self.cache = Some(DirectStepCache {
                in_amt: zero,
                src_to_dst: zero,
                out_amt: zero,
                src_debt_dir,
            });
            return Ok((zero, zero));
        }

        let iss = Issue::iou(
            self.currency,
            if src_debt_dir == DebtDirection::Redeems {
                self.dst
            } else {
                self.src
            },
        )?;
        let src_to_dst = divide_rate(&out, dst_q_in, true)?;

        if src_to_dst <= max_src_to_dst {
            let in_amt = multiply_rate(&src_to_dst, src_q_out, true)?;
            self.cache = Some(DirectStepCache {
                in_amt,
                src_to_dst,
                out_amt: out,
                src_debt_dir,
            });
            let send_amt = with_issue(src_to_dst, iss);
            let ter = ripple_credit(sb, &self.src, &self.dst, &send_amt)?;
            if !ter.is_tes_success() {
                return Err(TxEngineError::CorruptLedgerState(format!(
                    "DirectStep rev ripple_credit failed: {ter}"
                )));
            }
            Ok((in_amt, out))
        } else {
            let in_amt = multiply_rate(&max_src_to_dst, src_q_out, true)?;
            let actual_out = multiply_rate(&max_src_to_dst, dst_q_in, false)?;
            self.cache = Some(DirectStepCache {
                in_amt,
                src_to_dst: max_src_to_dst,
                out_amt: actual_out,
                src_debt_dir,
            });
            let send_amt = with_issue(max_src_to_dst, iss);
            let ter = ripple_credit(sb, &self.src, &self.dst, &send_amt)?;
            if !ter.is_tes_success() {
                return Err(TxEngineError::CorruptLedgerState(format!(
                    "DirectStep rev ripple_credit failed: {ter}"
                )));
            }
            Ok((in_amt, actual_out))
        }
    }

    fn set_cache_limiting(
        &mut self,
        fwd_in: STAmount,
        fwd_src_to_dst: STAmount,
        fwd_out: STAmount,
        src_debt_dir: DebtDirection,
    ) {
        let Some(ref mut c) = self.cache else {
            self.cache = Some(DirectStepCache {
                in_amt: fwd_in,
                src_to_dst: fwd_src_to_dst,
                out_amt: fwd_out,
                src_debt_dir,
            });
            return;
        };
        if c.in_amt < fwd_in {
            if let Ok(small_diff) = STAmount::iou_from_u64(1, -9, false, self.currency, self.src) {
                if let Ok(diff) = fwd_in.sub(&c.in_amt) {
                    if diff > small_diff {
                        let ratio_over = c.in_amt.mantissa() == 0
                            || fwd_in.exponent() != c.in_amt.exponent()
                            || (fwd_in.mantissa() as f64 / c.in_amt.mantissa() as f64) > 1.01;
                        if ratio_over {
                            *c = DirectStepCache {
                                in_amt: fwd_in,
                                src_to_dst: fwd_src_to_dst,
                                out_amt: fwd_out,
                                src_debt_dir,
                            };
                            return;
                        }
                    }
                }
            }
        }
        c.in_amt = fwd_in;
        if fwd_src_to_dst < c.src_to_dst {
            c.src_to_dst = fwd_src_to_dst;
        }
        if fwd_out < c.out_amt {
            c.out_amt = fwd_out;
        }
        c.src_debt_dir = src_debt_dir;
    }

    fn fwd(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        prev_step: Option<&Step>,
        in_amt: STAmount,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        let cached_src_to_dst = self.cache.as_ref().map_or(in_amt, |c| c.src_to_dst);
        let zero = STAmount::zero_iou(self.currency, self.src)?;
        let (max_src_to_dst, src_debt_dir) = self.max_flow(sb, &cached_src_to_dst)?;
        let (src_q_out, dst_q_in) = if src_debt_dir == DebtDirection::Redeems {
            self.qualities_src_redeems(sb, prev_step)?
        } else {
            let prev_dir = match prev_step {
                Some(p) => p.debt_direction_apply(sb, true)?,
                None => DebtDirection::Issues,
            };
            self.qualities_src_issues(sb, prev_dir)?
        };

        if max_src_to_dst.is_zero() || max_src_to_dst.is_negative() {
            self.cache = Some(DirectStepCache {
                in_amt: zero,
                src_to_dst: zero,
                out_amt: zero,
                src_debt_dir,
            });
            return Ok((zero, zero));
        }

        let iss = Issue::iou(
            self.currency,
            if src_debt_dir == DebtDirection::Redeems {
                self.dst
            } else {
                self.src
            },
        )?;
        let src_to_dst = divide_rate(&in_amt, src_q_out, false)?;

        if src_to_dst <= max_src_to_dst {
            let out_amt = multiply_rate(&src_to_dst, dst_q_in, false)?;
            self.set_cache_limiting(in_amt, src_to_dst, out_amt, src_debt_dir);
        } else {
            let actual_in = multiply_rate(&max_src_to_dst, src_q_out, true)?;
            let out_amt = multiply_rate(&max_src_to_dst, dst_q_in, false)?;
            self.set_cache_limiting(actual_in, max_src_to_dst, out_amt, src_debt_dir);
        }

        let c = self.cache.as_ref().expect("cache set above").clone();
        let send_amt = with_issue(c.src_to_dst, iss);
        let ter = ripple_credit(sb, &self.src, &self.dst, &send_amt)?;
        if !ter.is_tes_success() {
            return Err(TxEngineError::CorruptLedgerState(format!(
                "DirectStep fwd ripple_credit failed: {ter}"
            )));
        }
        Ok((c.in_amt, c.out_amt))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct XrpEndpointStep {
    acc: AccountId,
    is_last: bool,
    reserve_reduction: i32,
    cache: Option<u64>,
}

impl XrpEndpointStep {
    fn apply_xrp(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        req_drops: u64,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        let bal = xrp_liquid_apply(sb, &self.acc, self.reserve_reduction)?;
        let res = if self.is_last {
            req_drops
        } else {
            bal.min(req_drops)
        };
        if res == 0 {
            self.cache = Some(0);
            return Ok((STAmount::zero_xrp(), STAmount::zero_xrp()));
        }
        let acct_keylet = Keylet::account(&self.acc);
        let Some(mut sle) = sb.peek(&acct_keylet)? else {
            return Ok((STAmount::zero_xrp(), STAmount::zero_xrp()));
        };
        let cur = match sle.get_amount(&sf::BALANCE) {
            Some(STAmount::Xrp { drops, negative }) if !negative => drops,
            _ => return Err(TxEngineError::MissingField("Balance")),
        };
        let cur_amt = STAmount::xrp(cur)?;
        let amt = STAmount::xrp(res)?;
        let next = if self.is_last {
            let n = cur
                .checked_add(res)
                .ok_or_else(|| TxEngineError::CorruptLedgerState("XRP balance overflow".into()))?;
            sb.credit_hook_iou(&AccountId::ZERO, &self.acc, &amt, &cur_amt.neg());
            n
        } else {
            if cur < res {
                return Ok((STAmount::zero_xrp(), STAmount::zero_xrp()));
            }
            sb.credit_hook_iou(&self.acc, &AccountId::ZERO, &amt, &cur_amt);
            cur - res
        };
        sle.set_amount(sf::BALANCE, STAmount::xrp(next)?)?;
        sb.update(acct_keylet.key, sle)?;
        self.cache = Some(res);
        Ok((amt, amt))
    }
}

#[derive(Debug, Clone)]
struct BookTipEntry {
    dir_key: Hash256,
    page_num: u64,
    quality: Quality,
    offer_key: Hash256,
    offer_sle: Option<STObject>,
}

fn dir_first(
    view: &dyn ReadView,
    root_key: Hash256,
) -> Result<Option<(u64, Hash256)>, TxEngineError> {
    let mut page = 0u64;
    loop {
        let page_keylet = Keylet::page(root_key, page);
        let Some(dir_sle) = view.read(&page_keylet)? else {
            return Ok(None);
        };
        if let Some(first_key) = dir_sle
            .get_vector256(&sf::INDEXES)
            .and_then(|v| v.first().copied())
        {
            return Ok(Some((page, first_key)));
        }
        let next_page = dir_sle.get_u64(&sf::INDEX_NEXT).unwrap_or(0);
        if next_page == 0 {
            return Ok(None);
        }
        page = next_page;
    }
}

// ============================================================================
// MPT Endpoint Step (`MPTEndpointStep.cpp`) & AMM Liquidity (`AMMLiquidity/AMMOffer`)
// ============================================================================

const K_MAX_AMM_ITERATIONS: u16 = 30;

const K_FIB_SEQ: [u32; 30] = [
    1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 377, 610, 987, 1597, 2584, 4181, 6765, 10946,
    17711, 28657, 46368, 75025, 121393, 196418, 317811, 514229, 832040, 1346269,
];

fn mul_ratio_mpt(val: u64, num: u32, den: u32, round_up: bool) -> Result<u64, TxEngineError> {
    if den == 0 {
        return Err(TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow));
    }
    let prod = u128::from(val) * u128::from(num);
    let d = u128::from(den);
    let q = prod / d;
    let r = prod % d;
    let res = if round_up && r != 0 { q + 1 } else { q };
    u64::try_from(res).map_err(|_| TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow))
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
    sle.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(*mpt_id))?;
    // `sfMPTAmount` is `soeDEFAULT` (default 0) on `ltMPTOKEN` — omit when zero.
    sle.set_u64(sf::OWNER_NODE, owner_node)?;
    view.insert(tok_k.key, sle)?;
    let _ = adjust_owner_count(view, holder, 1)?;
    Ok(TER::TesSuccess)
}

fn flow_mpt_send(
    sb: &mut PaymentSandbox<'_>,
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
        let ter = check_create_mpt(sb, mpt_id, receiver)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    }

    let iss_k = Keylet::mptoken_issuance(mpt_id);
    let Some(mut sle_issuance) = sb.peek(&iss_k)? else {
        return Ok(TER::TecObjectNotFound);
    };
    let max_amount = sle_issuance
        .get_u64(&sf::MAXIMUM_AMOUNT)
        .unwrap_or(K_MAX_MP_TOKEN_AMOUNT);
    let mut outstanding = sle_issuance.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
    let available = (max_amount as i64).saturating_sub(outstanding as i64);

    if *sender == issuer {
        if !allow_overflow {
            let mpt_v2 = sb.rules().enabled(&feature_ids::MP_TOKENS_V2);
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
        let tok_k = Keylet::mptoken(&iss_k.key, sender);
        let Some(mut sle_tok) = sb.peek(&tok_k)? else {
            return Ok(TER::TecNoAuth);
        };
        let bal = sle_tok.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
        if bal < amt {
            return Ok(TER::TecInsufficientFunds);
        }
        sb.credit_hook_mpt(sender, receiver, mpt_id, amt, bal, available);
        let next_bal = bal - amt;
        if next_bal == 0 {
            sle_tok.remove(&sf::MPT_AMOUNT);
        } else {
            sle_tok.set_u64(sf::MPT_AMOUNT, next_bal)?;
        }
        sb.update(tok_k.key, sle_tok)?;
    }

    if *receiver == issuer {
        if outstanding < amt {
            return Ok(TER::TecInternal);
        }
        sle_issuance.set_u64(sf::OUTSTANDING_AMOUNT, outstanding - amt)?;
    } else {
        let tok_k = Keylet::mptoken(&iss_k.key, receiver);
        let Some(mut sle_tok) = sb.peek(&tok_k)? else {
            return Ok(TER::TecNoAuth);
        };
        let bal = sle_tok.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
        let Some(new_bal) = bal.checked_add(amt) else {
            return Ok(TER::TecInternal);
        };
        if new_bal > K_MAX_MP_TOKEN_AMOUNT && !sb.rules().enabled(&feature_ids::MP_TOKENS_V2) {
            return Ok(TER::TecInternal);
        }
        if *sender == issuer {
            sb.credit_hook_mpt(sender, receiver, mpt_id, amt, bal, available);
        }
        sle_tok.set_u64(sf::MPT_AMOUNT, new_bal)?;
        sb.update(tok_k.key, sle_tok)?;
    }

    sb.update(iss_k.key, sle_issuance)?;
    Ok(TER::TesSuccess)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MptEndpointCache {
    in_amt: STAmount,
    src_to_dst: STAmount,
    out_amt: STAmount,
    src_debt_dir: DebtDirection,
}

#[derive(Debug, Clone)]
struct MptEndpointStep {
    src: AccountId,
    dst: AccountId,
    mpt_id: [u8; 24],
    is_last: bool,
    offer_crossing: bool,
    has_prev_step: bool,
    cache: Option<MptEndpointCache>,
}

impl PartialEq for MptEndpointStep {
    fn eq(&self, other: &Self) -> bool {
        self.src == other.src && self.dst == other.dst && self.mpt_id == other.mpt_id
    }
}

impl MptEndpointStep {
    fn issuer(&self) -> AccountId {
        AccountId::from_slice(&self.mpt_id[4..24]).unwrap_or(AccountId::ZERO)
    }

    fn issue(&self) -> Issue {
        Issue::Mpt {
            mpt_id: self.mpt_id,
        }
    }

    fn reset_cache(&mut self, dir: DebtDirection) {
        let z = STAmount::zero_for_issue(self.issue());
        self.cache = Some(MptEndpointCache {
            in_amt: z,
            src_to_dst: z,
            out_amt: z,
            src_debt_dir: dir,
        });
    }

    fn max_payment_flow(
        &self,
        sb: &dyn ReadView,
    ) -> Result<(STAmount, DebtDirection), TxEngineError> {
        let max_flow = account_holds_mpt(
            sb,
            &self.src,
            &self.mpt_id,
            FreezeHandling::IgnoreFreeze,
            false,
            SpendableHandling::FullBalance,
        )?;
        let issuer = self.issuer();
        if self.src != issuer {
            return Ok((max_flow, DebtDirection::Redeems));
        }
        if !self.has_prev_step {
            return Ok((max_flow, DebtDirection::Issues));
        }
        if let Some(sle) = sb.read(&Keylet::mptoken_issuance(&self.mpt_id))? {
            let max_amt = sle
                .get_u64(&sf::MAXIMUM_AMOUNT)
                .unwrap_or(K_MAX_MP_TOKEN_AMOUNT);
            return Ok((
                STAmount::mpt(max_amt, false, self.mpt_id)?,
                DebtDirection::Issues,
            ));
        }
        Ok((
            STAmount::zero_for_issue(self.issue()),
            DebtDirection::Issues,
        ))
    }

    fn debt_direction_apply(&self, forward: bool) -> DebtDirection {
        if forward {
            if let Some(ref c) = self.cache {
                return c.src_debt_dir;
            }
        }
        if self.src == self.issuer() {
            DebtDirection::Issues
        } else {
            DebtDirection::Redeems
        }
    }

    fn qualities_src_redeems(
        &self,
        sb: &dyn ReadView,
        prev_step: Option<&Step>,
    ) -> Result<(u32, u32), TxEngineError> {
        let prev_q_in = match prev_step {
            Some(p) => p.line_quality_in(sb)?,
            None => return Ok((QUALITY_ONE, QUALITY_ONE)),
        };
        Ok((prev_q_in.max(QUALITY_ONE), QUALITY_ONE))
    }

    fn qualities_src_issues(
        &self,
        sb: &dyn ReadView,
        prev_dir: DebtDirection,
    ) -> Result<(u32, u32), TxEngineError> {
        let src_q_out = if prev_dir == DebtDirection::Redeems {
            u32::try_from(mpt_transfer_rate(sb, &self.mpt_id)?).unwrap_or(u32::MAX)
        } else {
            QUALITY_ONE
        };
        Ok((src_q_out, QUALITY_ONE))
    }

    fn quality_upper_bound(
        &self,
        v: &dyn ReadView,
        prev_dir: DebtDirection,
        prev_step: Option<&Step>,
    ) -> Result<(Option<Quality>, DebtDirection), TxEngineError> {
        let dir = self.debt_direction_apply(false);
        let (src_q_out, _dst_q_in) = if dir == DebtDirection::Redeems {
            self.qualities_src_redeems(v, prev_step)?
        } else {
            self.qualities_src_issues(v, prev_dir)?
        };
        let one = STAmount::mpt(u64::from(QUALITY_ONE), false, self.mpt_id)?;
        let out = STAmount::mpt(u64::from(src_q_out), false, self.mpt_id)?;
        Ok((Some(Quality::from_amounts(&one, &out)), dir))
    }

    fn rev(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        prev_step: Option<&Step>,
        out: STAmount,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        self.cache = None;
        let zero = STAmount::zero_for_issue(self.issue());
        let (max_src_to_dst, src_debt_dir) = self.max_payment_flow(sb)?;
        let (src_q_out, _dst_q_in) = if src_debt_dir == DebtDirection::Redeems {
            self.qualities_src_redeems(sb, prev_step)?
        } else {
            let prev_dir = match prev_step {
                Some(p) => p.debt_direction_apply(sb, false)?,
                None => DebtDirection::Issues,
            };
            self.qualities_src_issues(sb, prev_dir)?
        };

        if max_src_to_dst.is_zero() || max_src_to_dst.is_negative() {
            self.reset_cache(src_debt_dir);
            return Ok((zero, zero));
        }

        let max_repr = mul_ratio_mpt(K_MAX_MP_TOKEN_AMOUNT, QUALITY_ONE, src_q_out, false)?;
        let src_to_dst_val = out.mantissa().min(max_src_to_dst.mantissa()).min(max_repr);
        let in_val = mul_ratio_mpt(src_to_dst_val, src_q_out, QUALITY_ONE, true)?;

        let src_to_dst = STAmount::mpt(src_to_dst_val, false, self.mpt_id)?;
        let in_amt = STAmount::mpt(in_val, false, self.mpt_id)?;

        self.cache = Some(MptEndpointCache {
            in_amt,
            src_to_dst,
            out_amt: src_to_dst,
            src_debt_dir,
        });

        let ter = flow_mpt_send(
            sb,
            &self.src,
            &self.dst,
            &self.mpt_id,
            src_to_dst_val,
            self.has_prev_step,
            self.offer_crossing && self.is_last,
        )?;
        if !ter.is_tes_success() {
            self.reset_cache(src_debt_dir);
            return Ok((zero, zero));
        }
        Ok((in_amt, src_to_dst))
    }

    fn set_cache_limiting(
        &mut self,
        fwd_in: STAmount,
        fwd_src_to_dst: STAmount,
        fwd_out: STAmount,
        src_debt_dir: DebtDirection,
    ) {
        let Some(ref mut c) = self.cache else {
            self.cache = Some(MptEndpointCache {
                in_amt: fwd_in,
                src_to_dst: fwd_src_to_dst,
                out_amt: fwd_out,
                src_debt_dir,
            });
            return;
        };
        if c.in_amt < fwd_in {
            let diff = fwd_in.mantissa().saturating_sub(c.in_amt.mantissa());
            if diff > 1 {
                let ratio_over = c.in_amt.mantissa() == 0
                    || u128::from(fwd_in.mantissa()) * 100 > u128::from(c.in_amt.mantissa()) * 101;
                if ratio_over {
                    *c = MptEndpointCache {
                        in_amt: fwd_in,
                        src_to_dst: fwd_src_to_dst,
                        out_amt: fwd_out,
                        src_debt_dir,
                    };
                    return;
                }
            }
        }
        c.in_amt = fwd_in;
        if fwd_src_to_dst < c.src_to_dst {
            c.src_to_dst = fwd_src_to_dst;
        }
        if fwd_out < c.out_amt {
            c.out_amt = fwd_out;
        }
        c.src_debt_dir = src_debt_dir;
    }

    fn fwd(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        prev_step: Option<&Step>,
        in_amt: STAmount,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        let zero = STAmount::zero_for_issue(self.issue());
        let (max_src_to_dst, src_debt_dir) = self.max_payment_flow(sb)?;
        let (src_q_out, _dst_q_in) = if src_debt_dir == DebtDirection::Redeems {
            self.qualities_src_redeems(sb, prev_step)?
        } else {
            let prev_dir = match prev_step {
                Some(p) => p.debt_direction_apply(sb, true)?,
                None => DebtDirection::Issues,
            };
            self.qualities_src_issues(sb, prev_dir)?
        };

        if max_src_to_dst.is_zero() || max_src_to_dst.is_negative() {
            self.reset_cache(src_debt_dir);
            return Ok((zero, zero));
        }

        let src_to_dst_val = mul_ratio_mpt(in_amt.mantissa(), QUALITY_ONE, src_q_out, false)?;
        let src_to_dst = STAmount::mpt(src_to_dst_val, false, self.mpt_id)?;
        if src_to_dst <= max_src_to_dst {
            self.set_cache_limiting(in_amt, src_to_dst, src_to_dst, src_debt_dir);
        } else {
            let Ok(actual_in_val) =
                mul_ratio_mpt(max_src_to_dst.mantissa(), src_q_out, QUALITY_ONE, true)
            else {
                self.reset_cache(src_debt_dir);
                return Ok((zero, zero));
            };
            let actual_in = STAmount::mpt(actual_in_val, false, self.mpt_id)?;
            self.set_cache_limiting(actual_in, max_src_to_dst, max_src_to_dst, src_debt_dir);
        }

        let c = self
            .cache
            .clone()
            .ok_or(TxEngineError::InvalidViewOperation(
                "flow step cache not populated",
            ))?;
        let ter = flow_mpt_send(
            sb,
            &self.src,
            &self.dst,
            &self.mpt_id,
            c.src_to_dst.mantissa(),
            self.has_prev_step,
            self.offer_crossing && self.is_last,
        )?;
        if !ter.is_tes_success() {
            self.reset_cache(src_debt_dir);
            return Ok((zero, zero));
        }
        Ok((c.in_amt, c.out_amt))
    }
}

#[derive(Debug)]
struct AmmContextInner {
    account: AccountId,
    multi_path: Cell<bool>,
    amm_used: Cell<bool>,
    amm_iters: Cell<u16>,
}

#[derive(Debug, Clone)]
struct AmmContext(Rc<AmmContextInner>);

impl AmmContext {
    fn new(account: AccountId, multi_path: bool) -> Self {
        Self(Rc::new(AmmContextInner {
            account,
            multi_path: Cell::new(multi_path),
            amm_used: Cell::new(false),
            amm_iters: Cell::new(0),
        }))
    }

    fn account(&self) -> AccountId {
        self.0.account
    }

    fn multi_path(&self) -> bool {
        self.0.multi_path.get()
    }

    fn set_multi_path(&self, v: bool) {
        self.0.multi_path.set(v);
    }

    fn set_amm_used(&self) {
        self.0.amm_used.set(true);
    }

    fn clear(&self) {
        self.0.amm_used.set(false);
    }

    fn update(&self) {
        if self.0.amm_used.get() {
            self.0
                .amm_iters
                .set(self.0.amm_iters.get().saturating_add(1));
        }
        self.0.amm_used.set(false);
    }

    fn cur_iters(&self) -> u16 {
        self.0.amm_iters.get()
    }

    fn max_iters_reached(&self) -> bool {
        self.0.amm_iters.get() >= K_MAX_AMM_ITERATIONS
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfferType {
    Clob,
    Amm,
}

#[derive(Debug, Clone)]
struct QualityFunction {
    m: Number,
    b: Number,
    constant_quality: Option<Quality>,
}

impl QualityFunction {
    fn clob_like(quality: Quality) -> Result<Self, TxEngineError> {
        let rate = Number::from_amount(&quality.rate()?);
        if rate <= Number::ZERO {
            return Err(TxEngineError::CorruptLedgerState(
                "QualityFunction quality rate is 0".into(),
            ));
        }
        Ok(Self {
            m: Number::ZERO,
            b: Number::ONE / rate,
            constant_quality: Some(quality),
        })
    }

    fn amm(bal_in: &STAmount, bal_out: &STAmount, tfee: u16) -> Result<Self, TxEngineError> {
        if bal_in.is_zero() || bal_in.is_negative() || bal_out.is_zero() || bal_out.is_negative() {
            return Err(TxEngineError::CorruptLedgerState(
                "QualityFunction AMM amounts are 0".into(),
            ));
        }
        let cfee = fee_mult(tfee);
        let p_in = Number::from_amount(bal_in);
        let p_out = Number::from_amount(bal_out);
        Ok(Self {
            m: (-cfee) / p_in,
            b: p_out * cfee / p_in,
            constant_quality: None,
        })
    }

    fn is_const(&self) -> bool {
        self.constant_quality.is_some()
    }

    fn combine(&mut self, qf: &Self) {
        self.m = self.m + self.b * qf.m;
        self.b = self.b * qf.b;
        if !self.m.is_zero() {
            self.constant_quality = None;
        }
    }

    fn out_from_avg_q(&self, quality: Quality) -> Result<Option<Number>, TxEngineError> {
        if self.m.is_zero() {
            return Ok(None);
        }
        let q_rate = Number::from_amount(&quality.rate()?);
        if q_rate.is_zero() {
            return Ok(None);
        }
        let inv = Number::ONE.div_round(q_rate, RoundingMode::Upward)?;
        let num = inv.sub_round(self.b, RoundingMode::Upward)?;
        let out = num.div_round(self.m, RoundingMode::Upward)?;
        if out <= Number::ZERO {
            Ok(None)
        } else {
            Ok(Some(out))
        }
    }

    fn satisfies_avg_q(&self, quality: Quality, out: Number) -> Result<bool, TxEngineError> {
        let q_rate = Number::from_amount(&quality.rate()?);
        if q_rate.is_zero() {
            return Ok(false);
        }
        Ok((self.m * out + self.b) >= (Number::ONE / q_rate))
    }
}

#[derive(Debug, Clone)]
struct AmmOffer {
    amm_account: AccountId,
    trading_fee: u16,
    bal_in: STAmount,
    bal_out: STAmount,
    in_amt: STAmount,
    out_amt: STAmount,
    quality: Quality,
    amm_ctx: AmmContext,
}

impl AmmOffer {
    fn limit_out(
        &self,
        limit: &STAmount,
        round_up: bool,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        if self.amm_ctx.multi_path() {
            self.quality
                .ceil_out_strict(&self.in_amt, &self.out_amt, limit, round_up)
        } else {
            let new_in = amm_swap_asset_out(&self.bal_in, &self.bal_out, limit, self.trading_fee)?;
            Ok((new_in, *limit))
        }
    }

    fn limit_in(
        &self,
        limit: &STAmount,
        fix_reduced_v2: bool,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        if self.amm_ctx.multi_path() {
            self.quality.ceil_in(
                &self.in_amt,
                &self.out_amt,
                limit,
                !fix_reduced_v2,
                fix_reduced_v2,
            )
        } else {
            let new_out = amm_swap_asset_in(&self.bal_in, &self.bal_out, limit, self.trading_fee)?;
            Ok((*limit, new_out))
        }
    }

    fn get_quality_func(&self) -> Result<QualityFunction, TxEngineError> {
        if self.amm_ctx.multi_path() {
            QualityFunction::clob_like(self.quality)
        } else {
            QualityFunction::amm(&self.bal_in, &self.bal_out, self.trading_fee)
        }
    }

    fn check_invariant(
        &self,
        consumed_in: &STAmount,
        consumed_out: &STAmount,
    ) -> Result<bool, TxEngineError> {
        if consumed_in > &self.in_amt || consumed_out > &self.out_amt {
            return Ok(false);
        }
        let b_in = Number::from_amount(&self.bal_in);
        let b_out = Number::from_amount(&self.bal_out);
        let product = b_in * b_out;
        let new_in = b_in + Number::from_amount(consumed_in);
        let new_out = b_out - Number::from_amount(consumed_out);
        let new_product = new_in * new_out;
        if new_product >= product {
            return Ok(true);
        }
        let tol = Number::new(1, -7)?;
        Ok(crate::tx::amm_math::within_relative_distance(
            product,
            new_product,
            tol,
        ))
    }
}

#[derive(Debug, Clone)]
struct AmmLiquidity {
    amm_account: AccountId,
    trading_fee: u16,
    book_in: Issue,
    book_out: Issue,
    initial_balances: (STAmount, STAmount),
    amm_ctx: AmmContext,
}

impl AmmLiquidity {
    fn new(
        view: &dyn ReadView,
        amm_account: AccountId,
        trading_fee: u16,
        book_in: Issue,
        book_out: Issue,
        amm_ctx: AmmContext,
    ) -> Result<Self, TxEngineError> {
        let initial_balances = Self::fetch_balances_for(view, &amm_account, &book_in, &book_out)?;
        Ok(Self {
            amm_account,
            trading_fee,
            book_in,
            book_out,
            initial_balances,
            amm_ctx,
        })
    }

    fn fetch_balances_for(
        view: &dyn ReadView,
        amm_account: &AccountId,
        book_in: &Issue,
        book_out: &Issue,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        let mut bal_in = amm_pool_holds(view, amm_account, book_in)?;
        let mut bal_out = amm_pool_holds(view, amm_account, book_out)?;
        if is_issue_frozen_for_acct(view, amm_account, book_in)? {
            bal_in = STAmount::zero_for_issue(*book_in);
        }
        if is_issue_frozen_for_acct(view, amm_account, book_out)? {
            bal_out = STAmount::zero_for_issue(*book_out);
        }
        Ok((bal_in, bal_out))
    }

    fn max_offer(
        &self,
        bal_in: &STAmount,
        bal_out: &STAmount,
    ) -> Result<Option<AmmOffer>, TxEngineError> {
        let pct = Number::new(99, -2)?;
        let out_amt = Number::from_amount(bal_out)
            .mul_round(pct, RoundingMode::ToNearest)?
            .to_stamount(self.book_out, RoundingMode::Downward)?;
        if out_amt.is_zero() || out_amt.is_negative() || &out_amt >= bal_out {
            return Ok(None);
        }
        let in_amt = amm_swap_asset_out(bal_in, bal_out, &out_amt, self.trading_fee)?;
        if in_amt.is_zero() || in_amt.is_negative() {
            return Ok(None);
        }
        Ok(Some(AmmOffer {
            amm_account: self.amm_account,
            trading_fee: self.trading_fee,
            bal_in: *bal_in,
            bal_out: *bal_out,
            in_amt,
            out_amt,
            quality: Quality::from_amounts(bal_out, bal_in),
            amm_ctx: self.amm_ctx.clone(),
        }))
    }

    fn generate_fib_seq_offer(
        &self,
        bal_in: &STAmount,
        bal_out: &STAmount,
    ) -> Result<Option<(STAmount, STAmount)>, TxEngineError> {
        let init_pct = Number::new(25, -5)?; // 5 / 20000
        let init_in = init_pct
            .mul_round(
                Number::from_amount(&self.initial_balances.0),
                RoundingMode::ToNearest,
            )?
            .to_stamount(self.book_in, RoundingMode::Upward)?;
        let init_out = amm_swap_asset_in(
            &self.initial_balances.0,
            &self.initial_balances.1,
            &init_in,
            self.trading_fee,
        )?;
        let iters = self.amm_ctx.cur_iters();
        if iters == 0 {
            if init_in.is_zero() || init_out.is_zero() {
                return Ok(None);
            }
            return Ok(Some((init_in, init_out)));
        }
        let idx = usize::from(iters - 1);
        if idx >= K_FIB_SEQ.len() {
            return Ok(None);
        }
        let fib = Number::from_u64(u64::from(K_FIB_SEQ[idx]));
        let cur_out = Number::from_amount(&init_out)
            .mul_round(fib, RoundingMode::ToNearest)?
            .to_stamount(self.book_out, RoundingMode::Downward)?;
        if cur_out.is_zero() || &cur_out >= bal_out {
            return Ok(None);
        }
        let cur_in = amm_swap_asset_out(bal_in, bal_out, &cur_out, self.trading_fee)?;
        if cur_in.is_zero() || cur_in.is_negative() {
            return Ok(None);
        }
        Ok(Some((cur_in, cur_out)))
    }

    fn get_offer(
        &self,
        view: &dyn ReadView,
        clob_quality: Option<Quality>,
    ) -> Result<Option<AmmOffer>, TxEngineError> {
        if self.amm_ctx.max_iters_reached() {
            return Ok(None);
        }
        let (bal_in, bal_out) =
            Self::fetch_balances_for(view, &self.amm_account, &self.book_in, &self.book_out)?;
        if bal_in.is_zero() || bal_in.is_negative() || bal_out.is_zero() || bal_out.is_negative() {
            return Ok(None);
        }
        let spot_q = Quality::from_amounts(&bal_out, &bal_in);
        if let Some(cq) = clob_quality {
            let tol = Number::new(1, -7)?;
            if !spot_q.is_better_than(cq) || spot_q.within_relative_distance(cq, tol)? {
                return Ok(None);
            }
        }
        if self.amm_ctx.multi_path() {
            let Some((in_amt, out_amt)) = self.generate_fib_seq_offer(&bal_in, &bal_out)? else {
                return Ok(None);
            };
            let q = Quality::from_amounts(&out_amt, &in_amt);
            if let Some(cq) = clob_quality {
                if !q.is_at_least(cq) {
                    return Ok(None);
                }
            }
            return Ok(Some(AmmOffer {
                amm_account: self.amm_account,
                trading_fee: self.trading_fee,
                bal_in,
                bal_out,
                in_amt,
                out_amt,
                quality: q,
                amm_ctx: self.amm_ctx.clone(),
            }));
        }
        let Some(cq) = clob_quality else {
            return self.max_offer(&bal_in, &bal_out);
        };
        let cq_rate = cq.rate()?;
        if let Some((in_amt, out_amt)) =
            change_spot_price_quality(&bal_in, &bal_out, cq.0, &cq_rate, self.trading_fee)?
        {
            return Ok(Some(AmmOffer {
                amm_account: self.amm_account,
                trading_fee: self.trading_fee,
                bal_in,
                bal_out,
                in_amt,
                out_amt,
                quality: Quality::from_amounts(&out_amt, &in_amt),
                amm_ctx: self.amm_ctx.clone(),
            }));
        }
        if view.rules().enabled(&feature_ids::FIX_AM_MV1_2) {
            if let Some(max_amm) = self.max_offer(&bal_in, &bal_out)? {
                // Match `rippled` `AMMLiquidity::getOffer`: compare `Quality{maxAMMOffer->amount()}`
                // (actual swap amounts including trading fee), NOT `max_amm.quality` (spot balances).
                let max_amm_q = Quality::from_amounts(&max_amm.out_amt, &max_amm.in_amt);
                if max_amm_q.is_better_than(cq) {
                    return Ok(Some(max_amm));
                }
            }
        }
        Ok(None)
    }
}

enum ActiveOffer {
    Clob {
        offer_key: Hash256,
        offer_sle: STObject,
        quality: Quality,
        in_amt: STAmount,
        out_amt: STAmount,
        funded: bool,
    },
    Amm(AmmOffer),
}

impl ActiveOffer {
    fn owner(&self) -> AccountId {
        match self {
            Self::Clob { offer_sle, .. } => offer_sle
                .get_account(&sf::ACCOUNT)
                .unwrap_or(AccountId::ZERO),
            Self::Amm(a) => a.amm_account,
        }
    }

    fn quality(&self) -> Quality {
        match self {
            Self::Clob { quality, .. } => *quality,
            Self::Amm(a) => a.quality,
        }
    }

    fn is_funded(&self) -> bool {
        match self {
            Self::Clob { funded, .. } => *funded,
            Self::Amm(_) => true,
        }
    }

    fn is_amm(&self) -> bool {
        matches!(self, Self::Amm(_))
    }

    fn adjust_rates(&self, ofr_in_rate: u32, ofr_out_rate: u32) -> (u32, u32) {
        match self {
            Self::Clob { .. } => (ofr_in_rate, ofr_out_rate),
            Self::Amm(_) => (ofr_in_rate, QUALITY_ONE),
        }
    }

    fn limit_out(
        &self,
        in_amt: &STAmount,
        out_amt: &STAmount,
        limit: &STAmount,
        round_up: bool,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        match self {
            Self::Clob { quality, .. } => quality.ceil_out_strict(in_amt, out_amt, limit, round_up),
            Self::Amm(a) => a.limit_out(limit, round_up),
        }
    }

    fn limit_in(
        &self,
        in_amt: &STAmount,
        out_amt: &STAmount,
        limit: &STAmount,
        fix_reduced_v2: bool,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        match self {
            Self::Clob { quality, .. } => {
                quality.ceil_in(in_amt, out_amt, limit, !fix_reduced_v2, fix_reduced_v2)
            }
            Self::Amm(a) => a.limit_in(limit, fix_reduced_v2),
        }
    }
}

#[derive(Debug, Clone)]
struct BookStep {
    book_in: Issue,
    book_out: Issue,
    domain: Option<Hash256>,
    strand_src: AccountId,
    strand_dst: AccountId,
    strand_deliver: Issue,
    owner_pays_transfer_fee: bool,
    offer_crossing: OfferCrossing,
    default_path: bool,
    has_prev_step: bool,
    quality_threshold: Option<Quality>,
    max_in: Option<u64>,
    amm_liquidity: Option<AmmLiquidity>,
    inactive: bool,
    offers_used: u32,
    cache_in: Option<STAmount>,
    cache_out: Option<STAmount>,
}

impl PartialEq for BookStep {
    fn eq(&self, other: &Self) -> bool {
        self.book_in == other.book_in
            && self.book_out == other.book_out
            && self.domain == other.domain
    }
}

fn can_mpt_trade_issue(view: &dyn ReadView, issue: &Issue) -> Result<bool, TxEngineError> {
    match issue {
        Issue::Mpt { mpt_id } => Ok(can_mpt_trade(view, mpt_id)?.is_tes_success()),
        _ => Ok(true),
    }
}

impl BookStep {
    fn book_base(&self) -> Keylet {
        Keylet::book(&self.book_in, &self.book_out, self.domain)
    }

    fn book_rate(&self, view: &dyn ReadView, issue: &Issue) -> Result<u32, TxEngineError> {
        match issue {
            Issue::Xrp => Ok(QUALITY_ONE),
            Issue::Iou { issuer, .. } => {
                if *issuer == self.strand_dst {
                    Ok(QUALITY_ONE)
                } else {
                    transfer_rate(view, issuer)
                }
            }
            Issue::Mpt { mpt_id } => {
                let issuer = AccountId::from_slice(&mpt_id[4..24])?;
                if *issue == self.strand_deliver && issuer == self.strand_dst {
                    Ok(QUALITY_ONE)
                } else {
                    Ok(u32::try_from(mpt_transfer_rate(view, mpt_id)?).unwrap_or(u32::MAX))
                }
            }
        }
    }

    fn quality_threshold_for(&self, lob_q: Quality) -> Option<Quality> {
        if self.offer_crossing != OfferCrossing::No
            && self
                .amm_liquidity
                .as_ref()
                .is_some_and(|a| !a.amm_ctx.multi_path())
            && self
                .quality_threshold
                .is_some_and(|qt| qt.is_better_than(lob_q))
        {
            None
        } else {
            Some(lob_q)
        }
    }

    fn get_amm_offer(
        &self,
        view: &dyn ReadView,
        clob_quality: Option<Quality>,
    ) -> Result<Option<AmmOffer>, TxEngineError> {
        if self.domain.is_some() && view.rules().enabled(&feature_ids::FIX_CLEANUP3_3_0) {
            return Ok(None);
        }
        if let Some(ref amm) = self.amm_liquidity {
            amm.get_offer(view, clob_quality)
        } else {
            Ok(None)
        }
    }

    fn tip_quality(&self, view: &dyn ReadView) -> Result<Option<Quality>, TxEngineError> {
        let base = self.book_base();
        let end = Keylet::next(&base).key;
        let mut cursor = base.key;
        while let Some(dir_key) = view.succ(&cursor, Some(&end)) {
            if dir_first(view, dir_key)?.is_some() {
                return Ok(Some(Quality(Keylet::get_quality(&dir_key))));
            }
            cursor = dir_key;
        }
        Ok(None)
    }

    fn tip_offer(
        &self,
        view: &dyn ReadView,
    ) -> Result<Option<(Quality, OfferType, Option<AmmOffer>)>, TxEngineError> {
        let lob_q = self.tip_quality(view)?;
        let qt = lob_q.and_then(|q| self.quality_threshold_for(q));
        if let Some(amm_ofr) = self.get_amm_offer(view, qt)? {
            if lob_q.is_none_or(|lq| amm_ofr.quality.is_better_than(lq)) {
                return Ok(Some((amm_ofr.quality, OfferType::Amm, Some(amm_ofr))));
            }
        }
        Ok(lob_q.map(|q| (q, OfferType::Clob, None)))
    }

    fn adjust_quality_with_fees(
        &self,
        v: &dyn ReadView,
        ofr_q: Quality,
        prev_dir: DebtDirection,
        offer_type: OfferType,
    ) -> Result<Quality, TxEngineError> {
        if self.offer_crossing == OfferCrossing::No {
            let tr_in = if prev_dir == DebtDirection::Redeems {
                self.book_rate(v, &self.book_in)?
            } else {
                QUALITY_ONE
            };
            let tr_out = if self.owner_pays_transfer_fee && offer_type == OfferType::Clob {
                self.book_rate(v, &self.book_out)?
            } else {
                QUALITY_ONE
            };
            let tr_out_amt = STAmount::xrp(u64::from(tr_out))?;
            let tr_in_amt = STAmount::xrp(u64::from(tr_in))?;
            let q1 = Quality::from_amounts(&tr_out_amt, &tr_in_amt);
            Quality::composed(q1, ofr_q)
        } else if offer_type == OfferType::Clob
            || self
                .amm_liquidity
                .as_ref()
                .is_some_and(|a| a.amm_ctx.multi_path())
        {
            Ok(ofr_q)
        } else {
            let tr_in = if prev_dir == DebtDirection::Redeems {
                self.book_rate(v, &self.book_in)?
            } else {
                QUALITY_ONE
            };
            let tr_out_amt = STAmount::xrp(u64::from(QUALITY_ONE))?;
            let tr_in_amt = STAmount::xrp(u64::from(tr_in))?;
            let q1 = Quality::from_amounts(&tr_out_amt, &tr_in_amt);
            Quality::composed(q1, ofr_q)
        }
    }

    fn quality_upper_bound(
        &self,
        view: &dyn ReadView,
        prev_dir: DebtDirection,
    ) -> Result<(Option<Quality>, DebtDirection), TxEngineError> {
        let dir = if self.owner_pays_transfer_fee {
            DebtDirection::Issues
        } else {
            DebtDirection::Redeems
        };
        let Some((tip_q, offer_type, _)) = self.tip_offer(view)? else {
            return Ok((None, dir));
        };
        let q = self.adjust_quality_with_fees(view, tip_q, prev_dir, offer_type)?;
        Ok((Some(q), dir))
    }

    fn get_quality_func(
        &self,
        view: &dyn ReadView,
        prev_dir: DebtDirection,
    ) -> Result<(Option<QualityFunction>, DebtDirection), TxEngineError> {
        let dir = if self.owner_pays_transfer_fee {
            DebtDirection::Issues
        } else {
            DebtDirection::Redeems
        };
        let Some((tip_q, offer_type, amm_opt)) = self.tip_offer(view)? else {
            return Ok((None, dir));
        };
        if let Some(amm_ofr) = amm_opt {
            let qf_inner = amm_ofr.get_quality_func()?;
            if !qf_inner.is_const() {
                let q_one = Quality::one();
                let q_adj = self.adjust_quality_with_fees(view, q_one, prev_dir, OfferType::Amm)?;
                if q_adj == q_one {
                    return Ok((Some(qf_inner), dir));
                }
                let mut qf = QualityFunction::clob_like(q_adj)?;
                qf.combine(&qf_inner);
                return Ok((Some(qf), dir));
            }
            let q = self.adjust_quality_with_fees(view, tip_q, prev_dir, OfferType::Amm)?;
            return Ok((Some(QualityFunction::clob_like(q)?), dir));
        }
        let q = self.adjust_quality_with_fees(view, tip_q, prev_dir, offer_type)?;
        Ok((Some(QualityFunction::clob_like(q)?), dir))
    }

    fn get_ofr_in_rate(
        &self,
        prev_direct_src: Option<AccountId>,
        owner: &AccountId,
        tr_in: u32,
    ) -> u32 {
        if self.offer_crossing != OfferCrossing::No && prev_direct_src == Some(*owner) {
            QUALITY_ONE
        } else {
            tr_in
        }
    }

    fn get_ofr_out_rate(&self, prev_is_book: bool, owner: &AccountId, tr_out: u32) -> u32 {
        if self.offer_crossing != OfferCrossing::No && prev_is_book && *owner == self.strand_dst {
            QUALITY_ONE
        } else {
            tr_out
        }
    }

    fn send_asset(
        &self,
        sb: &mut PaymentSandbox<'_>,
        from: &AccountId,
        to: &AccountId,
        issue: &Issue,
        amount: &STAmount,
    ) -> Result<TER, TxEngineError> {
        if amount.is_zero() || from == to {
            return Ok(TER::TesSuccess);
        }
        match issue {
            Issue::Xrp => {
                let drops = match *amount {
                    STAmount::Xrp { drops, negative } if !negative => drops,
                    _ => return Ok(TER::TemBadAmount),
                };
                if !from.is_zero() {
                    let fk = Keylet::account(from);
                    let Some(mut sle) = sb.peek(&fk)? else {
                        return Ok(TER::TerNoAccount);
                    };
                    let cur = match sle.get_amount(&sf::BALANCE) {
                        Some(STAmount::Xrp {
                            drops: d,
                            negative: false,
                        }) => d,
                        _ => return Ok(TER::TecUnfunded),
                    };
                    if cur < drops {
                        return Ok(TER::TecUnfunded);
                    }
                    let cur_amt = STAmount::xrp(cur)?;
                    sb.credit_hook_iou(from, &AccountId::ZERO, amount, &cur_amt);
                    sle.set_amount(sf::BALANCE, STAmount::xrp(cur - drops)?)?;
                    sb.update(fk.key, sle)?;
                }
                if !to.is_zero() {
                    let tk = Keylet::account(to);
                    let Some(mut sle) = sb.peek(&tk)? else {
                        return Ok(TER::TecNoDst);
                    };
                    let cur = match sle.get_amount(&sf::BALANCE) {
                        Some(STAmount::Xrp {
                            drops: d,
                            negative: false,
                        }) => d,
                        _ => return Ok(TER::TecInternal),
                    };
                    let cur_amt = STAmount::xrp(cur)?;
                    sle.set_amount(sf::BALANCE, STAmount::xrp(cur.saturating_add(drops))?)?;
                    sb.credit_hook_iou(&AccountId::ZERO, to, amount, &cur_amt.neg());
                    sb.update(tk.key, sle)?;
                }
                Ok(TER::TesSuccess)
            }
            Issue::Iou { .. } => {
                let amt = with_issue(*amount, *issue);
                ripple_credit(sb, from, to, &amt)
            }
            Issue::Mpt { mpt_id } => flow_mpt_send(
                sb,
                from,
                to,
                mpt_id,
                amount.mantissa(),
                self.has_prev_step,
                true,
            ),
        }
    }

    fn check_mpt_dex(
        &self,
        view: &dyn ReadView,
        owner: &AccountId,
        prev_is_book: bool,
    ) -> Result<bool, TxEngineError> {
        if !can_mpt_trade_issue(view, &self.book_in)? || !can_mpt_trade_issue(view, &self.book_out)?
        {
            return Ok(false);
        }
        if let Issue::Mpt { mpt_id } = self.book_in {
            if self.has_prev_step
                && owner.as_bytes() != &mpt_id[4..24]
                && !prev_is_book
                && !can_mpt_transfer(view, &mpt_id, owner, owner)?.is_tes_success()
            {
                return Ok(false);
            }
        }
        if let Issue::Mpt { mpt_id } = self.book_out {
            if !(self.strand_deliver == self.book_out
                && self.strand_dst.as_bytes() == &mpt_id[4..24])
                && owner.as_bytes() != &mpt_id[4..24]
                && !can_mpt_transfer(view, &mpt_id, owner, owner)?.is_tes_success()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn book_tip_next(
        sb: &mut PaymentSandbox<'_>,
        book_cursor: &mut Hash256,
        book_end: &Hash256,
    ) -> Result<Option<BookTipEntry>, TxEngineError> {
        while let Some(dir_key) = sb.succ(book_cursor, Some(book_end)) {
            if let Some((page_num, offer_key)) = dir_first(sb, dir_key)? {
                let offer_sle = sb.peek(&Keylet::offer_by_key(offer_key))?;
                let qual = Quality(Keylet::get_quality(&dir_key));
                *book_cursor = decrement_u256(dir_key);
                return Ok(Some(BookTipEntry {
                    dir_key,
                    page_num,
                    quality: qual,
                    offer_key,
                    offer_sle,
                }));
            }
            *book_cursor = dir_key;
        }
        Ok(None)
    }

    fn should_rm_small_increased_q_offer(
        ofr_in: &STAmount,
        ofr_out: &STAmount,
        tip_q: Quality,
        owner: &AccountId,
        book_out: &Issue,
        owner_funds: &STAmount,
    ) -> Result<bool, TxEngineError> {
        if !ofr_in.is_integral() && ofr_out.is_integral() {
            return Ok(false);
        }
        if !ofr_in.is_integral() && !ofr_out.is_integral() && ofr_in >= ofr_out {
            return Ok(false);
        }
        let issuer_unlimited = match book_out {
            Issue::Iou { issuer, .. } => owner == issuer,
            _ => false,
        };
        let (eff_in, eff_out) = if !issuer_unlimited && owner_funds < ofr_out {
            tip_q.ceil_out_strict(ofr_in, ofr_out, owner_funds, false)?
        } else {
            (*ofr_in, *ofr_out)
        };
        if eff_in.is_zero() || eff_in.is_negative() || eff_out.is_zero() || eff_out.is_negative() {
            return Ok(true);
        }
        let min_pos = if ofr_in.is_native() {
            STAmount::xrp(1)?
        } else if let STAmount::Mpt { mpt_id, .. } = *ofr_in {
            STAmount::Mpt {
                value: 1,
                negative: false,
                mpt_id,
            }
        } else {
            STAmount::iou_from_u64(
                xrpl_codec::MIN_IOU_MANTISSA,
                i32::from(xrpl_codec::MIN_IOU_EXP),
                false,
                ofr_in.currency().unwrap_or(Currency::NO_CURRENCY),
                ofr_in.issue().issuer_or_zero(),
            )?
        };
        if eff_in > min_pos {
            return Ok(false);
        }
        let eff_q = Quality::from_amounts(&eff_out, &eff_in);
        Ok(!eff_q.is_at_least(tip_q))
    }

    #[allow(clippy::too_many_arguments)]
    fn next_clob_offer(
        &self,
        sb: &mut PaymentSandbox<'_>,
        af_view: &PaymentSandbox<'_>,
        ofrs_to_rm: &mut Vec<Hash256>,
        pending_delete: &mut Option<(Hash256, STObject)>,
        book_cursor: &mut Hash256,
        book_end: &Hash256,
        offers_used: &mut u32,
    ) -> Result<Option<(ActiveOffer, Option<STAmount>)>, TxEngineError> {
        loop {
            if let Some((del_key, del_sle)) = pending_delete.take() {
                let _ = offer_delete(sb, del_key, del_sle)?;
            }

            let Some(BookTipEntry {
                dir_key,
                page_num,
                quality: tip_q,
                offer_key,
                offer_sle: maybe_offer_sle,
            }) = Self::book_tip_next(sb, book_cursor, book_end)?
            else {
                return Ok(None);
            };

            if *offers_used >= K_MAX_OFFERS_PER_STEP {
                return Ok(None);
            }
            *offers_used = offers_used.saturating_add(1);

            let Some(offer_sle) = maybe_offer_sle else {
                let _ = crate::directory::dir_remove(
                    sb,
                    &Keylet::new(dir_key, LedgerEntryType::DirectoryNode),
                    page_num,
                    &offer_key,
                    false,
                )?;
                continue;
            };

            if let Some(exp) = offer_sle.get_u32(&sf::EXPIRATION) {
                if exp <= sb.parent_close_time() {
                    ofrs_to_rm.push(offer_key);
                    *pending_delete = Some((offer_key, offer_sle));
                    continue;
                }
            }

            let (Some(ofr_in), Some(ofr_out)) = (
                offer_sle.get_amount(&sf::TAKER_PAYS),
                offer_sle.get_amount(&sf::TAKER_GETS),
            ) else {
                ofrs_to_rm.push(offer_key);
                *pending_delete = Some((offer_key, offer_sle));
                continue;
            };

            if ofr_in.is_zero()
                || ofr_in.is_negative()
                || ofr_out.is_zero()
                || ofr_out.is_negative()
            {
                ofrs_to_rm.push(offer_key);
                *pending_delete = Some((offer_key, offer_sle));
                continue;
            }

            let Some(owner) = offer_sle.get_account(&sf::ACCOUNT) else {
                ofrs_to_rm.push(offer_key);
                *pending_delete = Some((offer_key, offer_sle));
                continue;
            };

            match self.book_in {
                Issue::Iou { currency, issuer } => {
                    if is_deep_frozen(sb, &owner, &currency, &issuer)? {
                        ofrs_to_rm.push(offer_key);
                        *pending_delete = Some((offer_key, offer_sle));
                        continue;
                    }
                }
                Issue::Mpt { mpt_id } => {
                    if is_mpt_frozen(sb, &owner, &mpt_id)? {
                        ofrs_to_rm.push(offer_key);
                        *pending_delete = Some((offer_key, offer_sle));
                        continue;
                    }
                }
                Issue::Xrp => {}
            }

            if let Some(dom) = self.domain {
                if sb.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0)
                    && offer_sle.get_h256(&sf::DOMAIN_ID) != Some(dom)
                {
                    return Err(TxEngineError::CorruptLedgerState(
                        "Offer domain mismatch".into(),
                    ));
                }
                if (!sb.rules().enabled(&feature_ids::FIX_CLEANUP3_3_0) || self.domain.is_some())
                    && offer_sle.contains(&sf::DOMAIN_ID)
                    && !offer_in_domain(sb, &offer_sle, dom)?
                {
                    ofrs_to_rm.push(offer_key);
                    *pending_delete = Some((offer_key, offer_sle));
                    continue;
                }
            } else if !sb.rules().enabled(&feature_ids::FIX_CLEANUP3_3_0)
                && offer_sle.contains(&sf::DOMAIN_ID)
            {
                if let Some(dom) = offer_sle.get_h256(&sf::DOMAIN_ID) {
                    if !offer_in_domain(sb, &offer_sle, dom)? {
                        ofrs_to_rm.push(offer_key);
                        *pending_delete = Some((offer_key, offer_sle));
                        continue;
                    }
                }
            }

            let is_iou_issuer =
                matches!(self.book_out, Issue::Iou { issuer, .. } if issuer == owner);
            let owner_funds = if is_iou_issuer {
                ofr_out
            } else {
                account_funds(sb, &owner, &ofr_out, FreezeHandling::ZeroIfFrozen)?
            };

            if !is_iou_issuer && (owner_funds.is_zero() || owner_funds.is_negative()) {
                let orig_funds =
                    account_funds(af_view, &owner, &ofr_out, FreezeHandling::ZeroIfFrozen)?;
                if orig_funds == owner_funds {
                    ofrs_to_rm.push(offer_key);
                }
                *pending_delete = Some((offer_key, offer_sle));
                continue;
            }

            if sb
                .rules()
                .enabled(&feature_ids::FIX_RM_SMALL_INCREASED_Q_OFFERS)
                && Self::should_rm_small_increased_q_offer(
                    &ofr_in,
                    &ofr_out,
                    tip_q,
                    &owner,
                    &self.book_out,
                    &owner_funds,
                )?
            {
                ofrs_to_rm.push(offer_key);
                *pending_delete = Some((offer_key, offer_sle));
                continue;
            }

            return Ok(Some((
                ActiveOffer::Clob {
                    offer_key,
                    offer_sle,
                    quality: tip_q,
                    in_amt: ofr_in,
                    out_amt: ofr_out,
                    funded: is_iou_issuer,
                },
                if is_iou_issuer {
                    None
                } else {
                    Some(owner_funds)
                },
            )));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn for_each_offer<F>(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        af_view: &PaymentSandbox<'_>,
        prev_step_dir: DebtDirection,
        prev_direct_src: Option<AccountId>,
        prev_is_book: bool,
        ofrs_to_rm: &mut Vec<Hash256>,
        mut callback: F,
    ) -> Result<(), TxEngineError>
    where
        F: FnMut(
            &mut PaymentSandbox<'_>,
            &mut ActiveOffer,
            Quality,
            STAmount,
            STAmount,
            STAmount,
            STAmount,
            STAmount,
            u32,
            u32,
        ) -> Result<(bool, bool), TxEngineError>,
    {
        let tr_in = if prev_step_dir == DebtDirection::Redeems {
            self.book_rate(sb, &self.book_in)?
        } else {
            QUALITY_ONE
        };
        let tr_out = if self.owner_pays_transfer_fee {
            self.book_rate(sb, &self.book_out)?
        } else {
            QUALITY_ONE
        };
        let is_mpt_in = matches!(self.book_in, Issue::Mpt { .. });
        let is_mpt_out = matches!(self.book_out, Issue::Mpt { .. });
        let mpt_v2 = sb.rules().enabled(&feature_ids::MP_TOKENS_V2);
        let fix_reduced_v2 = sb.rules().enabled(&feature_ids::FIX_REDUCED_OFFERS_V2);

        let base = self.book_base();
        let book_end = Keylet::next(&base).key;
        let mut book_cursor = base.key;

        let mut pending_delete: Option<(Hash256, STObject)> = None;
        let mut offer_attempted = false;
        let mut ofr_q: Option<Quality> = None;
        let mut offers_used: u32 = 0;

        let mut exec_offer = |sb: &mut PaymentSandbox<'_>,
                              ofrs_to_rm: &mut Vec<Hash256>,
                              pending_delete: &mut Option<(Hash256, STObject)>,
                              mut offer: ActiveOffer,
                              owner_funds_opt: Option<STAmount>|
         -> Result<bool, TxEngineError> {
            let owner = offer.owner();
            let tip_q = offer.quality();

            match ofr_q {
                None => ofr_q = Some(tip_q),
                Some(q) if q != tip_q => return Ok(false),
                _ => {}
            }

            if self.offer_crossing != OfferCrossing::No
                && self.default_path
                && self
                    .quality_threshold
                    .is_some_and(|qt| tip_q.is_at_least(qt))
                && self.strand_src == owner
                && self.strand_dst == owner
            {
                if let ActiveOffer::Clob {
                    offer_key,
                    offer_sle,
                    ..
                } = offer
                {
                    ofrs_to_rm.push(offer_key);
                    *pending_delete = Some((offer_key, offer_sle));
                }
                if !offer_attempted {
                    ofr_q = None;
                }
                return Ok(true);
            }

            {
                let apply_view: &dyn ReadView = if mpt_v2 { sb } else { af_view };
                let auth_ok = match self.book_in {
                    Issue::Xrp => true,
                    Issue::Iou { .. } => check_require_auth_iou(apply_view, &self.book_in, &owner)?,
                    Issue::Mpt { mpt_id } => {
                        is_mpt_authorized(apply_view, &owner, &mpt_id, true)?.is_tes_success()
                    }
                };
                if !auth_ok || !self.check_mpt_dex(sb, &owner, prev_is_book)? {
                    if let ActiveOffer::Clob {
                        offer_key,
                        offer_sle,
                        ..
                    } = offer
                    {
                        ofrs_to_rm.push(offer_key);
                        *pending_delete = Some((offer_key, offer_sle));
                    }
                    if !offer_attempted {
                        ofr_q = None;
                    }
                    return Ok(true);
                }
            }

            if self.offer_crossing != OfferCrossing::No
                && self.default_path
                && self
                    .quality_threshold
                    .is_some_and(|qt| !tip_q.is_at_least(qt))
            {
                return Ok(false);
            }

            let (ofr_in_rate, ofr_out_rate) = offer.adjust_rates(
                self.get_ofr_in_rate(prev_direct_src, &owner, tr_in),
                self.get_ofr_out_rate(prev_is_book, &owner, tr_out),
            );

            let (ofr_in, ofr_out) = match &offer {
                ActiveOffer::Clob {
                    in_amt, out_amt, ..
                } => (*in_amt, *out_amt),
                ActiveOffer::Amm(a) => (a.in_amt, a.out_amt),
            };

            let mut adj_ofr_in = ofr_in;
            let mut adj_ofr_out = ofr_out;
            let cap_in_mpt = self.has_prev_step
                && self.max_in.is_some()
                && owner != self.book_in.issuer_or_zero();
            let capped_in = if cap_in_mpt {
                let m = self.max_in.expect("checked");
                if adj_ofr_in.mantissa() > m {
                    if let Issue::Mpt { mpt_id } = self.book_in {
                        STAmount::mpt(m, false, mpt_id)?
                    } else {
                        adj_ofr_in
                    }
                } else {
                    adj_ofr_in
                }
            } else {
                adj_ofr_in
            };

            let stp_in_res = multiply_rate(&capped_in, ofr_in_rate, true);
            let mut stp_in = match stp_in_res {
                Ok(v) => v,
                Err(_e) if mpt_v2 && !offer.is_amm() => {
                    if let ActiveOffer::Clob {
                        offer_key,
                        offer_sle,
                        ..
                    } = offer
                    {
                        ofrs_to_rm.push(offer_key);
                        *pending_delete = Some((offer_key, offer_sle));
                    }
                    return Ok(true);
                }
                Err(e) => return Err(e),
            };
            let mut stp_out = adj_ofr_out;

            let gross_out_res = multiply_rate(&adj_ofr_out, ofr_out_rate, is_mpt_out);
            let (mut owner_gives, gross_ok) = match gross_out_res {
                Ok(g) => (g, true),
                Err(_) if is_mpt_out => (adj_ofr_out, false),
                Err(e) => return Err(e),
            };

            if !offer.is_funded() {
                let owner_funds = owner_funds_opt.expect("clob unfunded check");
                if !gross_ok || owner_funds < owner_gives {
                    owner_gives = owner_funds;
                    stp_out = divide_rate(&owner_gives, ofr_out_rate, false)?;
                    (adj_ofr_in, adj_ofr_out) =
                        offer.limit_out(&adj_ofr_in, &adj_ofr_out, &stp_out, false)?;
                    stp_out = adj_ofr_out;
                    let capped_again = if cap_in_mpt {
                        let m = self.max_in.expect("checked");
                        if adj_ofr_in.mantissa() > m {
                            if let Issue::Mpt { mpt_id } = self.book_in {
                                STAmount::mpt(m, false, mpt_id)?
                            } else {
                                adj_ofr_in
                            }
                        } else {
                            adj_ofr_in
                        }
                    } else {
                        adj_ofr_in
                    };
                    stp_in = multiply_rate(&capped_again, ofr_in_rate, true)?;
                    if mpt_v2
                        && (stp_out.is_zero()
                            || stp_out.is_negative()
                            || adj_ofr_in.is_zero()
                            || adj_ofr_in.is_negative())
                    {
                        if let ActiveOffer::Clob {
                            offer_key,
                            offer_sle,
                            ..
                        } = offer
                        {
                            ofrs_to_rm.push(offer_key);
                            *pending_delete = Some((offer_key, offer_sle));
                        }
                        return Ok(true);
                    }
                    if is_mpt_out {
                        owner_gives = multiply_rate(&stp_out, ofr_out_rate, true)?;
                    }
                }
            }

            if is_mpt_in {
                if let Issue::Mpt { mpt_id } = self.book_in {
                    let issuer = AccountId::from_slice(&mpt_id[4..24])?;
                    if owner != issuer {
                        if !self.has_prev_step {
                            let avail = account_holds_mpt(
                                sb,
                                &issuer,
                                &mpt_id,
                                FreezeHandling::IgnoreFreeze,
                                false,
                                SpendableHandling::FullBalance,
                            )?;
                            if avail.is_zero() || avail.is_negative() {
                                return Ok(false);
                            }
                            if stp_in > avail {
                                let lim = Self::limit_step_in(
                                    &offer,
                                    adj_ofr_in,
                                    adj_ofr_out,
                                    ofr_in_rate,
                                    ofr_out_rate,
                                    avail,
                                    fix_reduced_v2,
                                    is_mpt_out,
                                )?;
                                adj_ofr_in = lim.0;
                                adj_ofr_out = lim.1;
                                stp_in = lim.2;
                                stp_out = lim.3;
                                owner_gives = lim.4;
                            }
                        } else if let Some(max_in_u64) = self.max_in {
                            if adj_ofr_in.mantissa() > max_in_u64 {
                                let cap_amt = STAmount::mpt(max_in_u64, false, mpt_id)?;
                                let (ni, no) = offer.limit_in(
                                    &adj_ofr_in,
                                    &adj_ofr_out,
                                    &cap_amt,
                                    fix_reduced_v2,
                                )?;
                                adj_ofr_in = ni;
                                adj_ofr_out = no;
                                stp_out = adj_ofr_out;
                                owner_gives =
                                    multiply_rate(&adj_ofr_out, ofr_out_rate, is_mpt_out)?;
                                stp_in = multiply_rate(&adj_ofr_in, ofr_in_rate, true)?;
                            }
                        }
                    }
                }
            }

            offer_attempted = true;
            let (continue_stepping, fully_consumed) = callback(
                sb,
                &mut offer,
                tip_q,
                adj_ofr_in,
                adj_ofr_out,
                stp_in,
                stp_out,
                owner_gives,
                ofr_in_rate,
                ofr_out_rate,
            )?;

            if fully_consumed {
                if let ActiveOffer::Clob {
                    offer_key,
                    offer_sle,
                    ..
                } = offer
                {
                    *pending_delete = Some((offer_key, offer_sle));
                }
            }
            Ok(continue_stepping)
        };

        let first_clob = self.next_clob_offer(
            sb,
            af_view,
            ofrs_to_rm,
            &mut pending_delete,
            &mut book_cursor,
            &book_end,
            &mut offers_used,
        )?;
        let lob_q = first_clob.as_ref().map(|(o, _)| o.quality());

        let mut keep_going = true;
        if self.domain.is_none() {
            let qt = lob_q.and_then(|q| self.quality_threshold_for(q));
            if let Some(amm_ofr) = self.get_amm_offer(sb, qt)? {
                keep_going = exec_offer(
                    sb,
                    ofrs_to_rm,
                    &mut pending_delete,
                    ActiveOffer::Amm(amm_ofr),
                    None,
                )?;
            }
        }

        if keep_going {
            if let Some((clob0, funds0)) = first_clob {
                if exec_offer(sb, ofrs_to_rm, &mut pending_delete, clob0, funds0)? {
                    while let Some((clob, funds)) = self.next_clob_offer(
                        sb,
                        af_view,
                        ofrs_to_rm,
                        &mut pending_delete,
                        &mut book_cursor,
                        &book_end,
                        &mut offers_used,
                    )? {
                        if !exec_offer(sb, ofrs_to_rm, &mut pending_delete, clob, funds)? {
                            break;
                        }
                    }
                }
            }
        }

        if let Some((del_key, del_sle)) = pending_delete.take() {
            let _ = offer_delete(sb, del_key, del_sle)?;
        }

        self.offers_used = offers_used;
        if offers_used >= K_MAX_OFFERS_PER_STEP {
            self.inactive = true;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn consume_offer(
        &self,
        sb: &mut PaymentSandbox<'_>,
        offer: &mut ActiveOffer,
        consumed_in: STAmount,
        consumed_out: STAmount,
        owner_gives: STAmount,
    ) -> Result<bool, TxEngineError> {
        let owner = offer.owner();
        let issuer_in = self.book_in.issuer_or_zero();
        let issuer_out = self.book_out.issuer_or_zero();

        if let ActiveOffer::Amm(ref amm) = offer {
            if !amm.check_invariant(&consumed_in, &consumed_out)? {
                return Err(TxEngineError::CorruptLedgerState(
                    "AMM offer invariant check failed".into(),
                ));
            }
        }

        let dr = self.send_asset(sb, &issuer_in, &owner, &self.book_in, &consumed_in)?;
        if !dr.is_tes_success() {
            return Err(TxEngineError::CorruptLedgerState(format!(
                "BookStep in send failed: {dr}"
            )));
        }
        let cr = self.send_asset(sb, &owner, &issuer_out, &self.book_out, &owner_gives)?;
        if !cr.is_tes_success() {
            return Err(TxEngineError::CorruptLedgerState(format!(
                "BookStep out send failed: {cr}"
            )));
        }

        match offer {
            ActiveOffer::Amm(amm) => {
                amm.amm_ctx.set_amm_used();
                Ok(true)
            }
            ActiveOffer::Clob {
                offer_key,
                offer_sle,
                ..
            } => {
                let cur_in = offer_sle
                    .get_amount(&sf::TAKER_PAYS)
                    .ok_or(TxEngineError::MissingField("TakerPays"))?;
                let cur_out = offer_sle
                    .get_amount(&sf::TAKER_GETS)
                    .ok_or(TxEngineError::MissingField("TakerGets"))?;

                let new_in = cur_in.sub(&consumed_in)?;
                let new_out = cur_out.sub(&consumed_out)?;
                let clamped_in = if new_in.is_negative() {
                    STAmount::zero_for_issue(self.book_in)
                } else {
                    new_in
                };
                let clamped_out = if new_out.is_negative() {
                    STAmount::zero_for_issue(self.book_out)
                } else {
                    new_out
                };

                offer_sle.set_amount(sf::TAKER_PAYS, clamped_in)?;
                offer_sle.set_amount(sf::TAKER_GETS, clamped_out)?;
                sb.update(*offer_key, offer_sle.clone())?;

                Ok(clamped_in.is_zero() || clamped_out.is_zero())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn limit_step_out(
        offer: &ActiveOffer,
        ofr_in: STAmount,
        ofr_out: STAmount,
        tr_in: u32,
        tr_out: u32,
        limit: STAmount,
        is_mpt_out: bool,
    ) -> Result<(STAmount, STAmount, STAmount, STAmount, STAmount), TxEngineError> {
        let stp_out = limit;
        let owner_gives = multiply_rate(&stp_out, tr_out, is_mpt_out)?;
        let (adj_in, adj_out) = offer.limit_out(&ofr_in, &ofr_out, &stp_out, true)?;
        let stp_in = multiply_rate(&adj_in, tr_in, true)?;
        Ok((adj_in, adj_out, stp_in, stp_out, owner_gives))
    }

    #[allow(clippy::too_many_arguments)]
    fn limit_step_in(
        offer: &ActiveOffer,
        ofr_in: STAmount,
        ofr_out: STAmount,
        tr_in: u32,
        tr_out: u32,
        limit: STAmount,
        fix_reduced_v2: bool,
        is_mpt_out: bool,
    ) -> Result<(STAmount, STAmount, STAmount, STAmount, STAmount), TxEngineError> {
        let stp_in = limit;
        let in_lmt = divide_rate(&stp_in, tr_in, false)?;
        let (adj_in, adj_out) = offer.limit_in(&ofr_in, &ofr_out, &in_lmt, fix_reduced_v2)?;
        let stp_out = adj_out;
        let owner_gives = multiply_rate(&adj_out, tr_out, is_mpt_out)?;
        Ok((adj_in, adj_out, stp_in, stp_out, owner_gives))
    }

    fn rev(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        af_view: &PaymentSandbox<'_>,
        prev_step: Option<&Step>,
        ofrs_to_rm: &mut Vec<Hash256>,
        out: STAmount,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        self.cache_in = None;
        self.cache_out = None;
        let zero_in = STAmount::zero_for_issue(self.book_in);
        let zero_out = STAmount::zero_for_issue(self.book_out);
        let is_mpt_out = matches!(self.book_out, Issue::Mpt { .. });

        let prev_dir = match prev_step {
            Some(p) => p.debt_direction_apply(sb, false)?,
            None => DebtDirection::Issues,
        };
        let prev_direct_src = prev_step.and_then(Step::direct_step_src_acct);
        let prev_is_book = prev_step.is_some_and(Step::is_book);

        let mut remaining_out = out;
        let mut saved_ins = Vec::new();
        let mut saved_outs = Vec::new();
        let mut total_in = zero_in;
        let mut total_out = zero_out;

        let step_copy = self.clone();
        self.for_each_offer(
            sb,
            af_view,
            prev_dir,
            prev_direct_src,
            prev_is_book,
            ofrs_to_rm,
            |sb,
             offer,
             _tip_q,
             ofr_in,
             ofr_out,
             stp_in,
             stp_out,
             owner_gives,
             ofr_in_rate,
             ofr_out_rate| {
                if remaining_out.is_zero() || remaining_out.is_negative() {
                    return Ok((false, false));
                }
                if stp_out <= remaining_out {
                    saved_ins.push(stp_in);
                    saved_outs.push(stp_out);
                    total_in = sum_amounts(&saved_ins, zero_in)?;
                    total_out = sum_amounts(&saved_outs, zero_out)?;
                    remaining_out = out.sub(&total_out)?;
                    let fully = step_copy.consume_offer(sb, offer, ofr_in, ofr_out, owner_gives)?;
                    Ok((true, fully))
                } else {
                    let (adj_in, adj_out, adj_stp_in, _adj_stp_out, adj_owner_gives) =
                        Self::limit_step_out(
                            offer,
                            ofr_in,
                            ofr_out,
                            ofr_in_rate,
                            ofr_out_rate,
                            remaining_out,
                            is_mpt_out,
                        )?;
                    saved_ins.push(adj_stp_in);
                    saved_outs.push(remaining_out);
                    total_in = sum_amounts(&saved_ins, zero_in)?;
                    total_out = out;
                    remaining_out = zero_out;
                    let fully =
                        step_copy.consume_offer(sb, offer, adj_in, adj_out, adj_owner_gives)?;
                    Ok((fully, fully))
                }
            },
        )?;

        if remaining_out.is_negative() {
            self.cache_in = Some(zero_in);
            self.cache_out = Some(zero_out);
            return Ok((zero_in, zero_out));
        }
        if remaining_out.is_zero() {
            total_out = out;
        }
        self.cache_in = Some(total_in);
        self.cache_out = Some(total_out);
        Ok((total_in, total_out))
    }

    fn fwd(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        af_view: &PaymentSandbox<'_>,
        prev_step: Option<&Step>,
        ofrs_to_rm: &mut Vec<Hash256>,
        in_amt: STAmount,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        let zero_in = STAmount::zero_for_issue(self.book_in);
        let zero_out = STAmount::zero_for_issue(self.book_out);
        let is_mpt_out = matches!(self.book_out, Issue::Mpt { .. });
        let cached_in = self.cache_in.unwrap_or(in_amt);
        let cached_out = self.cache_out.unwrap_or(zero_out);

        let prev_dir = match prev_step {
            Some(p) => p.debt_direction_apply(sb, true)?,
            None => DebtDirection::Issues,
        };
        let prev_direct_src = prev_step.and_then(Step::direct_step_src_acct);
        let prev_is_book = prev_step.is_some_and(Step::is_book);
        let fix_reduced_v2 = sb.rules().enabled(&feature_ids::FIX_REDUCED_OFFERS_V2);

        let mut remaining_in = in_amt;
        let mut saved_ins = Vec::new();
        let mut saved_outs = Vec::new();
        let mut total_in = zero_in;
        let mut total_out = zero_out;

        let step_copy = self.clone();
        self.for_each_offer(
            sb,
            af_view,
            prev_dir,
            prev_direct_src,
            prev_is_book,
            ofrs_to_rm,
            |sb,
             offer,
             _tip_q,
             ofr_in,
             ofr_out,
             stp_in,
             stp_out,
             owner_gives,
             ofr_in_rate,
             ofr_out_rate| {
                if remaining_in.is_zero() || remaining_in.is_negative() {
                    return Ok((false, false));
                }

                let mut process_more = true;
                let (mut adj_in, mut adj_out, mut adj_owner_gives);
                let mut res_adj_in;
                let mut res_adj_out;

                if stp_in <= remaining_in {
                    adj_in = ofr_in;
                    adj_out = ofr_out;
                    adj_owner_gives = owner_gives;
                    saved_ins.push(stp_in);
                    saved_outs.push(stp_out);
                    res_adj_in = sum_amounts(&saved_ins, zero_in)?;
                    res_adj_out = sum_amounts(&saved_outs, zero_out)?;
                } else {
                    let limited = Self::limit_step_in(
                        offer,
                        ofr_in,
                        ofr_out,
                        ofr_in_rate,
                        ofr_out_rate,
                        remaining_in,
                        fix_reduced_v2,
                        is_mpt_out,
                    )?;
                    adj_in = limited.0;
                    adj_out = limited.1;
                    let adj_stp_out = limited.3;
                    adj_owner_gives = limited.4;
                    saved_ins.push(remaining_in);
                    saved_outs.push(adj_stp_out);
                    res_adj_in = in_amt;
                    res_adj_out = sum_amounts(&saved_outs, zero_out)?;
                    process_more = false;
                }

                if step_copy.cache_out.is_some()
                    && res_adj_out > cached_out
                    && res_adj_in <= cached_in
                {
                    let prev_out_sum = sum_amounts(&saved_outs[..saved_outs.len() - 1], zero_out)?;
                    let rem_out = cached_out.sub(&prev_out_sum)?;
                    if !rem_out.is_negative() {
                        let rev_lim = Self::limit_step_out(
                            offer,
                            ofr_in,
                            ofr_out,
                            ofr_in_rate,
                            ofr_out_rate,
                            rem_out,
                            is_mpt_out,
                        )?;
                        if rev_lim.2 == remaining_in {
                            res_adj_in = in_amt;
                            res_adj_out = cached_out;
                            saved_ins.clear();
                            saved_ins.push(res_adj_in);
                            saved_outs.clear();
                            saved_outs.push(res_adj_out);
                            adj_in = rev_lim.0;
                            adj_out = rev_lim.1;
                            adj_owner_gives = rev_lim.4;
                        }
                    }
                }

                total_in = res_adj_in;
                total_out = res_adj_out;
                remaining_in = in_amt.sub(&total_in)?;

                let fully = step_copy.consume_offer(sb, offer, adj_in, adj_out, adj_owner_gives)?;
                Ok((process_more || fully, fully))
            },
        )?;

        if remaining_in.is_negative() {
            self.cache_in = Some(zero_in);
            self.cache_out = Some(zero_out);
            return Ok((zero_in, zero_out));
        }
        if remaining_in.is_zero() {
            total_in = in_amt;
        }
        self.cache_in = Some(total_in);
        self.cache_out = Some(total_out);
        Ok((total_in, total_out))
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Step {
    Direct(DirectStep),
    MptEndpoint(MptEndpointStep),
    Book(Box<BookStep>),
    XrpEndpoint(XrpEndpointStep),
}

impl Step {
    fn is_book(&self) -> bool {
        matches!(self, Self::Book(_))
    }

    fn book(&self) -> Option<(&Issue, &Issue)> {
        match self {
            Self::Book(b) => Some((&b.book_in, &b.book_out)),
            _ => None,
        }
    }

    fn direct_step_src_acct(&self) -> Option<AccountId> {
        match self {
            Self::Direct(d) => Some(d.src),
            Self::MptEndpoint(m) => Some(m.src),
            _ => None,
        }
    }

    fn direct_step_accts(&self) -> (AccountId, AccountId) {
        match self {
            Self::Direct(d) => (d.src, d.dst),
            Self::MptEndpoint(m) => (m.src, m.dst),
            Self::Book(b) => (b.book_in.issuer_or_zero(), b.book_out.issuer_or_zero()),
            Self::XrpEndpoint(x) => {
                if x.is_last {
                    (AccountId::ZERO, x.acc)
                } else {
                    (x.acc, AccountId::ZERO)
                }
            }
        }
    }

    fn line_quality_in(&self, sb: &dyn ReadView) -> Result<u32, TxEngineError> {
        match self {
            Self::Direct(d) => d.quality_in(sb),
            _ => Ok(QUALITY_ONE),
        }
    }

    fn debt_direction_apply(
        &self,
        sb: &dyn ApplyView,
        forward: bool,
    ) -> Result<DebtDirection, TxEngineError> {
        match self {
            Self::Direct(d) => d.debt_direction_apply(sb, forward),
            Self::MptEndpoint(m) => Ok(m.debt_direction_apply(forward)),
            Self::Book(b) => Ok(if b.owner_pays_transfer_fee {
                DebtDirection::Issues
            } else {
                DebtDirection::Redeems
            }),
            Self::XrpEndpoint(_) => Ok(DebtDirection::Issues),
        }
    }

    fn quality_upper_bound(
        &self,
        v: &dyn ReadView,
        prev_dir: DebtDirection,
        prev_step: Option<&Step>,
    ) -> Result<(Option<Quality>, DebtDirection), TxEngineError> {
        match self {
            Self::Direct(d) => d.quality_upper_bound(v, prev_dir, prev_step),
            Self::MptEndpoint(m) => m.quality_upper_bound(v, prev_dir, prev_step),
            Self::Book(b) => b.quality_upper_bound(v, prev_dir),
            Self::XrpEndpoint(_) => Ok((Some(Quality::one()), DebtDirection::Issues)),
        }
    }

    fn get_quality_func(
        &self,
        v: &dyn ReadView,
        prev_dir: DebtDirection,
        prev_step: Option<&Step>,
    ) -> Result<(Option<QualityFunction>, DebtDirection), TxEngineError> {
        match self {
            Self::Book(b) => b.get_quality_func(v, prev_dir),
            _ => {
                let (q_opt, dir) = self.quality_upper_bound(v, prev_dir, prev_step)?;
                match q_opt {
                    Some(q) => Ok((Some(QualityFunction::clob_like(q)?), dir)),
                    None => Ok((None, dir)),
                }
            }
        }
    }

    fn inactive(&self) -> bool {
        match self {
            Self::Book(b) => b.inactive,
            _ => false,
        }
    }

    fn offers_used(&self) -> u32 {
        match self {
            Self::Book(b) => b.offers_used,
            _ => 0,
        }
    }

    fn cached_in(&self) -> Option<STAmount> {
        match self {
            Self::Direct(d) => d.cache.as_ref().map(|c| c.in_amt),
            Self::MptEndpoint(m) => m.cache.as_ref().map(|c| c.in_amt),
            Self::Book(b) => b.cache_in,
            Self::XrpEndpoint(x) => x.cache.and_then(|d| STAmount::xrp(d).ok()),
        }
    }

    fn cached_out(&self) -> Option<STAmount> {
        match self {
            Self::Direct(d) => d.cache.as_ref().map(|c| c.out_amt),
            Self::MptEndpoint(m) => m.cache.as_ref().map(|c| c.out_amt),
            Self::Book(b) => b.cache_out,
            Self::XrpEndpoint(x) => x.cache.and_then(|d| STAmount::xrp(d).ok()),
        }
    }

    fn rev(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        af_view: &PaymentSandbox<'_>,
        prev_step: Option<&Step>,
        ofrs_to_rm: &mut Vec<Hash256>,
        out: STAmount,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        match self {
            Self::Direct(d) => d.rev(sb, prev_step, out),
            Self::MptEndpoint(m) => m.rev(sb, prev_step, out),
            Self::Book(b) => b.rev(sb, af_view, prev_step, ofrs_to_rm, out),
            Self::XrpEndpoint(x) => {
                let drops = match out {
                    STAmount::Xrp { drops, negative } if !negative => drops,
                    _ => 0,
                };
                x.apply_xrp(sb, drops)
            }
        }
    }

    fn fwd(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        af_view: &PaymentSandbox<'_>,
        prev_step: Option<&Step>,
        ofrs_to_rm: &mut Vec<Hash256>,
        in_amt: STAmount,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        match self {
            Self::Direct(d) => d.fwd(sb, prev_step, in_amt),
            Self::MptEndpoint(m) => m.fwd(sb, prev_step, in_amt),
            Self::Book(b) => b.fwd(sb, af_view, prev_step, ofrs_to_rm, in_amt),
            Self::XrpEndpoint(x) => {
                let drops = match in_amt {
                    STAmount::Xrp { drops, negative } if !negative => drops,
                    _ => 0,
                };
                x.apply_xrp(sb, drops)
            }
        }
    }
}

trait IssueExt {
    fn issuer_or_zero(&self) -> AccountId;
    fn currency_or_xrp(&self) -> Currency;
}

impl IssueExt for Issue {
    fn issuer_or_zero(&self) -> AccountId {
        match self {
            Issue::Xrp => AccountId::ZERO,
            Issue::Iou { issuer, .. } => *issuer,
            Issue::Mpt { mpt_id } => {
                AccountId::from_slice(&mpt_id[4..24]).unwrap_or(AccountId::ZERO)
            }
        }
    }

    fn currency_or_xrp(&self) -> Currency {
        match self {
            Issue::Xrp => Currency::XRP,
            Issue::Iou { currency, .. } => *currency,
            Issue::Mpt { .. } => Currency::NO_CURRENCY,
        }
    }
}

fn decrement_u256(key: Hash256) -> Hash256 {
    let mut bytes = key.0;
    for i in (0..32).rev() {
        let (prev, borrow) = bytes[i].overflowing_sub(1);
        bytes[i] = prev;
        if !borrow {
            break;
        }
    }
    Hash256(bytes)
}

// ============================================================================
// Strand Construction (`PaySteps.cpp`)
// ============================================================================

#[derive(Debug, Clone)]
struct NormElem {
    account: Option<AccountId>,
    currency: Option<Currency>,
    issuer: Option<AccountId>,
    mpt_id: Option<[u8; 24]>,
}

impl NormElem {
    fn is_account(&self) -> bool {
        self.account.is_some()
    }
    fn has_asset(&self) -> bool {
        self.currency.is_some() || self.mpt_id.is_some()
    }
    fn is_offer(&self) -> bool {
        !self.is_account()
    }
}

#[allow(clippy::too_many_arguments)]
fn make_xrp_endpoint_step(
    view: &dyn ReadView,
    strand_deliver: &Issue,
    offer_crossing: OfferCrossing,
    is_first: bool,
    is_last: bool,
    seen_direct: &mut [BTreeSet<Issue>; 2],
    acc: AccountId,
) -> Result<Result<Step, TER>, TxEngineError> {
    if acc.is_zero() {
        return Ok(Err(TER::TemBadPath));
    }
    if read_account(view, &acc)?.is_none() {
        return Ok(Err(TER::TerNoAccount));
    }
    if !is_first && !is_last {
        return Ok(Err(TER::TemBadPath));
    }
    let (src, dst) = if is_last {
        (&AccountId::ZERO, &acc)
    } else {
        (&acc, &AccountId::ZERO)
    };
    let frz = check_freeze(view, src, dst, &Currency::XRP)?;
    if !frz.is_tes_success() {
        return Ok(Err(frz));
    }
    let idx = if is_last { 0 } else { 1 };
    if !seen_direct[idx].insert(Issue::Xrp) {
        return Ok(Err(TER::TemBadPathLoop));
    }
    let reserve_reduction = if offer_crossing != OfferCrossing::No && is_first {
        match strand_deliver {
            Issue::Iou { currency, issuer }
                if !view.exists(&Keylet::ripple_state(&acc, issuer, currency))? =>
            {
                -1
            }
            Issue::Mpt { mpt_id }
                if acc.as_bytes() != &mpt_id[4..24]
                    && !view.exists(&Keylet::mptoken(
                        &Keylet::mptoken_issuance(mpt_id).key,
                        &acc,
                    ))? =>
            {
                -1
            }
            _ => 0,
        }
    } else {
        0
    };
    Ok(Ok(Step::XrpEndpoint(XrpEndpointStep {
        acc,
        is_last,
        reserve_reduction,
        cache: None,
    })))
}

#[allow(clippy::too_many_arguments)]
fn make_mpt_endpoint_step(
    view: &dyn ReadView,
    prev_step: Option<&Step>,
    strand_src: AccountId,
    strand_dst: AccountId,
    strand_deliver: &Issue,
    is_first: bool,
    is_last: bool,
    offer_crossing: OfferCrossing,
    seen_direct: &mut [BTreeSet<Issue>; 2],
    seen_book_outs: &BTreeSet<Issue>,
    src: AccountId,
    dst: AccountId,
    mpt_id: [u8; 24],
) -> Result<Result<Step, TER>, TxEngineError> {
    if src.is_zero() || dst.is_zero() || src == dst {
        return Ok(Err(TER::TemBadPath));
    }
    if read_account(view, &src)?.is_none() {
        return Ok(Err(TER::TerNoAccount));
    }
    let iss = Issue::Mpt { mpt_id };
    let issuer = AccountId::from_slice(&mpt_id[4..24])?;

    if !(is_first && is_last) {
        let acct = if is_first { &src } else { &dst };
        let frozen = (is_first && is_mpt_global_frozen(view, &mpt_id)?)
            || is_mpt_individual_frozen(view, acct, &mpt_id)?;
        if frozen {
            return Ok(Err(TER::TerLocked));
        }
    }

    if seen_book_outs.contains(&iss) {
        let Some(prev) = prev_step else {
            return Ok(Err(TER::TemBadPathLoop));
        };
        if let Some((_bin, bout)) = prev.book() {
            if *bout != iss {
                return Ok(Err(TER::TemBadPathLoop));
            }
        }
    }

    if (is_first && !seen_direct[0].insert(iss)) || (is_last && !seen_direct[1].insert(iss)) {
        return Ok(Err(TER::TemBadPathLoop));
    }

    if !is_first && !is_last {
        return Ok(Err(TER::TemBadPath));
    }
    if (src != issuer && dst != issuer) || (src == issuer && dst == issuer) {
        return Ok(Err(TER::TemBadPath));
    }

    if offer_crossing == OfferCrossing::No {
        if src != issuer {
            let ter = is_mpt_authorized(view, &src, &mpt_id, false)?;
            if !ter.is_tes_success() {
                return Ok(Err(ter));
            }
        }
        if dst != issuer {
            let ter = is_mpt_authorized(view, &dst, &mpt_id, false)?;
            if !ter.is_tes_success() {
                return Ok(Err(ter));
            }
        }

        let is_direct_between_holders = iss == *strand_deliver
            && strand_src != issuer
            && strand_dst != issuer
            && (is_first || prev_step.is_some_and(|p| !p.is_book()));

        if iss == *strand_deliver && (is_first || prev_step.is_some_and(|p| !p.is_book())) {
            if is_direct_between_holders {
                let holder = if is_first { &src } else { &dst };
                if is_mpt_frozen(view, holder, &mpt_id)? {
                    return Ok(Err(TER::TecLocked));
                }
                let ter = can_mpt_transfer(view, &mpt_id, holder, &strand_dst)?;
                if !ter.is_tes_success() {
                    return Ok(Err(ter));
                }
            }
        } else {
            let ter = can_mpt_trade(view, &mpt_id)?;
            if !ter.is_tes_success() {
                return Ok(Err(ter));
            }
        }

        if prev_step.is_none() {
            let owed = account_holds_mpt(
                view,
                &src,
                &mpt_id,
                FreezeHandling::IgnoreFreeze,
                false,
                SpendableHandling::FullBalance,
            )?;
            if owed.is_zero() || owed.is_negative() {
                return Ok(Err(TER::TecPathDry));
            }
        }
    }

    Ok(Ok(Step::MptEndpoint(MptEndpointStep {
        src,
        dst,
        mpt_id,
        is_last,
        offer_crossing: offer_crossing != OfferCrossing::No,
        has_prev_step: prev_step.is_some(),
        cache: None,
    })))
}

#[allow(clippy::too_many_arguments)]
fn make_direct_step(
    view: &dyn ReadView,
    prev_step: Option<&Step>,
    is_first: bool,
    is_last: bool,
    offer_crossing: OfferCrossing,
    seen_direct: &mut [BTreeSet<Issue>; 2],
    seen_book_outs: &BTreeSet<Issue>,
    src: AccountId,
    dst: AccountId,
    currency: Currency,
) -> Result<Result<Step, TER>, TxEngineError> {
    if src.is_zero() || dst.is_zero() || src == dst {
        return Ok(Err(TER::TemBadPath));
    }
    let Some(sle_src) = read_account(view, &src)? else {
        return Ok(Err(TER::TerNoAccount));
    };

    if !(is_first && is_last) {
        let frz = check_freeze(view, &src, &dst, &currency)?;
        if !frz.is_tes_success() {
            return Ok(Err(frz));
        }
    }

    if let Some(prev_src) = prev_step.and_then(Step::direct_step_src_acct) {
        let nr = check_no_ripple(view, &prev_src, &src, &dst, &currency)?;
        if !nr.is_tes_success() {
            return Ok(Err(nr));
        }
    }

    let src_issue = Issue::iou(currency, src)?;
    let dst_issue = Issue::iou(currency, dst)?;

    if seen_book_outs.contains(&src_issue) {
        let Some(prev) = prev_step else {
            return Ok(Err(TER::TemBadPathLoop));
        };
        if let Some((_bin, bout)) = prev.book() {
            if *bout != src_issue {
                return Ok(Err(TER::TemBadPathLoop));
            }
        }
    }

    if !seen_direct[0].insert(src_issue) || !seen_direct[1].insert(dst_issue) {
        return Ok(Err(TER::TemBadPathLoop));
    }

    if offer_crossing == OfferCrossing::No {
        let line_k = Keylet::ripple_state(&src, &dst, &currency);
        let Some(sle_line) = view.read(&line_k)? else {
            return Ok(Err(TER::TerNoLine));
        };
        let auth_flag = if src > dst {
            LSF_HIGH_AUTH
        } else {
            LSF_LOW_AUTH
        };
        let zero_bal = sle_line
            .get_amount(&sf::BALANCE)
            .is_some_and(|a| a.is_zero());
        if sle_src.is_flag(LSF_REQUIRE_AUTH) && !sle_line.is_flag(auth_flag) && zero_bal {
            return Ok(Err(TER::TerNoAuth));
        }
        if prev_step.is_some_and(Step::is_book)
            && sle_line.is_flag(if src > dst {
                LSF_HIGH_NO_RIPPLE
            } else {
                LSF_LOW_NO_RIPPLE
            })
        {
            return Ok(Err(TER::TerNoRipple));
        }

        let owed = credit_balance(view, &dst, &src, &currency)?;
        if owed.is_zero() || owed.is_negative() {
            let limit = credit_limit(view, &dst, &src, &currency)?;
            if owed.neg() >= limit {
                return Ok(Err(TER::TecPathDry));
            }
        }
    }

    Ok(Ok(Step::Direct(DirectStep {
        src,
        dst,
        currency,
        is_last,
        offer_crossing: offer_crossing != OfferCrossing::No,
        cache: None,
    })))
}

#[allow(clippy::too_many_arguments)]
fn make_book_step(
    view: &dyn ReadView,
    prev_step: Option<&Step>,
    is_first: bool,
    strand_src: AccountId,
    strand_dst: AccountId,
    strand_deliver: Issue,
    owner_pays_transfer_fee: bool,
    offer_crossing: OfferCrossing,
    default_path: bool,
    quality_threshold: Option<Quality>,
    domain: Option<Hash256>,
    seen_direct: &mut [BTreeSet<Issue>; 2],
    seen_book_outs: &mut BTreeSet<Issue>,
    amm_ctx: &AmmContext,
    book_in: Issue,
    book_out: Issue,
) -> Result<Result<Step, TER>, TxEngineError> {
    if book_in == book_out {
        return Ok(Err(TER::TemBadPath));
    }

    if is_first
        && matches!(book_in, Issue::Mpt { .. })
        && book_in.issuer_or_zero() == strand_src
        && view.rules().enabled(&feature_ids::MP_TOKENS_V2)
    {
        seen_direct[0].insert(book_in);
    }

    if !seen_book_outs.insert(book_out) || seen_direct[0].contains(&book_out) {
        return Ok(Err(TER::TemBadPathLoop));
    }
    if seen_direct[1].contains(&book_out) {
        return Ok(Err(TER::TemBadPathLoop));
    }

    for iss in [&book_in, &book_out] {
        let iss_acc = iss.issuer_or_zero();
        if !iss_acc.is_zero() && read_account(view, &iss_acc)?.is_none() {
            return Ok(Err(TER::TecNoIssuer));
        }
    }

    if let Some(prev_src) = prev_step.and_then(Step::direct_step_src_acct) {
        if let Issue::Iou { currency, issuer } = book_in {
            let Some(sle) = view.read(&Keylet::ripple_state(&prev_src, &issuer, &currency))? else {
                return Ok(Err(TER::TerNoLine));
            };
            if sle.is_flag(if issuer > prev_src {
                LSF_HIGH_NO_RIPPLE
            } else {
                LSF_LOW_NO_RIPPLE
            }) {
                return Ok(Err(TER::TerNoRipple));
            }
        }
    }

    if let Issue::Mpt { mpt_id } = book_in {
        let ter = can_mpt_trade(view, &mpt_id)?;
        if !ter.is_tes_success() {
            return Ok(Err(ter));
        }
    }
    if let Issue::Mpt { mpt_id } = book_out {
        let ter = can_mpt_trade(view, &mpt_id)?;
        if !ter.is_tes_success() {
            return Ok(Err(ter));
        }
    }

    let max_in = if let Issue::Mpt { mpt_id } = book_in {
        view.read(&Keylet::mptoken_issuance(&mpt_id))?.map(|sle| {
            sle.get_u64(&sf::MAXIMUM_AMOUNT)
                .unwrap_or(K_MAX_MP_TOKEN_AMOUNT)
        })
    } else {
        None
    };

    let amm_liquidity = if let Some(amm_sle) = view.read(&Keylet::amm(&book_in, &book_out))? {
        if !amm_sle
            .get_amount(&sf::LP_TOKEN_BALANCE)
            .is_none_or(|a| a.is_zero())
        {
            if let Some(amm_acct) = amm_sle.get_account(&sf::ACCOUNT) {
                let tfee = get_trading_fee(view, &amm_sle, &amm_ctx.account());
                Some(AmmLiquidity::new(
                    view,
                    amm_acct,
                    tfee,
                    book_in,
                    book_out,
                    amm_ctx.clone(),
                )?)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    Ok(Ok(Step::Book(Box::new(BookStep {
        book_in,
        book_out,
        domain,
        strand_src,
        strand_dst,
        strand_deliver,
        owner_pays_transfer_fee,
        offer_crossing,
        default_path,
        has_prev_step: prev_step.is_some(),
        quality_threshold,
        max_in,
        amm_liquidity,
        inactive: false,
        offers_used: 0,
        cache_in: None,
        cache_out: None,
    }))))
}

#[allow(clippy::too_many_arguments)]
fn to_strand(
    view: &dyn ReadView,
    src: AccountId,
    dst: AccountId,
    deliver: Issue,
    limit_quality: Option<Quality>,
    send_max_issue: Option<Issue>,
    path: &[PathStep],
    owner_pays_transfer_fee: bool,
    offer_crossing: OfferCrossing,
    amm_ctx: &AmmContext,
    domain: Option<Hash256>,
) -> Result<Result<Vec<Step>, TER>, TxEngineError> {
    if src.is_zero()
        || dst.is_zero()
        || src == AccountId::NO_ACCOUNT
        || dst == AccountId::NO_ACCOUNT
        || deliver.issuer_or_zero() == AccountId::NO_ACCOUNT
        || send_max_issue.is_some_and(|i| i.issuer_or_zero() == AccountId::NO_ACCOUNT)
        || (matches!(deliver, Issue::Mpt { .. }) && deliver.issuer_or_zero().is_zero())
        || send_max_issue
            .is_some_and(|i| matches!(i, Issue::Mpt { .. }) && i.issuer_or_zero().is_zero())
    {
        return Ok(Err(TER::TemBadPath));
    }

    for (idx, pe) in path.iter().enumerate() {
        let t = pe.node_type();
        if t == 0 {
            return Ok(Err(TER::TemBadPath));
        }
        let has_account = pe.account.is_some();
        let has_issuer = pe.issuer.is_some();
        let has_currency = pe.currency.is_some();
        let has_mpt = pe.mpt_id.is_some();
        let has_asset = has_currency || has_mpt;

        if has_account && (has_issuer || has_currency) {
            return Ok(Err(TER::TemBadPath));
        }
        if has_mpt && (has_currency || has_account) {
            return Ok(Err(TER::TemBadPath));
        }
        if let Some(iss) = pe.issuer {
            if iss.is_zero() || iss == AccountId::NO_ACCOUNT {
                return Ok(Err(TER::TemBadPath));
            }
        }
        if let Some(acc) = pe.account {
            if acc.is_zero() || acc == AccountId::NO_ACCOUNT {
                return Ok(Err(TER::TemBadPath));
            }
        }
        if let (Some(cur), Some(iss)) = (pe.currency, pe.issuer) {
            if cur.is_xrp() != iss.is_zero() {
                return Ok(Err(TER::TemBadPath));
            }
        }
        if let (Some(mpt), Some(iss)) = (pe.mpt_id, pe.issuer) {
            if iss.as_bytes() != &mpt[4..24] {
                return Ok(Err(TER::TemBadPath));
            }
        }
        if idx > 0 && path[idx - 1].mpt_id.is_some() && (has_account || (has_issuer && !has_asset))
        {
            return Ok(Err(TER::TemBadPath));
        }
    }

    let mut cur_issue = match send_max_issue.unwrap_or(deliver) {
        Issue::Xrp => Issue::Xrp,
        Issue::Iou { currency, .. } => Issue::iou(currency, src)?,
        Issue::Mpt { mpt_id } => Issue::Mpt { mpt_id },
    };

    let mut norm: Vec<NormElem> = Vec::with_capacity(4 + path.len());
    norm.push(match cur_issue {
        Issue::Xrp => NormElem {
            account: Some(src),
            currency: Some(Currency::XRP),
            issuer: Some(AccountId::ZERO),
            mpt_id: None,
        },
        Issue::Iou { currency, issuer } => NormElem {
            account: Some(src),
            currency: Some(currency),
            issuer: Some(issuer),
            mpt_id: None,
        },
        Issue::Mpt { mpt_id } => NormElem {
            account: Some(src),
            currency: None,
            issuer: Some(cur_issue.issuer_or_zero()),
            mpt_id: Some(mpt_id),
        },
    });

    if let Some(sm) = send_max_issue {
        if sm.issuer_or_zero() != src
            && (path.is_empty() || path[0].account != Some(sm.issuer_or_zero()))
        {
            norm.push(NormElem {
                account: Some(sm.issuer_or_zero()),
                currency: None,
                issuer: None,
                mpt_id: None,
            });
        }
    }

    for pe in path {
        norm.push(NormElem {
            account: pe.account,
            currency: pe.currency,
            issuer: pe.issuer,
            mpt_id: pe.mpt_id,
        });
    }

    let last_asset = norm.iter().rev().find(|e| e.has_asset());
    let matches_deliver_asset = match deliver {
        Issue::Xrp => last_asset.and_then(|e| e.currency) == Some(Currency::XRP),
        Issue::Iou { currency, .. } => last_asset.and_then(|e| e.currency) == Some(currency),
        Issue::Mpt { mpt_id } => last_asset.and_then(|e| e.mpt_id) == Some(mpt_id),
    };
    let last_asset_iss = last_asset.and_then(|e| e.issuer).unwrap_or(AccountId::ZERO);

    if !matches_deliver_asset
        || (offer_crossing != OfferCrossing::No && last_asset_iss != deliver.issuer_or_zero())
    {
        norm.push(match deliver {
            Issue::Xrp => NormElem {
                account: None,
                currency: Some(Currency::XRP),
                issuer: Some(AccountId::ZERO),
                mpt_id: None,
            },
            Issue::Iou { currency, issuer } => NormElem {
                account: None,
                currency: Some(currency),
                issuer: Some(issuer),
                mpt_id: None,
            },
            Issue::Mpt { mpt_id } => NormElem {
                account: None,
                currency: None,
                issuer: Some(deliver.issuer_or_zero()),
                mpt_id: Some(mpt_id),
            },
        });
    }

    let deliver_iss = deliver.issuer_or_zero();
    if !(norm.last().is_some_and(|e| e.account == Some(deliver_iss)) || dst == deliver_iss) {
        norm.push(NormElem {
            account: Some(deliver_iss),
            currency: None,
            issuer: None,
            mpt_id: None,
        });
    }

    if !norm.last().is_some_and(|e| e.account == Some(dst)) {
        norm.push(NormElem {
            account: Some(dst),
            currency: None,
            issuer: None,
            mpt_id: None,
        });
    }

    if norm.len() < 2 {
        return Ok(Err(TER::TemBadPath));
    }

    let is_default_path = path.is_empty();
    let mut result: Vec<Step> = Vec::with_capacity(2 * norm.len());
    let mut seen_direct: [BTreeSet<Issue>; 2] = [BTreeSet::new(), BTreeSet::new()];
    let mut seen_book_outs: BTreeSet<Issue> = BTreeSet::new();

    for i in 0..(norm.len() - 1) {
        let cur = &norm[i];
        let next = &norm[i + 1];

        if matches!(cur_issue, Issue::Mpt { .. }) && cur.currency.is_some() {
            cur_issue = Issue::Xrp;
        }

        let mut next_issuer = cur_issue.issuer_or_zero();
        if let Some(acc) = cur.account {
            next_issuer = acc;
        } else if let Some(iss) = cur.issuer {
            next_issuer = iss;
        }

        if let Some(c) = cur.currency {
            cur_issue = if c.is_xrp() {
                Issue::Xrp
            } else if next_issuer.is_zero() || next_issuer == AccountId::NO_ACCOUNT {
                Issue::Iou {
                    currency: c,
                    issuer: next_issuer,
                }
            } else {
                Issue::iou(c, next_issuer)?
            };
        } else if let Some(mpt_id) = cur.mpt_id {
            cur_issue = Issue::Mpt { mpt_id };
        } else if let Issue::Iou { currency, .. } = cur_issue {
            cur_issue = Issue::Iou {
                currency,
                issuer: next_issuer,
            };
        }

        if cur.is_offer() && next.is_account() {
            let next_acc = next.account.unwrap_or(AccountId::ZERO);
            if cur_issue.issuer_or_zero() != next_acc && !next_acc.is_zero() {
                if matches!(cur_issue, Issue::Xrp) {
                    if i != norm.len() - 2 {
                        return Ok(Err(TER::TemBadPath));
                    }
                    let step_res = make_xrp_endpoint_step(
                        view,
                        &deliver,
                        offer_crossing,
                        result.is_empty(),
                        false,
                        &mut seen_direct,
                        next_acc,
                    )?;
                    match step_res {
                        Ok(s) => result.push(s),
                        Err(e) => return Ok(Err(e)),
                    }
                } else if !matches!(cur_issue, Issue::Mpt { .. }) {
                    let cur_c = cur_issue.currency_or_xrp();
                    let cur_i = cur_issue.issuer_or_zero();
                    let step_res = make_direct_step(
                        view,
                        result.last(),
                        result.is_empty(),
                        false,
                        offer_crossing,
                        &mut seen_direct,
                        &seen_book_outs,
                        cur_i,
                        next_acc,
                        cur_c,
                    )?;
                    match step_res {
                        Ok(s) => result.push(s),
                        Err(e) => return Ok(Err(e)),
                    }
                }
            }
            continue;
        }

        let is_last = i == norm.len() - 2;
        let is_first = result.is_empty();
        let step_res = if is_first && cur.is_account() && matches!(cur_issue, Issue::Xrp) {
            make_xrp_endpoint_step(
                view,
                &deliver,
                offer_crossing,
                is_first,
                is_last,
                &mut seen_direct,
                cur.account.unwrap_or(AccountId::ZERO),
            )?
        } else if is_last && cur.account == Some(AccountId::ZERO) && next.is_account() {
            make_xrp_endpoint_step(
                view,
                &deliver,
                offer_crossing,
                is_first,
                is_last,
                &mut seen_direct,
                next.account.unwrap_or(AccountId::ZERO),
            )?
        } else if cur.is_account() && next.is_account() {
            if let Issue::Mpt { mpt_id } = cur_issue {
                make_mpt_endpoint_step(
                    view,
                    result.last(),
                    src,
                    dst,
                    &deliver,
                    is_first,
                    is_last,
                    offer_crossing,
                    &mut seen_direct,
                    &seen_book_outs,
                    cur.account.unwrap_or(AccountId::ZERO),
                    next.account.unwrap_or(AccountId::ZERO),
                    mpt_id,
                )?
            } else {
                make_direct_step(
                    view,
                    result.last(),
                    is_first,
                    is_last,
                    offer_crossing,
                    &mut seen_direct,
                    &seen_book_outs,
                    cur.account.unwrap_or(AccountId::ZERO),
                    next.account.unwrap_or(AccountId::ZERO),
                    cur_issue.currency_or_xrp(),
                )?
            }
        } else {
            let out_issue = if let Some(out_mpt) = next.mpt_id {
                Issue::Mpt { mpt_id: out_mpt }
            } else if let Some(out_cur) = next.currency {
                if out_cur.is_xrp() {
                    if matches!(cur_issue, Issue::Xrp) {
                        return Ok(Err(TER::TemBadPath));
                    }
                    Issue::Xrp
                } else {
                    Issue::Iou {
                        currency: out_cur,
                        issuer: next.issuer.unwrap_or_else(|| cur_issue.issuer_or_zero()),
                    }
                }
            } else {
                match cur_issue {
                    Issue::Xrp => return Ok(Err(TER::TemBadPath)),
                    Issue::Mpt { mpt_id } => Issue::Mpt { mpt_id },
                    Issue::Iou { currency, issuer } => Issue::Iou {
                        currency,
                        issuer: next.issuer.unwrap_or(issuer),
                    },
                }
            };
            make_book_step(
                view,
                result.last(),
                is_first,
                src,
                dst,
                deliver,
                owner_pays_transfer_fee,
                offer_crossing,
                is_default_path,
                limit_quality,
                domain,
                &mut seen_direct,
                &mut seen_book_outs,
                amm_ctx,
                cur_issue,
                out_issue,
            )?
        };

        match step_res {
            Ok(s) => result.push(s),
            Err(e) => return Ok(Err(e)),
        }
    }

    // Validate strand connectivity (`checkStrand`)
    let mut cur_acc = src;
    let mut chk_issue = match send_max_issue.unwrap_or(deliver) {
        Issue::Xrp => Issue::Xrp,
        Issue::Iou { currency, .. } => Issue::iou(currency, src)?,
        Issue::Mpt { mpt_id } => Issue::Mpt { mpt_id },
    };
    for s in &result {
        let (a0, a1) = s.direct_step_accts();
        if a0 != cur_acc {
            return Ok(Err(TER::TemBadPath));
        }
        if let Some((bin, bout)) = s.book() {
            if chk_issue != *bin {
                return Ok(Err(TER::TemBadPath));
            }
            chk_issue = *bout;
        } else if let Issue::Iou { currency, .. } = chk_issue {
            chk_issue = Issue::iou(currency, a1)?;
        }
        cur_acc = a1;
    }
    let same_asset = match (chk_issue, deliver) {
        (Issue::Xrp, Issue::Xrp) => true,
        (Issue::Mpt { mpt_id: a }, Issue::Mpt { mpt_id: b }) => a == b,
        (Issue::Iou { currency: a, .. }, Issue::Iou { currency: b, .. }) => a == b,
        _ => false,
    };
    if cur_acc != dst
        || !same_asset
        || (chk_issue.issuer_or_zero() != deliver_iss && chk_issue.issuer_or_zero() != dst)
    {
        return Ok(Err(TER::TemBadPath));
    }

    Ok(Ok(result))
}

#[allow(clippy::too_many_arguments)]
fn to_strands(
    view: &dyn ReadView,
    src: AccountId,
    dst: AccountId,
    deliver: Issue,
    limit_quality: Option<Quality>,
    send_max_issue: Option<Issue>,
    paths: Option<&PathSet>,
    add_default_path: bool,
    owner_pays_transfer_fee: bool,
    offer_crossing: OfferCrossing,
    amm_ctx: &AmmContext,
    domain: Option<Hash256>,
) -> Result<Result<Vec<Vec<Step>>, TER>, TxEngineError> {
    let explicit_paths: &[Path] = paths.map_or(&[], |p| p.0.as_slice());
    let mut strands: Vec<Vec<Step>> = Vec::with_capacity(1 + explicit_paths.len());

    let push_unique = |list: &mut Vec<Vec<Step>>, s: Vec<Step>| {
        if !list.iter().any(|existing| existing == &s) {
            list.push(s);
        }
    };

    if add_default_path {
        match to_strand(
            view,
            src,
            dst,
            deliver,
            limit_quality,
            send_max_issue,
            &[],
            owner_pays_transfer_fee,
            offer_crossing,
            amm_ctx,
            domain,
        )? {
            Ok(strand) if !strand.is_empty() => push_unique(&mut strands, strand),
            Ok(_) => return Ok(Err(TER::TefException)),
            Err(ter) => {
                if ter.is_tem_malformed() || explicit_paths.is_empty() {
                    return Ok(Err(ter));
                }
            }
        }
    } else if explicit_paths.is_empty() {
        return Ok(Err(TER::TemRippleEmpty));
    }

    let mut last_fail = TER::TesSuccess;
    for p in explicit_paths {
        match to_strand(
            view,
            src,
            dst,
            deliver,
            limit_quality,
            send_max_issue,
            p,
            owner_pays_transfer_fee,
            offer_crossing,
            amm_ctx,
            domain,
        )? {
            Ok(strand) if !strand.is_empty() => push_unique(&mut strands, strand),
            Ok(_) => return Ok(Err(TER::TefException)),
            Err(ter) => {
                last_fail = ter;
                if ter.is_tem_malformed() {
                    return Ok(Err(ter));
                }
            }
        }
    }

    if strands.is_empty() {
        return Ok(Err(last_fail));
    }
    Ok(Ok(strands))
}

// ============================================================================
// Single-Strand & Multi-Strand Execution (`StrandFlow.h`)
// ============================================================================

fn strand_quality_upper_bound(
    v: &dyn ReadView,
    strand: &[Step],
) -> Result<Option<Quality>, TxEngineError> {
    let mut q = Quality::one();
    let mut prev_dir = DebtDirection::Issues;
    for (i, step) in strand.iter().enumerate() {
        let prev_step = if i > 0 { Some(&strand[i - 1]) } else { None };
        let (step_q, next_dir) = step.quality_upper_bound(v, prev_dir, prev_step)?;
        prev_dir = next_dir;
        let Some(sq) = step_q else {
            return Ok(None);
        };
        q = Quality::composed(q, sq)?;
    }
    Ok(Some(q))
}

struct StrandExecResult<'a> {
    success: bool,
    in_amt: STAmount,
    out_amt: STAmount,
    sandbox: Option<PaymentSandbox<'a>>,
    ofrs_to_rm: Vec<Hash256>,
    ofrs_used: u32,
    inactive: bool,
}

fn step_rev(
    steps: &mut [Step],
    idx: usize,
    sb: &mut PaymentSandbox<'_>,
    af_view: &PaymentSandbox<'_>,
    ofrs_to_rm: &mut Vec<Hash256>,
    out: STAmount,
) -> Result<(STAmount, STAmount), TxEngineError> {
    let (before, rest) = steps.split_at_mut(idx);
    let prev = before.last();
    rest[0].rev(sb, af_view, prev, ofrs_to_rm, out)
}

fn step_fwd(
    steps: &mut [Step],
    idx: usize,
    sb: &mut PaymentSandbox<'_>,
    af_view: &PaymentSandbox<'_>,
    ofrs_to_rm: &mut Vec<Hash256>,
    in_amt: STAmount,
) -> Result<(STAmount, STAmount), TxEngineError> {
    let (before, rest) = steps.split_at_mut(idx);
    let prev = before.last();
    rest[0].fwd(sb, af_view, prev, ofrs_to_rm, in_amt)
}

fn execute_strand<'a>(
    base_view: &'a dyn ApplyView,
    strand: &[Step],
    max_in: Option<STAmount>,
    out_req: STAmount,
) -> Result<StrandExecResult<'a>, TxEngineError> {
    let zero_in =
        STAmount::zero_for_issue(max_in.map(|m| m.issue()).unwrap_or_else(|| out_req.issue()));
    let zero_out = STAmount::zero_for_issue(out_req.issue());
    let mut ofrs_to_rm = Vec::new();
    let s = strand.len();

    if s == 2
        && matches!(strand[0], Step::XrpEndpoint(_))
        && matches!(strand[1], Step::XrpEndpoint(_))
    {
        return Ok(StrandExecResult {
            success: false,
            in_amt: zero_in,
            out_amt: zero_out,
            sandbox: None,
            ofrs_to_rm,
            ofrs_used: 0,
            inactive: false,
        });
    }

    let mut steps = strand.to_vec();
    let mut sb = PaymentSandbox::new(base_view);
    let mut af_view = PaymentSandbox::new(base_view);
    let mut limiting_step = s;
    let mut limit_step_out = zero_out;

    {
        let mut step_out = out_req;
        for i in (0..s).rev() {
            let r = step_rev(&mut steps, i, &mut sb, &af_view, &mut ofrs_to_rm, step_out)?;
            if r.1.is_zero() || r.1.is_negative() {
                let used = steps.iter().map(Step::offers_used).sum();
                return Ok(StrandExecResult {
                    success: false,
                    in_amt: zero_in,
                    out_amt: zero_out,
                    sandbox: None,
                    ofrs_to_rm,
                    ofrs_used: used,
                    inactive: false,
                });
            }

            if i == 0 && max_in.is_some_and(|m| m < r.0) {
                let m = max_in.expect("checked");
                sb = PaymentSandbox::new(base_view);
                limiting_step = i;
                let fwd_r = step_fwd(&mut steps, i, &mut sb, &af_view, &mut ofrs_to_rm, m)?;
                limit_step_out = fwd_r.1;
                if fwd_r.1.is_zero() || fwd_r.1.is_negative() || fwd_r.0 != m {
                    let used = steps.iter().map(Step::offers_used).sum();
                    return Ok(StrandExecResult {
                        success: false,
                        in_amt: zero_in,
                        out_amt: zero_out,
                        sandbox: None,
                        ofrs_to_rm,
                        ofrs_used: used,
                        inactive: false,
                    });
                }
                step_out = fwd_r.0;
            } else if r.1 != step_out {
                sb = PaymentSandbox::new(base_view);
                af_view = PaymentSandbox::new(base_view);
                limiting_step = i;
                step_out = r.1;
                let re_r = step_rev(&mut steps, i, &mut sb, &af_view, &mut ofrs_to_rm, step_out)?;
                limit_step_out = re_r.1;
                if re_r.1.is_zero() || re_r.1.is_negative() || re_r.1 != step_out {
                    let used = steps.iter().map(Step::offers_used).sum();
                    return Ok(StrandExecResult {
                        success: false,
                        in_amt: zero_in,
                        out_amt: zero_out,
                        sandbox: None,
                        ofrs_to_rm,
                        ofrs_used: used,
                        inactive: false,
                    });
                }
                step_out = re_r.0;
            } else {
                step_out = r.0;
            }
        }
    }

    if limiting_step < s {
        let mut step_in = limit_step_out;
        for i in (limiting_step + 1)..s {
            let r = step_fwd(&mut steps, i, &mut sb, &af_view, &mut ofrs_to_rm, step_in)?;
            if r.1.is_zero() || r.1.is_negative() || r.0 != step_in {
                let used = steps.iter().map(Step::offers_used).sum();
                return Ok(StrandExecResult {
                    success: false,
                    in_amt: zero_in,
                    out_amt: zero_out,
                    sandbox: None,
                    ofrs_to_rm,
                    ofrs_used: used,
                    inactive: false,
                });
            }
            step_in = r.1;
        }
    }

    let strand_in = steps[0].cached_in().unwrap_or(zero_in);
    let strand_out = steps[s - 1].cached_out().unwrap_or(zero_out);
    let inactive = steps.iter().any(Step::inactive);
    let ofrs_used = steps.iter().map(Step::offers_used).sum();

    Ok(StrandExecResult {
        success: !strand_out.is_zero() && !strand_out.is_negative(),
        in_amt: strand_in,
        out_amt: strand_out,
        sandbox: Some(sb),
        ofrs_to_rm,
        ofrs_used,
        inactive,
    })
}

fn limit_out(
    v: &dyn ReadView,
    strand: &[Step],
    remaining_out: STAmount,
    limit_quality: Quality,
) -> Result<STAmount, TxEngineError> {
    let mut qf: Option<QualityFunction> = None;
    let mut dir = DebtDirection::Issues;
    for (i, step) in strand.iter().enumerate() {
        let prev = if i > 0 { Some(&strand[i - 1]) } else { None };
        let (step_qf, next_dir) = step.get_quality_func(v, dir, prev)?;
        dir = next_dir;
        let Some(sqf) = step_qf else {
            return Ok(remaining_out);
        };
        match qf {
            None => qf = Some(sqf),
            Some(ref mut acc) => acc.combine(&sqf),
        }
    }
    let Some(qf) = qf else {
        return Ok(remaining_out);
    };
    if qf.is_const() {
        return Ok(remaining_out);
    }
    let Some(out_num) = qf.out_from_avg_q(limit_quality)? else {
        return Ok(remaining_out);
    };
    let out_amt = if remaining_out.is_integral() {
        let rounded = out_num.to_stamount(remaining_out.issue(), RoundingMode::ToNearest)?;
        if v.rules().enabled(&feature_ids::MP_TOKENS_V2)
            && Number::from_amount(&rounded) > out_num
            && !qf.satisfies_avg_q(limit_quality, Number::from_amount(&rounded))?
        {
            out_num.to_stamount(remaining_out.issue(), RoundingMode::Downward)?
        } else {
            rounded
        }
    } else {
        out_num.to_stamount(remaining_out.issue(), RoundingMode::ToNearest)?
    };
    let tol = Number::new(1, -9)?;
    if crate::tx::amm_math::within_relative_distance(
        Number::from_amount(&out_amt),
        Number::from_amount(&remaining_out),
        tol,
    ) {
        return Ok(remaining_out);
    }
    if out_amt < remaining_out {
        Ok(out_amt)
    } else {
        Ok(remaining_out)
    }
}

/// Executes XRPL liquidity flow (`Flow.cpp::flow`) inside `base_sb`.
#[allow(clippy::too_many_arguments)]
pub fn flow(
    base_sb: &mut PaymentSandbox<'_>,
    deliver: STAmount,
    src: AccountId,
    dst: AccountId,
    paths: Option<&PathSet>,
    default_paths: bool,
    partial_payment: bool,
    owner_pays_transfer_fee: bool,
    offer_crossing: OfferCrossing,
    limit_quality: Option<Quality>,
    send_max: Option<STAmount>,
    domain: Option<Hash256>,
) -> Result<FlowOutput, TxEngineError> {
    let src_issue = match send_max {
        Some(sm) => sm.issue(),
        None => match deliver.issue() {
            Issue::Xrp => Issue::Xrp,
            Issue::Iou { currency, .. } => Issue::iou(currency, src)?,
            Issue::Mpt { mpt_id } => Issue::Mpt { mpt_id },
        },
    };
    let dst_issue = deliver.issue();
    let zero_in = STAmount::zero_for_issue(src_issue);
    let zero_out = STAmount::zero_for_issue(dst_issue);
    let amm_ctx = AmmContext::new(src, false);

    let strands = match to_strands(
        base_sb,
        src,
        dst,
        dst_issue,
        limit_quality,
        send_max.map(|s| s.issue()),
        paths,
        default_paths,
        owner_pays_transfer_fee,
        offer_crossing,
        &amm_ctx,
        domain,
    )? {
        Ok(s) => s,
        Err(ter) => {
            return Ok(FlowOutput {
                ter,
                actual_in: zero_in,
                actual_out: zero_out,
                removable_offers: Vec::new(),
            });
        }
    };

    amm_ctx.set_multi_path(strands.len() > 1);

    let mut remaining_in = send_max;
    let mut remaining_out = deliver;
    let mut work_sb = PaymentSandbox::new(base_sb);

    let mut next_indices: Vec<usize> = (0..strands.len()).collect();
    let mut cur_indices: Vec<usize> = Vec::with_capacity(strands.len());

    let mut saved_ins: Vec<STAmount> = Vec::new();
    let mut saved_outs: Vec<STAmount> = Vec::new();
    let mut ofrs_to_rm_on_fail: Vec<Hash256> = Vec::new();
    let mut offers_considered: u32 = 0;
    let mut cur_try: usize = 0;

    while !remaining_out.is_zero()
        && !remaining_out.is_negative()
        && remaining_in.is_none_or(|r| !r.is_zero() && !r.is_negative())
    {
        cur_try += 1;
        if cur_try >= K_MAX_FLOW_TRIES {
            return Ok(FlowOutput {
                ter: TER::TelFailedProcessing,
                actual_in: zero_in,
                actual_out: zero_out,
                removable_offers: ofrs_to_rm_on_fail,
            });
        }

        // activateNext: sort candidate strands by qualityUpperBound descending (best first)
        cur_indices.clear();
        if next_indices.len() > 1 {
            let mut scored: Vec<(Quality, usize)> = Vec::with_capacity(next_indices.len());
            for &idx in &next_indices {
                if let Some(q) = strand_quality_upper_bound(&work_sb, &strands[idx])? {
                    if let Some(lq) = limit_quality {
                        if !q.is_at_least(lq) {
                            continue;
                        }
                    }
                    scored.push((q, idx));
                }
            }
            scored.sort_by_key(|a| a.0 .0);
            cur_indices.extend(scored.into_iter().map(|(_, idx)| idx));
        } else {
            cur_indices.append(&mut next_indices);
        }
        next_indices.clear();

        amm_ctx.set_multi_path(cur_indices.len() > 1);
        let limit_remaining_out = if cur_indices.len() == 1 {
            if let Some(lq) = limit_quality {
                limit_out(&work_sb, &strands[cur_indices[0]], remaining_out, lq)?
            } else {
                remaining_out
            }
        } else {
            remaining_out
        };
        let adjusted_rem_out = limit_remaining_out != remaining_out;

        let mut iter_rm: Vec<Hash256> = Vec::new();
        let mut best_commit = None;

        for pos in 0..cur_indices.len() {
            let idx = cur_indices[pos];
            let strand = &strands[idx];
            amm_ctx.clear();
            if offer_crossing != OfferCrossing::No {
                if let Some(lq) = limit_quality {
                    let sq = strand_quality_upper_bound(&work_sb, strand)?;
                    if sq.is_none_or(|q| !q.is_at_least(lq)) {
                        continue;
                    }
                }
            }

            let res = execute_strand(&work_sb, strand, remaining_in, limit_remaining_out)?;
            for k in res.ofrs_to_rm {
                if !iter_rm.contains(&k) {
                    iter_rm.push(k);
                }
            }
            offers_considered = offers_considered.saturating_add(res.ofrs_used);

            if !res.success || res.out_amt.is_zero() {
                continue;
            }

            let q = Quality::from_amounts(&res.out_amt, &res.in_amt);
            if let Some(lq) = limit_quality {
                let tol = Number::new(1, -7)?;
                if !q.is_at_least(lq)
                    && (!adjusted_rem_out || !q.within_relative_distance(lq, tol)?)
                {
                    continue;
                }
            }

            if !res.inactive {
                next_indices.push(idx);
            }
            next_indices.extend_from_slice(&cur_indices[(pos + 1)..]);
            best_commit = Some((
                res.in_amt,
                res.out_amt,
                res.sandbox.expect("success implies sandbox").into_commit(),
            ));
            break;
        }

        let should_break = best_commit.is_none() || offers_considered >= K_MAX_OFFERS_TO_CONSIDER;

        if let Some((b_in, b_out, commit)) = best_commit {
            saved_ins.push(b_in);
            saved_outs.push(b_out);
            let Ok(sum_out) = sum_amounts(&saved_outs, zero_out) else {
                return Ok(FlowOutput {
                    ter: TER::TecPathDry,
                    actual_in: zero_in,
                    actual_out: zero_out,
                    removable_offers: ofrs_to_rm_on_fail,
                });
            };
            remaining_out = deliver.sub(&sum_out)?;
            if let Some(sm) = send_max {
                let Ok(sum_in) = sum_amounts(&saved_ins, zero_in) else {
                    return Ok(FlowOutput {
                        ter: TER::TecPathDry,
                        actual_in: zero_in,
                        actual_out: zero_out,
                        removable_offers: ofrs_to_rm_on_fail,
                    });
                };
                remaining_in = Some(sm.sub(&sum_in)?);
            }
            commit.apply_to_parent(&mut work_sb)?;
            amm_ctx.update();
        }

        for k in iter_rm {
            if !ofrs_to_rm_on_fail.contains(&k) {
                ofrs_to_rm_on_fail.push(k);
            }
            if let Some(sle) = work_sb.peek(&Keylet::offer_by_key(k))? {
                let _ = offer_delete(&mut work_sb, k, sle)?;
            }
        }

        if should_break {
            break;
        }
    }

    if saved_outs.is_empty() || saved_ins.is_empty() {
        return Ok(FlowOutput {
            ter: TER::TecPathDry,
            actual_in: zero_in,
            actual_out: zero_out,
            removable_offers: ofrs_to_rm_on_fail,
        });
    }

    let Ok(raw_actual_out) = sum_amounts(&saved_outs, zero_out) else {
        return Ok(FlowOutput {
            ter: TER::TecPathDry,
            actual_in: zero_in,
            actual_out: zero_out,
            removable_offers: ofrs_to_rm_on_fail,
        });
    };
    let actual_out = match (raw_actual_out, deliver) {
        (STAmount::Iou { value, currency, .. }, STAmount::Iou { issuer, .. }) => STAmount::Iou {
            value,
            currency,
            issuer,
        },
        (other, _) => other,
    };
    let Ok(actual_in) = sum_amounts(&saved_ins, zero_in) else {
        return Ok(FlowOutput {
            ter: TER::TecPathDry,
            actual_in: zero_in,
            actual_out: zero_out,
            removable_offers: ofrs_to_rm_on_fail,
        });
    };

    if actual_out != deliver {
        if actual_out > deliver {
            return Ok(FlowOutput {
                ter: TER::TefException,
                actual_in: zero_in,
                actual_out: zero_out,
                removable_offers: ofrs_to_rm_on_fail,
            });
        }
        if !partial_payment && offer_crossing != OfferCrossing::Sell {
            return Ok(FlowOutput {
                ter: TER::TecPathPartial,
                actual_in,
                actual_out,
                removable_offers: ofrs_to_rm_on_fail,
            });
        }
        if partial_payment && actual_out.is_zero() {
            return Ok(FlowOutput {
                ter: TER::TecPathDry,
                actual_in,
                actual_out,
                removable_offers: ofrs_to_rm_on_fail,
            });
        }
    }

    if !partial_payment
        && offer_crossing == OfferCrossing::Sell
        && remaining_in.is_some_and(|r| !r.is_zero())
    {
        return Ok(FlowOutput {
            ter: TER::TecPathPartial,
            actual_in,
            actual_out,
            removable_offers: ofrs_to_rm_on_fail,
        });
    }

    work_sb.into_commit().apply_to_parent(base_sb)?;

    Ok(FlowOutput {
        ter: TER::TesSuccess,
        actual_in,
        actual_out,
        removable_offers: ofrs_to_rm_on_fail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_rm_small_increased_q_offer_all_asset_pairs_and_quality_direction() {
        let gw = AccountId([1u8; 20]);
        let owner = AccountId([2u8; 20]);
        let usd = Currency::from_iso("USD").unwrap();
        let eur = Currency::from_iso("EUR").unwrap();

        // 1. IOU -> XRP is always skipped.
        let iou_in = STAmount::iou(1, 0, usd, gw).unwrap();
        let xrp_out = STAmount::xrp(10).unwrap();
        let tip_iou_xrp = Quality::from_amounts(&xrp_out, &iou_in);
        assert!(!BookStep::should_rm_small_increased_q_offer(
            &iou_in,
            &xrp_out,
            tip_iou_xrp,
            &owner,
            &Issue::Xrp,
            &STAmount::xrp(1).unwrap(),
        )
        .unwrap());

        // 2. XRP -> IOU with degraded non-zero 1-drop effective quality (`eff_q.0 > tip_q.0`) -> removed (`true`).
        let xrp_1 = STAmount::xrp(1).unwrap();
        let usd_2 = STAmount::iou(2, 0, usd, gw).unwrap();
        let usd_1 = STAmount::iou(1, 0, usd, gw).unwrap();
        let better_tip_q = Quality::from_amounts(&usd_2, &xrp_1); // 0.5 drops/USD
        assert!(BookStep::should_rm_small_increased_q_offer(
            &xrp_1,
            &usd_1,
            better_tip_q, // eff_q = 1.0 drops/USD > 0.5 -> worse!
            &owner,
            &Issue::iou(usd, gw).unwrap(),
            &usd_1,
        )
        .unwrap());

        // 3. XRP -> IOU with valid better/equal 1-drop quality -> preserved (`false`).
        assert!(!BookStep::should_rm_small_increased_q_offer(
            &xrp_1,
            &usd_2,
            Quality::from_amounts(&usd_1, &xrp_1), // eff_q = 0.5 <= 1.0 -> better!
            &owner,
            &Issue::iou(usd, gw).unwrap(),
            &usd_2,
        )
        .unwrap());

        // 4. IOU -> IOU at MIN_IOU_MANTISSA with degraded effective quality -> removed (`true`).
        let min_eur = STAmount::iou_from_u64(
            xrpl_codec::MIN_IOU_MANTISSA,
            i32::from(xrpl_codec::MIN_IOU_EXP),
            false,
            eur,
            gw,
        )
        .unwrap();
        let tiny_2_usd = STAmount::iou_from_u64(
            2_000_000_000_000_000,
            i32::from(xrpl_codec::MIN_IOU_EXP),
            false,
            usd,
            gw,
        )
        .unwrap();
        let tiny_3_usd = STAmount::iou_from_u64(
            3_000_000_000_000_000,
            i32::from(xrpl_codec::MIN_IOU_EXP),
            false,
            usd,
            gw,
        )
        .unwrap();
        let dir_q_one_third = Quality::from_amounts(&tiny_3_usd, &min_eur); // 0.3333 EUR/USD
        assert!(BookStep::should_rm_small_increased_q_offer(
            &min_eur,
            &tiny_2_usd,
            dir_q_one_third, // eff_q = 0.5 > 0.3333 -> worse!
            &owner,
            &Issue::iou(usd, gw).unwrap(),
            &tiny_2_usd,
        )
        .unwrap());

        // 5. IOU -> IOU at MIN_IOU_MANTISSA with better effective quality -> preserved (`false`).
        let dir_q_half = Quality::from_amounts(&tiny_2_usd, &min_eur); // 0.5 EUR/USD
        assert!(!BookStep::should_rm_small_increased_q_offer(
            &min_eur,
            &tiny_3_usd,
            dir_q_half, // eff_q = 0.3333 < 0.5 -> better!
            &owner,
            &Issue::iou(usd, gw).unwrap(),
            &tiny_3_usd,
        )
        .unwrap());
    }

    #[test]
    fn limit_step_in_rounds_up_when_fix_reduced_offers_v2_disabled() {
        let gw = AccountId([3u8; 20]);
        let usd = Currency::from_iso("USD").unwrap();
        let ofr_in = STAmount::iou(3, 0, usd, gw).unwrap();
        let ofr_out = STAmount::xrp(10).unwrap();
        let tip_q = Quality::from_amounts(&ofr_out, &ofr_in); // 0.3 USD/drop
        let limit = STAmount::iou(1, 0, usd, gw).unwrap();

        let offer = ActiveOffer::Clob {
            offer_key: Hash256::ZERO,
            offer_sle: STObject::new(),
            quality: tip_q,
            in_amt: ofr_in,
            out_amt: ofr_out,
            funded: true,
        };

        // fix_reduced_v2 = false -> round_up = true -> 1 / 0.3 = 3.333 -> rounds UP to 4 drops.
        let legacy = BookStep::limit_step_in(
            &offer,
            ofr_in,
            ofr_out,
            QUALITY_ONE,
            QUALITY_ONE,
            limit,
            false,
            false,
        )
        .unwrap();
        // fix_reduced_v2 = true -> round_up = false -> 1 / 0.3 = 3.333 -> rounds DOWN to 3 drops.
        let fixed = BookStep::limit_step_in(
            &offer,
            ofr_in,
            ofr_out,
            QUALITY_ONE,
            QUALITY_ONE,
            limit,
            true,
            false,
        )
        .unwrap();

        assert_eq!(legacy.1, STAmount::xrp(4).unwrap());
        assert_eq!(fixed.1, STAmount::xrp(3).unwrap());
    }
}
