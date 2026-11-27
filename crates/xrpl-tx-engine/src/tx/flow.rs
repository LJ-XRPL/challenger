//! XRPL payment and DEX book-crossing flow engine (`Flow`, `PaySteps`, `BookStep`,
//! `DirectStep`, `XRPEndpointStep`, `OfferStream`, `BookTip`).
//!
//! Matches `rippled`'s `Flow.cpp`, `PaySteps.cpp`, `StrandFlow.h`, `BookStep.cpp`,
//! `DirectStep.cpp`, `XRPEndpointStep.cpp`, `OfferStream.cpp`, `BookTip.cpp`,
//! `Quality.cpp`, and `PermissionedDEXHelpers.cpp`.

use std::collections::BTreeSet;

use xrpl_codec::{
    sf, Currency, Issue, LedgerEntryType, Path, PathSet, PathStep, STAmount, STObject,
};
use xrpl_crypto::{AccountId, Hash256};

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::flags::{
    LSF_GLOBAL_FREEZE, LSF_HIGH_AUTH, LSF_HIGH_DEEP_FREEZE, LSF_HIGH_FREEZE, LSF_HIGH_NO_RIPPLE,
    LSF_HYBRID, LSF_LOW_AUTH, LSF_LOW_DEEP_FREEZE, LSF_LOW_FREEZE, LSF_LOW_NO_RIPPLE,
    LSF_REQUIRE_AUTH,
};

const LSF_ACCEPTED: u32 = 0x0001_0000;
use crate::helpers::{
    account_funds, account_holds, credit_balance, credit_limit, divide_rate, is_deep_frozen,
    multiply_rate, offer_delete, read_account, ripple_credit, transfer_rate, xrp_liquid_apply,
    FreezeHandling, SpendableHandling, QUALITY_ONE,
};
use crate::keylet::Keylet;
use crate::ter::TER;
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

fn sum_amounts(mut items: Vec<STAmount>, zero: STAmount) -> Result<STAmount, TxEngineError> {
    if items.is_empty() {
        return Ok(zero);
    }
    items.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mut acc = items[0];
    for item in &items[1..] {
        acc = acc.add(item)?;
    }
    Ok(acc)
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
        let next = if self.is_last {
            cur.checked_add(res)
                .ok_or_else(|| TxEngineError::CorruptLedgerState("XRP balance overflow".into()))?
        } else {
            if cur < res {
                return Ok((STAmount::zero_xrp(), STAmount::zero_xrp()));
            }
            cur - res
        };
        sle.set_amount(sf::BALANCE, STAmount::xrp(next)?)?;
        sb.update(acct_keylet.key, sle)?;
        self.cache = Some(res);
        let amt = STAmount::xrp(res)?;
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

#[derive(Debug, Clone)]
struct BookStep {
    book_in: Issue,
    book_out: Issue,
    domain: Option<Hash256>,
    strand_src: AccountId,
    strand_dst: AccountId,
    owner_pays_transfer_fee: bool,
    offer_crossing: OfferCrossing,
    default_path: bool,
    quality_threshold: Option<Quality>,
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
            Issue::Mpt { .. } => Ok(QUALITY_ONE),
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
        let Some(tip_q) = self.tip_quality(view)? else {
            return Ok((None, dir));
        };
        let q = if self.offer_crossing == OfferCrossing::No {
            let tr_in = if prev_dir == DebtDirection::Redeems {
                self.book_rate(view, &self.book_in)?
            } else {
                QUALITY_ONE
            };
            let tr_out = if self.owner_pays_transfer_fee {
                self.book_rate(view, &self.book_out)?
            } else {
                QUALITY_ONE
            };
            let tr_out_amt = STAmount::xrp(u64::from(tr_out))?;
            let tr_in_amt = STAmount::xrp(u64::from(tr_in))?;
            let q1 = Quality::from_amounts(&tr_out_amt, &tr_in_amt);
            Quality::composed(q1, tip_q)?
        } else {
            tip_q
        };
        Ok((Some(q), dir))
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
                    sle.set_amount(sf::BALANCE, STAmount::xrp(cur.saturating_add(drops))?)?;
                    sb.update(tk.key, sle)?;
                }
                Ok(TER::TesSuccess)
            }
            Issue::Iou { .. } => {
                let amt = with_issue(*amount, *issue);
                ripple_credit(sb, from, to, &amt)
            }
            Issue::Mpt { .. } => Ok(TER::TemDisabled),
        }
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
            &mut STObject,
            Hash256,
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

        let base = self.book_base();
        let book_end = Keylet::next(&base).key;
        let mut book_cursor = base.key;

        let mut pending_delete: Option<(Hash256, STObject)> = None;
        let mut offer_attempted = false;
        let mut ofr_q: Option<Quality> = None;
        let mut offers_used: u32 = 0;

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
            }) = Self::book_tip_next(sb, &mut book_cursor, &book_end)?
            else {
                break;
            };

            if offers_used >= K_MAX_OFFERS_PER_STEP {
                break;
            }
            offers_used = offers_used.saturating_add(1);

            let Some(mut offer_sle) = maybe_offer_sle else {
                // Missing offer SLE: unlink directory entry directly.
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
                    pending_delete = Some((offer_key, offer_sle));
                    continue;
                }
            }

            let (Some(ofr_in), Some(ofr_out)) = (
                offer_sle.get_amount(&sf::TAKER_PAYS),
                offer_sle.get_amount(&sf::TAKER_GETS),
            ) else {
                ofrs_to_rm.push(offer_key);
                pending_delete = Some((offer_key, offer_sle));
                continue;
            };

            if ofr_in.is_zero()
                || ofr_in.is_negative()
                || ofr_out.is_zero()
                || ofr_out.is_negative()
            {
                ofrs_to_rm.push(offer_key);
                pending_delete = Some((offer_key, offer_sle));
                continue;
            }

            let Some(owner) = offer_sle.get_account(&sf::ACCOUNT) else {
                ofrs_to_rm.push(offer_key);
                pending_delete = Some((offer_key, offer_sle));
                continue;
            };

            if let Issue::Iou { currency, issuer } = self.book_in {
                if is_deep_frozen(sb, &owner, &currency, &issuer)? {
                    ofrs_to_rm.push(offer_key);
                    pending_delete = Some((offer_key, offer_sle));
                    continue;
                }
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
                    pending_delete = Some((offer_key, offer_sle));
                    continue;
                }
            } else if !sb.rules().enabled(&feature_ids::FIX_CLEANUP3_3_0)
                && offer_sle.contains(&sf::DOMAIN_ID)
            {
                if let Some(dom) = offer_sle.get_h256(&sf::DOMAIN_ID) {
                    if !offer_in_domain(sb, &offer_sle, dom)? {
                        ofrs_to_rm.push(offer_key);
                        pending_delete = Some((offer_key, offer_sle));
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
                pending_delete = Some((offer_key, offer_sle));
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
                pending_delete = Some((offer_key, offer_sle));
                continue;
            }

            match ofr_q {
                None => ofr_q = Some(tip_q),
                Some(q) if q != tip_q => break,
                _ => {}
            }

            // Self-crossing limit check (`limitSelfCrossQuality`)
            if self.offer_crossing != OfferCrossing::No
                && self.default_path
                && self
                    .quality_threshold
                    .is_some_and(|qt| tip_q.is_at_least(qt))
                && self.strand_src == owner
                && self.strand_dst == owner
            {
                ofrs_to_rm.push(offer_key);
                pending_delete = Some((offer_key, offer_sle));
                if !offer_attempted {
                    ofr_q = None;
                }
                continue;
            }

            if !check_require_auth_iou(af_view, &self.book_in, &owner)? {
                ofrs_to_rm.push(offer_key);
                pending_delete = Some((offer_key, offer_sle));
                if !offer_attempted {
                    ofr_q = None;
                }
                continue;
            }

            if self.offer_crossing != OfferCrossing::No
                && self.default_path
                && self
                    .quality_threshold
                    .is_some_and(|qt| !tip_q.is_at_least(qt))
            {
                break;
            }

            let ofr_in_rate = self.get_ofr_in_rate(prev_direct_src, &owner, tr_in);
            let ofr_out_rate = self.get_ofr_out_rate(prev_is_book, &owner, tr_out);

            let (mut adj_ofr_in, mut adj_ofr_out) = (ofr_in, ofr_out);
            let mut stp_in = multiply_rate(&adj_ofr_in, ofr_in_rate, true)?;
            let mut stp_out = adj_ofr_out;
            let mut owner_gives = multiply_rate(&adj_ofr_out, ofr_out_rate, false)?;

            if !is_iou_issuer && owner_funds < owner_gives {
                owner_gives = owner_funds;
                stp_out = divide_rate(&owner_gives, ofr_out_rate, false)?;
                (adj_ofr_in, adj_ofr_out) =
                    tip_q.ceil_out_strict(&adj_ofr_in, &adj_ofr_out, &stp_out, false)?;
                stp_out = adj_ofr_out;
                stp_in = multiply_rate(&adj_ofr_in, ofr_in_rate, true)?;
            }

            offer_attempted = true;
            let (continue_stepping, fully_consumed) = callback(
                sb,
                &mut offer_sle,
                offer_key,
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
                pending_delete = Some((offer_key, offer_sle));
            }
            if !continue_stepping {
                break;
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
        offer_sle: &mut STObject,
        offer_key: Hash256,
        consumed_in: STAmount,
        consumed_out: STAmount,
        owner_gives: STAmount,
    ) -> Result<bool, TxEngineError> {
        let owner = offer_sle
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let issuer_in = self.book_in.issuer_or_zero();
        let issuer_out = self.book_out.issuer_or_zero();

        let dr = Self::send_asset(sb, &issuer_in, &owner, &self.book_in, &consumed_in)?;
        if !dr.is_tes_success() {
            return Err(TxEngineError::CorruptLedgerState(format!(
                "BookStep in send failed: {dr}"
            )));
        }
        let cr = Self::send_asset(sb, &owner, &issuer_out, &self.book_out, &owner_gives)?;
        if !cr.is_tes_success() {
            return Err(TxEngineError::CorruptLedgerState(format!(
                "BookStep out send failed: {cr}"
            )));
        }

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
        sb.update(offer_key, offer_sle.clone())?;

        Ok(clamped_in.is_zero() || clamped_out.is_zero())
    }

    fn limit_step_out(
        ofr_in: STAmount,
        ofr_out: STAmount,
        tip_q: Quality,
        tr_in: u32,
        tr_out: u32,
        limit: STAmount,
    ) -> Result<(STAmount, STAmount, STAmount, STAmount, STAmount), TxEngineError> {
        let stp_out = limit;
        let owner_gives = multiply_rate(&stp_out, tr_out, false)?;
        let (adj_in, adj_out) = tip_q.ceil_out_strict(&ofr_in, &ofr_out, &stp_out, true)?;
        let stp_in = multiply_rate(&adj_in, tr_in, true)?;
        Ok((adj_in, adj_out, stp_in, stp_out, owner_gives))
    }

    fn limit_step_in(
        ofr_in: STAmount,
        ofr_out: STAmount,
        tip_q: Quality,
        tr_in: u32,
        tr_out: u32,
        limit: STAmount,
        fix_reduced_v2: bool,
    ) -> Result<(STAmount, STAmount, STAmount, STAmount, STAmount), TxEngineError> {
        let stp_in = limit;
        let in_lmt = divide_rate(&stp_in, tr_in, false)?;
        let (adj_in, adj_out) =
            tip_q.ceil_in(&ofr_in, &ofr_out, &in_lmt, !fix_reduced_v2, fix_reduced_v2)?;
        let stp_out = adj_out;
        let owner_gives = multiply_rate(&adj_out, tr_out, false)?;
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

        // Avoid borrowing `self` simultaneously inside closure by extracting copyable fields.
        let step_copy = self.clone();
        self.for_each_offer(
            sb,
            af_view,
            prev_dir,
            prev_direct_src,
            prev_is_book,
            ofrs_to_rm,
            |sb,
             offer_sle,
             offer_key,
             tip_q,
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
                    total_in = sum_amounts(saved_ins.clone(), zero_in)?;
                    total_out = sum_amounts(saved_outs.clone(), zero_out)?;
                    remaining_out = out.sub(&total_out)?;
                    let fully = step_copy.consume_offer(
                        sb,
                        offer_sle,
                        offer_key,
                        ofr_in,
                        ofr_out,
                        owner_gives,
                    )?;
                    let _ = fully;
                    Ok((true, fully))
                } else {
                    let (adj_in, adj_out, adj_stp_in, _adj_stp_out, adj_owner_gives) =
                        Self::limit_step_out(
                            ofr_in,
                            ofr_out,
                            tip_q,
                            ofr_in_rate,
                            ofr_out_rate,
                            remaining_out,
                        )?;
                    saved_ins.push(adj_stp_in);
                    saved_outs.push(remaining_out);
                    total_in = sum_amounts(saved_ins.clone(), zero_in)?;
                    total_out = out;
                    remaining_out = zero_out;
                    let fully = step_copy.consume_offer(
                        sb,
                        offer_sle,
                        offer_key,
                        adj_in,
                        adj_out,
                        adj_owner_gives,
                    )?;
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
             offer_sle,
             offer_key,
             tip_q,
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
                let mut saved_ins_adj = saved_ins.clone();
                let mut saved_outs_adj = saved_outs.clone();
                let mut res_adj_in;
                let mut res_adj_out;

                if stp_in <= remaining_in {
                    adj_in = ofr_in;
                    adj_out = ofr_out;
                    adj_owner_gives = owner_gives;
                    saved_ins_adj.push(stp_in);
                    saved_outs_adj.push(stp_out);
                    res_adj_in = sum_amounts(saved_ins_adj.clone(), zero_in)?;
                    res_adj_out = sum_amounts(saved_outs_adj.clone(), zero_out)?;
                } else {
                    let limited = Self::limit_step_in(
                        ofr_in,
                        ofr_out,
                        tip_q,
                        ofr_in_rate,
                        ofr_out_rate,
                        remaining_in,
                        fix_reduced_v2,
                    )?;
                    adj_in = limited.0;
                    adj_out = limited.1;
                    let adj_stp_out = limited.3;
                    adj_owner_gives = limited.4;
                    saved_ins_adj.push(remaining_in);
                    saved_outs_adj.push(adj_stp_out);
                    res_adj_in = in_amt;
                    res_adj_out = sum_amounts(saved_outs_adj.clone(), zero_out)?;
                    process_more = false;
                }

                if step_copy.cache_out.is_some()
                    && res_adj_out > cached_out
                    && res_adj_in <= cached_in
                {
                    let prev_out_sum = sum_amounts(saved_outs.clone(), zero_out)?;
                    let rem_out = cached_out.sub(&prev_out_sum)?;
                    if !rem_out.is_negative() {
                        let rev_lim = Self::limit_step_out(
                            ofr_in,
                            ofr_out,
                            tip_q,
                            ofr_in_rate,
                            ofr_out_rate,
                            rem_out,
                        )?;
                        if rev_lim.2 == remaining_in {
                            res_adj_in = in_amt;
                            res_adj_out = cached_out;
                            saved_ins_adj = vec![res_adj_in];
                            saved_outs_adj = vec![res_adj_out];
                            adj_in = rev_lim.0;
                            adj_out = rev_lim.1;
                            adj_owner_gives = rev_lim.4;
                        }
                    }
                }

                saved_ins = saved_ins_adj;
                saved_outs = saved_outs_adj;
                total_in = res_adj_in;
                total_out = res_adj_out;
                remaining_in = in_amt.sub(&total_in)?;

                let fully = step_copy.consume_offer(
                    sb,
                    offer_sle,
                    offer_key,
                    adj_in,
                    adj_out,
                    adj_owner_gives,
                )?;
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
    Book(BookStep),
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
            _ => None,
        }
    }

    fn direct_step_accts(&self) -> (AccountId, AccountId) {
        match self {
            Self::Direct(d) => (d.src, d.dst),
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
            Self::Book(b) => b.quality_upper_bound(v, prev_dir),
            Self::XrpEndpoint(_) => Ok((Some(Quality::one()), DebtDirection::Issues)),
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
            Self::Book(b) => b.cache_in,
            Self::XrpEndpoint(x) => x.cache.and_then(|d| STAmount::xrp(d).ok()),
        }
    }

    fn cached_out(&self) -> Option<STAmount> {
        match self {
            Self::Direct(d) => d.cache.as_ref().map(|c| c.out_amt),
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
            Issue::Mpt { .. } => AccountId::ZERO,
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
}

impl NormElem {
    fn is_account(&self) -> bool {
        self.account.is_some()
    }
    fn has_currency(&self) -> bool {
        self.currency.is_some()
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
    strand_src: AccountId,
    strand_dst: AccountId,
    owner_pays_transfer_fee: bool,
    offer_crossing: OfferCrossing,
    default_path: bool,
    quality_threshold: Option<Quality>,
    domain: Option<Hash256>,
    seen_direct: &[BTreeSet<Issue>; 2],
    seen_book_outs: &mut BTreeSet<Issue>,
    book_in: Issue,
    book_out: Issue,
) -> Result<Result<Step, TER>, TxEngineError> {
    if book_in == book_out {
        return Ok(Err(TER::TemBadPath));
    }
    if !seen_book_outs.insert(book_out) || seen_direct[0].contains(&book_out) {
        return Ok(Err(TER::TemBadPathLoop));
    }
    if seen_direct[1].contains(&book_out) {
        return Ok(Err(TER::TemBadPathLoop));
    }

    for iss in [&book_in, &book_out] {
        if let Issue::Iou { issuer, .. } = iss {
            if read_account(view, issuer)?.is_none() {
                return Ok(Err(TER::TecNoIssuer));
            }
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

    Ok(Ok(Step::Book(BookStep {
        book_in,
        book_out,
        domain,
        strand_src,
        strand_dst,
        owner_pays_transfer_fee,
        offer_crossing,
        default_path,
        quality_threshold,
        inactive: false,
        offers_used: 0,
        cache_in: None,
        cache_out: None,
    })))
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
    domain: Option<Hash256>,
) -> Result<Result<Vec<Step>, TER>, TxEngineError> {
    if src.is_zero()
        || dst.is_zero()
        || src == AccountId::NO_ACCOUNT
        || dst == AccountId::NO_ACCOUNT
        || deliver.issuer_or_zero() == AccountId::NO_ACCOUNT
        || send_max_issue.is_some_and(|i| i.issuer_or_zero() == AccountId::NO_ACCOUNT)
    {
        return Ok(Err(TER::TemBadPath));
    }

    for pe in path {
        let t = pe.node_type();
        if t == 0 || pe.mpt_id.is_some() {
            return Ok(Err(TER::TemBadPath));
        }
        let has_account = pe.account.is_some();
        let has_issuer = pe.issuer.is_some();
        let has_currency = pe.currency.is_some();
        if has_account && (has_issuer || has_currency) {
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
    }

    let mut cur_issue = match send_max_issue.unwrap_or(deliver) {
        Issue::Xrp => Issue::Xrp,
        Issue::Iou { currency, .. } => Issue::iou(currency, src)?,
        Issue::Mpt { .. } => return Ok(Err(TER::TemBadPath)),
    };

    let mut norm: Vec<NormElem> = Vec::with_capacity(4 + path.len());
    norm.push(NormElem {
        account: Some(src),
        currency: Some(cur_issue.currency_or_xrp()),
        issuer: Some(cur_issue.issuer_or_zero()),
    });

    if let Some(sm) = send_max_issue {
        if sm.issuer_or_zero() != src
            && (path.is_empty() || path[0].account != Some(sm.issuer_or_zero()))
        {
            norm.push(NormElem {
                account: Some(sm.issuer_or_zero()),
                currency: None,
                issuer: None,
            });
        }
    }

    for pe in path {
        norm.push(NormElem {
            account: pe.account,
            currency: pe.currency,
            issuer: pe.issuer,
        });
    }

    let last_asset_cur = norm
        .iter()
        .rev()
        .find(|e| e.has_currency())
        .and_then(|e| e.currency)
        .unwrap_or(Currency::XRP);
    let last_asset_iss = norm
        .iter()
        .rev()
        .find(|e| e.has_currency())
        .and_then(|e| e.issuer)
        .unwrap_or(AccountId::ZERO);

    if last_asset_cur != deliver.currency_or_xrp()
        || (offer_crossing != OfferCrossing::No && last_asset_iss != deliver.issuer_or_zero())
    {
        norm.push(NormElem {
            account: None,
            currency: Some(deliver.currency_or_xrp()),
            issuer: Some(deliver.issuer_or_zero()),
        });
    }

    let deliver_iss = deliver.issuer_or_zero();
    if !(norm.last().is_some_and(|e| e.account == Some(deliver_iss)) || dst == deliver_iss) {
        norm.push(NormElem {
            account: Some(deliver_iss),
            currency: None,
            issuer: None,
        });
    }

    if !norm.last().is_some_and(|e| e.account == Some(dst)) {
        norm.push(NormElem {
            account: Some(dst),
            currency: None,
            issuer: None,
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
                } else {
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
        } else {
            let out_cur = next.currency.unwrap_or_else(|| cur_issue.currency_or_xrp());
            let out_iss = next.issuer.unwrap_or_else(|| cur_issue.issuer_or_zero());
            if matches!(cur_issue, Issue::Xrp) && out_cur.is_xrp() {
                return Ok(Err(TER::TemBadPath));
            }
            let out_issue = if out_cur.is_xrp() {
                Issue::Xrp
            } else {
                Issue::Iou {
                    currency: out_cur,
                    issuer: out_iss,
                }
            };
            make_book_step(
                view,
                result.last(),
                src,
                dst,
                owner_pays_transfer_fee,
                offer_crossing,
                is_default_path,
                limit_quality,
                domain,
                &seen_direct,
                &mut seen_book_outs,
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
        Issue::Mpt { .. } => return Ok(Err(TER::TemBadPath)),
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
    if cur_acc != dst
        || chk_issue.currency_or_xrp() != deliver.currency_or_xrp()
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

        let mut iter_rm: Vec<Hash256> = Vec::new();
        let mut best_commit = None;

        for pos in 0..cur_indices.len() {
            let idx = cur_indices[pos];
            let strand = &strands[idx];
            if offer_crossing != OfferCrossing::No {
                if let Some(lq) = limit_quality {
                    let sq = strand_quality_upper_bound(&work_sb, strand)?;
                    if sq.is_none_or(|q| !q.is_at_least(lq)) {
                        continue;
                    }
                }
            }

            let res = execute_strand(&work_sb, strand, remaining_in, remaining_out)?;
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
                if !q.is_at_least(lq) {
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
            let Ok(sum_out) = sum_amounts(saved_outs.clone(), zero_out) else {
                return Ok(FlowOutput {
                    ter: TER::TecPathDry,
                    actual_in: zero_in,
                    actual_out: zero_out,
                    removable_offers: ofrs_to_rm_on_fail,
                });
            };
            remaining_out = deliver.sub(&sum_out)?;
            if let Some(sm) = send_max {
                let Ok(sum_in) = sum_amounts(saved_ins.clone(), zero_in) else {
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

    let Ok(actual_out) = sum_amounts(saved_outs, zero_out) else {
        return Ok(FlowOutput {
            ter: TER::TecPathDry,
            actual_in: zero_in,
            actual_out: zero_out,
            removable_offers: ofrs_to_rm_on_fail,
        });
    };
    let Ok(actual_in) = sum_amounts(saved_ins, zero_in) else {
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

        // fix_reduced_v2 = false -> round_up = true -> 1 / 0.3 = 3.333 -> rounds UP to 4 drops.
        let legacy = BookStep::limit_step_in(
            ofr_in,
            ofr_out,
            tip_q,
            QUALITY_ONE,
            QUALITY_ONE,
            limit,
            false,
        )
        .unwrap();
        // fix_reduced_v2 = true -> round_up = false -> 1 / 0.3 = 3.333 -> rounds DOWN to 3 drops.
        let fixed = BookStep::limit_step_in(
            ofr_in,
            ofr_out,
            tip_q,
            QUALITY_ONE,
            QUALITY_ONE,
            limit,
            true,
        )
        .unwrap();

        assert_eq!(legacy.1, STAmount::xrp(4).unwrap());
        assert_eq!(fixed.1, STAmount::xrp(3).unwrap());
    }
}
