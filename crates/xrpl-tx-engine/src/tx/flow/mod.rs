//! XRPL payment and DEX book-crossing flow engine (`Flow`, `PaySteps`, `BookStep`,
//! `DirectStep`, `XRPEndpointStep`, `OfferStream`, `BookTip`).
//!
//! Matches `rippled`'s `Flow.cpp`, `PaySteps.cpp`, `StrandFlow.h`, `BookStep.cpp`,
//! `DirectStep.cpp`, `XRPEndpointStep.cpp`, `OfferStream.cpp`, `BookTip.cpp`,
//! `Quality.cpp`, and `PermissionedDEXHelpers.cpp`.

mod book;
mod direct;
mod endpoint;
mod strand;

use book::{AmmContext, BookStep, QualityFunction};
use direct::DirectStep;
use endpoint::{MptEndpointStep, XrpEndpointStep};
use strand::to_strands;

use xrpl_codec::{sf, Currency, Issue, LedgerEntryType, PathSet, RoundingMode, STAmount, STObject};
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
    account_funds, is_mpt_frozen, is_pseudo_account, mul_ratio, offer_delete, read_account,
    FreezeHandling, QUALITY_ONE,
};

#[inline]
fn multiply_rate(amount: &STAmount, rate: u32, round_up: bool) -> Result<STAmount, TxEngineError> {
    if rate == 0 || rate == QUALITY_ONE || amount.is_zero() {
        return Ok(*amount);
    }
    mul_ratio(amount, rate, QUALITY_ONE, round_up)
}

#[inline]
fn divide_rate(amount: &STAmount, rate: u32, round_up: bool) -> Result<STAmount, TxEngineError> {
    if rate == 0 || rate == QUALITY_ONE || amount.is_zero() {
        return Ok(*amount);
    }
    mul_ratio(amount, QUALITY_ONE, rate, round_up)
}
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::tx::amm_math::Number;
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
        let mut exponent = self.0 >> 56;
        let mut mantissa = self.0 & 0x00ff_ffff_ffff_ffff;
        let m = K_TICK_MOD[idx];
        mantissa = mantissa.saturating_add(m - 1);
        mantissa -= mantissa % m;
        if mantissa >= 10_000_000_000_000_000 {
            mantissa /= 10;
            exponent += 1;
        }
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
    if !crate::tx::amm::check_amm_lpt_auth(view, issuer, account)?.is_tes_success() {
        return Ok(false);
    }
    if !issuer_sle.is_flag(LSF_REQUIRE_AUTH) {
        return Ok(true);
    }
    let Some(line) = view.read(&Keylet::ripple_state(account, issuer, currency))? else {
        return Ok(false);
    };
    if line.is_flag(if account > issuer {
        LSF_LOW_AUTH
    } else {
        LSF_HIGH_AUTH
    }) {
        return Ok(true);
    }
    if view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0)
        && read_account(view, account)?.is_some_and(|sle| is_pseudo_account(&sle))
    {
        return Ok(true);
    }
    Ok(false)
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

    fn fatal_ter(&self) -> Option<TER> {
        match self {
            Self::Book(b) => b.fatal_ter,
            _ => None,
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
    fatal_ter: Option<TER>,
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
            fatal_ter: None,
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
            if let Some(ter) = steps[i].fatal_ter() {
                let used = steps.iter().map(Step::offers_used).sum();
                return Ok(StrandExecResult {
                    success: false,
                    fatal_ter: Some(ter),
                    in_amt: zero_in,
                    out_amt: zero_out,
                    sandbox: None,
                    ofrs_to_rm,
                    ofrs_used: used,
                    inactive: false,
                });
            }
            if r.1.is_zero() || r.1.is_negative() {
                let used = steps.iter().map(Step::offers_used).sum();
                let inactive = steps.iter().any(Step::inactive);
                return Ok(StrandExecResult {
                    success: false,
                    fatal_ter: None,
                    in_amt: zero_in,
                    out_amt: zero_out,
                    sandbox: None,
                    ofrs_to_rm,
                    ofrs_used: used,
                    inactive,
                });
            }

            if i == 0 && max_in.is_some_and(|m| m < r.0) {
                let m = max_in.expect("checked");
                sb = PaymentSandbox::new(base_view);
                limiting_step = i;
                let fwd_r = step_fwd(&mut steps, i, &mut sb, &af_view, &mut ofrs_to_rm, m)?;
                if let Some(ter) = steps[i].fatal_ter() {
                    let used = steps.iter().map(Step::offers_used).sum();
                    return Ok(StrandExecResult {
                        success: false,
                        fatal_ter: Some(ter),
                        in_amt: zero_in,
                        out_amt: zero_out,
                        sandbox: None,
                        ofrs_to_rm,
                        ofrs_used: used,
                        inactive: false,
                    });
                }
                limit_step_out = fwd_r.1;
                if fwd_r.1.is_zero() || fwd_r.1.is_negative() || fwd_r.0 != m {
                    let used = steps.iter().map(Step::offers_used).sum();
                    let inactive = steps.iter().any(Step::inactive);
                    return Ok(StrandExecResult {
                        success: false,
                        fatal_ter: None,
                        in_amt: zero_in,
                        out_amt: zero_out,
                        sandbox: None,
                        ofrs_to_rm,
                        ofrs_used: used,
                        inactive,
                    });
                }
                step_out = fwd_r.0;
            } else if r.1 != step_out {
                sb = PaymentSandbox::new(base_view);
                af_view = PaymentSandbox::new(base_view);
                limiting_step = i;
                step_out = r.1;
                let re_r = step_rev(&mut steps, i, &mut sb, &af_view, &mut ofrs_to_rm, step_out)?;
                if let Some(ter) = steps[i].fatal_ter() {
                    let used = steps.iter().map(Step::offers_used).sum();
                    return Ok(StrandExecResult {
                        success: false,
                        fatal_ter: Some(ter),
                        in_amt: zero_in,
                        out_amt: zero_out,
                        sandbox: None,
                        ofrs_to_rm,
                        ofrs_used: used,
                        inactive: false,
                    });
                }
                limit_step_out = re_r.1;
                if re_r.1.is_zero() || re_r.1.is_negative() || re_r.1 != step_out {
                    let used = steps.iter().map(Step::offers_used).sum();
                    let inactive = steps.iter().any(Step::inactive);
                    return Ok(StrandExecResult {
                        success: false,
                        fatal_ter: None,
                        in_amt: zero_in,
                        out_amt: zero_out,
                        sandbox: None,
                        ofrs_to_rm,
                        ofrs_used: used,
                        inactive,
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
            if let Some(ter) = steps[i].fatal_ter() {
                let used = steps.iter().map(Step::offers_used).sum();
                return Ok(StrandExecResult {
                    success: false,
                    fatal_ter: Some(ter),
                    in_amt: zero_in,
                    out_amt: zero_out,
                    sandbox: None,
                    ofrs_to_rm,
                    ofrs_used: used,
                    inactive: false,
                });
            }
            if r.1.is_zero() || r.1.is_negative() || r.0 != step_in {
                let used = steps.iter().map(Step::offers_used).sum();
                let inactive = steps.iter().any(Step::inactive);
                return Ok(StrandExecResult {
                    success: false,
                    fatal_ter: None,
                    in_amt: zero_in,
                    out_amt: zero_out,
                    sandbox: None,
                    ofrs_to_rm,
                    ofrs_used: used,
                    inactive,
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
        fatal_ter: None,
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

/// Matches `rippled`'s `StrandFlow.h::isRemovalCausedByPriorPasses` (`fixCleanup3_5_0`).
fn is_removal_caused_by_prior_passes(
    base_view: &dyn ApplyView,
    view: &dyn ApplyView,
    offer_key: Hash256,
) -> Result<bool, TxEngineError> {
    if !view.rules().enabled(&feature_ids::FIX_CLEANUP3_5_0) {
        return Ok(false);
    }
    let Some(offer_sle) = base_view.read(&Keylet::offer_by_key(offer_key))? else {
        return Ok(false);
    };
    if let Some(exp) = offer_sle.get_u32(&sf::EXPIRATION) {
        if exp <= base_view.parent_close_time() {
            return Ok(false);
        }
    }
    let (Some(owner), Some(taker_gets)) = (
        offer_sle.get_account(&sf::ACCOUNT),
        offer_sle.get_amount(&sf::TAKER_GETS),
    ) else {
        return Ok(false);
    };
    let base_funds = account_funds(base_view, &owner, &taker_gets, FreezeHandling::ZeroIfFrozen)?;
    let cur_funds = account_funds(view, &owner, &taker_gets, FreezeHandling::ZeroIfFrozen)?;
    if base_funds != cur_funds {
        return Ok(true);
    }

    let lp_token_authorized = |v: &dyn ReadView, amt: &STAmount| -> Result<bool, TxEngineError> {
        match amt.issue() {
            Issue::Iou { issuer, .. } => {
                Ok(crate::tx::amm::check_amm_lpt_auth(v, &issuer, &owner)?.is_tes_success())
            }
            Issue::Xrp | Issue::Mpt { .. } => Ok(true),
        }
    };
    let lost_auth = |amt: &STAmount| -> Result<bool, TxEngineError> {
        Ok(lp_token_authorized(base_view, amt)? && !lp_token_authorized(view, amt)?)
    };
    if lost_auth(&taker_gets)? {
        return Ok(true);
    }
    if let Some(taker_pays) = offer_sle.get_amount(&sf::TAKER_PAYS) {
        if lost_auth(&taker_pays)? {
            return Ok(true);
        }
    }
    Ok(false)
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
        let fix_350 = work_sb.rules().enabled(&feature_ids::FIX_CLEANUP3_5_0);
        let budget_left = offers_considered < K_MAX_OFFERS_TO_CONSIDER;
        let mut retried = false;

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
            if let Some(ter) = res.fatal_ter {
                drop(work_sb);
                return Ok(FlowOutput {
                    ter,
                    actual_in: zero_in,
                    actual_out: zero_out,
                    removable_offers: Vec::new(),
                });
            }
            let had_ofrs_to_rm = !res.ofrs_to_rm.is_empty();
            for k in res.ofrs_to_rm {
                if !iter_rm.contains(&k) {
                    iter_rm.push(k);
                }
            }
            offers_considered = offers_considered.saturating_add(res.ofrs_used);

            if !res.success || res.out_amt.is_zero() {
                if amm_ctx.multi_path() && budget_left && !res.inactive && had_ofrs_to_rm && fix_350
                {
                    next_indices.extend_from_slice(&cur_indices[pos..]);
                    retried = true;
                    break;
                }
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

        let should_break =
            !retried && (best_commit.is_none() || offers_considered >= K_MAX_OFFERS_TO_CONSIDER);
        let check_funds = !saved_outs.is_empty() && fix_350;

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
            let Ok(rem_out) = deliver.sub(&sum_out) else {
                return Ok(FlowOutput {
                    ter: TER::TecPathDry,
                    actual_in: zero_in,
                    actual_out: zero_out,
                    removable_offers: ofrs_to_rm_on_fail,
                });
            };
            remaining_out = rem_out;
            if let Some(sm) = send_max {
                let Ok(sum_in) = sum_amounts(&saved_ins, zero_in) else {
                    return Ok(FlowOutput {
                        ter: TER::TecPathDry,
                        actual_in: zero_in,
                        actual_out: zero_out,
                        removable_offers: ofrs_to_rm_on_fail,
                    });
                };
                let Ok(rem_in) = sm.sub(&sum_in) else {
                    return Ok(FlowOutput {
                        ter: TER::TecPathDry,
                        actual_in: zero_in,
                        actual_out: zero_out,
                        removable_offers: ofrs_to_rm_on_fail,
                    });
                };
                remaining_in = Some(rem_in);
            }
            commit.apply_to_parent(&mut work_sb)?;
            amm_ctx.update();
        }

        for k in iter_rm {
            let keep_on_fail =
                !check_funds || !is_removal_caused_by_prior_passes(base_sb, &work_sb, k)?;
            if keep_on_fail && !ofrs_to_rm_on_fail.contains(&k) {
                ofrs_to_rm_on_fail.push(k);
            }
            if let Some(sle) = work_sb.peek(&Keylet::offer_by_key(k))? {
                let ter = offer_delete(&mut work_sb, k, sle)?;
                if !ter.is_tes_success() {
                    drop(work_sb);
                    return Ok(FlowOutput {
                        ter,
                        actual_in: zero_in,
                        actual_out: zero_out,
                        removable_offers: Vec::new(),
                    });
                }
            }
        }

        if should_break {
            break;
        }
    }

    // Match `rippled` (`StrandFlow.h`): empty `saved_outs` / `saved_ins` sum to zero
    // rather than short-circuiting to `tecPATH_DRY`. A non-partial payment (or
    // FillOrKill offer) that delivers zero returns `tecPATH_PARTIAL`, while a
    // `tfPartialPayment` that delivers zero returns `tecPATH_DRY`.
    let Ok(raw_actual_out) = sum_amounts(&saved_outs, zero_out) else {
        return Ok(FlowOutput {
            ter: TER::TecPathDry,
            actual_in: zero_in,
            actual_out: zero_out,
            removable_offers: ofrs_to_rm_on_fail,
        });
    };
    let actual_out = match (raw_actual_out, deliver) {
        (
            STAmount::Iou {
                value, currency, ..
            },
            STAmount::Iou { issuer, .. },
        ) => STAmount::Iou {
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

    let fill_or_kill_enabled = base_sb.rules().enabled(&feature_ids::FIX_FILL_OR_KILL);

    if actual_out != deliver {
        if actual_out > deliver {
            return Ok(FlowOutput {
                ter: TER::TefException,
                actual_in: zero_in,
                actual_out: zero_out,
                removable_offers: ofrs_to_rm_on_fail,
            });
        }
        if !partial_payment {
            if offer_crossing == OfferCrossing::No
                || (fill_or_kill_enabled && offer_crossing != OfferCrossing::Sell)
            {
                return Ok(FlowOutput {
                    ter: TER::TecPathPartial,
                    actual_in,
                    actual_out,
                    removable_offers: ofrs_to_rm_on_fail,
                });
            }
        } else if actual_out.is_zero() {
            return Ok(FlowOutput {
                ter: TER::TecPathDry,
                actual_in,
                actual_out,
                removable_offers: ofrs_to_rm_on_fail,
            });
        }
    }

    if offer_crossing != OfferCrossing::No
        && !partial_payment
        && (!fill_or_kill_enabled || offer_crossing == OfferCrossing::Sell)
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
    use super::book::ActiveOffer;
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

    #[test]
    fn check_require_auth_iou_exempts_pseudo_account_under_fix_cleanup_3_4_0() {
        use crate::amendments::Rules;
        use crate::fees::FeeSettings;
        use crate::helpers::create_account_root;
        use crate::view::OpenView;

        let issuer = AccountId([0x10; 20]);
        let pseudo = AccountId([0x20; 20]);
        let normal = AccountId([0x30; 20]);
        let vol = Currency::from_iso("VOL").unwrap();
        let issue = Issue::iou(vol, issuer).unwrap();

        let build_view = |enable_fix340: bool| {
            let mut rules = Rules::empty();
            if enable_fix340 {
                rules.enable(feature_ids::FIX_CLEANUP3_4_0);
            }
            let mut view = OpenView::genesis(rules, FeeSettings::default(), false);

            let mut iss_sle = create_account_root(issuer, 10_000_000, 1).unwrap();
            iss_sle.set_u32(sf::FLAGS, LSF_REQUIRE_AUTH).unwrap();
            view.raw_insert(Keylet::account(&issuer).key, &iss_sle)
                .unwrap();

            let mut pseudo_sle = create_account_root(pseudo, 0, 0).unwrap();
            pseudo_sle.set_h256(sf::AMMID, Hash256([0xAA; 32])).unwrap();
            view.raw_insert(Keylet::account(&pseudo).key, &pseudo_sle)
                .unwrap();

            let normal_sle = create_account_root(normal, 10_000_000, 1).unwrap();
            view.raw_insert(Keylet::account(&normal).key, &normal_sle)
                .unwrap();

            for acct in [pseudo, normal] {
                let mut rs = STObject::new();
                rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
                    .unwrap();
                rs.set_u32(sf::FLAGS, 0).unwrap();
                view.raw_insert(Keylet::ripple_state(&acct, &issuer, &vol).key, &rs)
                    .unwrap();
            }
            view
        };

        // Pre-fixCleanup3_4_0: neither pseudo-account nor normal account is authorized without the flag.
        let view_pre = build_view(false);
        assert!(!check_require_auth_iou(&view_pre, &issue, &pseudo).unwrap());
        assert!(!check_require_auth_iou(&view_pre, &issue, &normal).unwrap());

        // Post-fixCleanup3_4_0: pseudo-account is implicitly authorized when a trustline exists;
        // normal account still requires the issuer's auth flag.
        let view_post = build_view(true);
        assert!(check_require_auth_iou(&view_post, &issue, &pseudo).unwrap());
        assert!(!check_require_auth_iou(&view_post, &issue, &normal).unwrap());
    }

    #[test]
    fn dry_book_returns_tec_path_partial_unless_partial_payment() {
        use crate::amendments::Rules;
        use crate::fees::FeeSettings;
        use crate::flags::ApplyFlags;
        use crate::helpers::create_account_root;
        use crate::view::{OpenView, Sandbox};

        let src = AccountId([0x01; 20]);
        let dst = AccountId([0x02; 20]);
        let issuer = AccountId([0x03; 20]);
        let usd = Currency::from_iso("USD").unwrap();

        let mut view = OpenView::genesis(Rules::empty(), FeeSettings::default(), false);
        for acct in [src, dst, issuer] {
            let sle = create_account_root(acct, 10_000_000, 1).unwrap();
            view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
        }
        // Trustline between dst (low) and issuer (high) with limit 1000 USD, empty XRP/USD book.
        let mut rs = STObject::new();
        rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        rs.set_u32(sf::FLAGS, 0).unwrap();
        rs.set_amount(
            sf::BALANCE,
            STAmount::iou(0, 0, usd, AccountId::NO_ACCOUNT).unwrap(),
        )
        .unwrap();
        rs.set_amount(sf::LOW_LIMIT, STAmount::iou(1000, 0, usd, dst).unwrap())
            .unwrap();
        rs.set_amount(sf::HIGH_LIMIT, STAmount::iou(0, 0, usd, issuer).unwrap())
            .unwrap();
        view.raw_insert(Keylet::ripple_state(&dst, &issuer, &usd).key, &rs)
            .unwrap();

        let deliver = STAmount::iou(100, 0, usd, issuer).unwrap();
        let send_max = STAmount::xrp(1_310_000).unwrap();

        // Non-partial payment against an empty book -> tecPATH_PARTIAL (mainnet#108815962/tx032).
        let base_full = Sandbox::new(&view, ApplyFlags::NONE);
        let mut sb_full = PaymentSandbox::new(&base_full);
        let out_full = flow(
            &mut sb_full,
            deliver,
            src,
            dst,
            None,
            true,
            false,
            false,
            OfferCrossing::No,
            None,
            Some(send_max),
            None,
        )
        .unwrap();
        assert_eq!(out_full.ter, TER::TecPathPartial);

        // Partial payment against an empty book -> tecPATH_DRY.
        let base_partial = Sandbox::new(&view, ApplyFlags::NONE);
        let mut sb_partial = PaymentSandbox::new(&base_partial);
        let out_partial = flow(
            &mut sb_partial,
            deliver,
            src,
            dst,
            None,
            true,
            true,
            false,
            OfferCrossing::No,
            None,
            Some(send_max),
            None,
        )
        .unwrap();
        assert_eq!(out_partial.ter, TER::TecPathDry);
    }

    #[test]
    fn fix_cleanup_3_5_0_blocks_nonzero_unauth_payment_and_unauth_amm_lpt() {
        use crate::amendments::Rules;
        use crate::fees::FeeSettings;
        use crate::flags::ApplyFlags;
        use crate::helpers::create_account_root;
        use crate::view::{OpenView, Sandbox};

        let issuer = AccountId([0x10; 20]);
        let dst = AccountId([0x20; 20]);
        let amm_acct = AccountId([0x30; 20]);
        let usd = Currency::from_iso("USD").unwrap();
        let lpt_cur = Currency([0x03; 20]);
        let amm_id = Hash256([0xBB; 32]);

        let build_view = |enable_350: bool| -> OpenView {
            let mut rules = Rules::empty();
            if enable_350 {
                rules.enable(feature_ids::FIX_CLEANUP3_5_0);
            }
            let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
            let mut iss_sle = create_account_root(issuer, 100_000_000, 1).unwrap();
            iss_sle.set_u32(sf::FLAGS, LSF_REQUIRE_AUTH).unwrap();
            view.raw_insert(Keylet::account(&issuer).key, &iss_sle)
                .unwrap();

            let dst_sle = create_account_root(dst, 100_000_000, 1).unwrap();
            view.raw_insert(Keylet::account(&dst).key, &dst_sle)
                .unwrap();

            // Unauthorized trustline between issuer (low) and dst (high) with existing non-zero balance
            // (dst already holds 5 USD -> balance stored as -5 from low/issuer perspective)
            let mut line = STObject::new();
            line.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
                .unwrap();
            line.set_amount(sf::LOW_LIMIT, STAmount::iou(0, 0, usd, issuer).unwrap())
                .unwrap();
            line.set_amount(sf::HIGH_LIMIT, STAmount::iou(1000, 0, usd, dst).unwrap())
                .unwrap();
            line.set_amount(
                sf::BALANCE,
                STAmount::iou(-5, 0, usd, AccountId::NO_ACCOUNT).unwrap(),
            )
            .unwrap();
            line.set_u32(sf::FLAGS, 0).unwrap(); // NOT authorized!
            view.raw_insert(Keylet::ripple_state(&issuer, &dst, &usd).key, &line)
                .unwrap();

            // AMM pseudo-account + AMM entry for (XRP, USD/issuer)
            let mut amm_root = create_account_root(amm_acct, 100_000_000, 1).unwrap();
            amm_root.set_h256(sf::AMMID, amm_id).unwrap();
            view.raw_insert(Keylet::account(&amm_acct).key, &amm_root)
                .unwrap();

            let mut amm_sle = STObject::new();
            amm_sle
                .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Amm.as_u16())
                .unwrap();
            amm_sle.set_account(sf::ACCOUNT, amm_acct).unwrap();
            amm_sle.set_issue(sf::ASSET, Issue::Xrp).unwrap();
            amm_sle
                .set_issue(sf::ASSET2, Issue::iou(usd, issuer).unwrap())
                .unwrap();
            view.raw_insert(amm_id, &amm_sle).unwrap();
            view
        };

        let deliver = STAmount::iou(10, 0, usd, issuer).unwrap();

        // 1) Pre-fixCleanup3_5_0: non-zero unauthorized line can still receive from issuer,
        //    and AMM LP token auth is not enforced.
        let v_old = build_view(false);
        let base_old = Sandbox::new(&v_old, ApplyFlags::NONE);
        let mut sb_old = PaymentSandbox::new(&base_old);
        let res_old = flow(
            &mut sb_old,
            deliver,
            issuer,
            dst,
            None,
            true,
            false,
            false,
            OfferCrossing::No,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(res_old.ter, TER::TesSuccess);
        assert!(
            check_require_auth_iou(&v_old, &Issue::iou(lpt_cur, amm_acct).unwrap(), &dst).unwrap()
        );

        // 2) Post-fixCleanup3_5_0: non-zero unauthorized line is blocked (TerNoAuth),
        //    AND AMM LP token acquisition for unauthorized dst is blocked!
        let v_new = build_view(true);
        let base_new = Sandbox::new(&v_new, ApplyFlags::NONE);
        let mut sb_new = PaymentSandbox::new(&base_new);
        let res_new = flow(
            &mut sb_new,
            deliver,
            issuer,
            dst,
            None,
            true,
            false,
            false,
            OfferCrossing::No,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(res_new.ter, TER::TerNoAuth);
        assert!(
            !check_require_auth_iou(&v_new, &Issue::iou(lpt_cur, amm_acct).unwrap(), &dst).unwrap()
        );
    }

    #[test]
    fn amm_swap_pre_vs_post_fix_amm_v1_1_rounding_parity() {
        use crate::tx::amm_math::{MantissaScale, NumberScaleGuard};

        let _guard = NumberScaleGuard::set_scale(MantissaScale::Small);
        let issuer = AccountId([0xAA; 20]);
        let usd = Currency::from_iso("USD").unwrap();

        // 1. Cross-currency Payment through AMM (`diff-fuzz-rippled#16/tx000/Payment/D93EAD909FEC`):
        //    pool_in = 76_500_000 drops, pool_out = 73.58322275268194 USD,
        //    asset_in = 50_000_000 drops, tfee = 500.
        let p_in = STAmount::xrp(76_500_000).unwrap();
        let p_out = STAmount::iou(7_358_322_275_268_194, -14, usd, issuer).unwrap();
        let a_in = STAmount::xrp(50_000_000).unwrap();

        let pre_out = book::swap_asset_in(&p_in, &p_out, &a_in, 500, false).unwrap();
        assert_eq!(pre_out.mantissa(), 2_899_616_104_511_625);
        assert_eq!(pre_out.exponent(), -14);
        assert_eq!(
            p_out.sub(&pre_out).unwrap().mantissa(),
            4_458_706_170_756_569
        );

        let post_out = book::swap_asset_in(&p_in, &p_out, &a_in, 500, true).unwrap();
        assert_eq!(post_out.mantissa(), 2_899_616_104_511_624);
        assert_eq!(post_out.exponent(), -14);

        // 2. OfferCreate crossing AMM (`diff-fuzz-rippled#88/tx005/OfferCreate/C4AB8774371A`):
        //    pool_in = 32.84500509228617 USD, pool_out = 249_101_657 drops,
        //    asset_out = 1 drop, tfee = 98.
        let p_in2 = STAmount::iou(3_284_500_509_228_617, -14, usd, issuer).unwrap();
        let p_out2 = STAmount::xrp(249_101_657).unwrap();
        let a_out2 = STAmount::xrp(1).unwrap();

        let pre_in = book::swap_asset_out(&p_in2, &p_out2, &a_out2, 98, false).unwrap();
        assert_eq!(
            p_in2.add(&pre_in).unwrap().mantissa(),
            3_284_500_522_426_933
        );

        let post_in = book::swap_asset_out(&p_in2, &p_out2, &a_out2, 98, true).unwrap();
        assert_eq!(
            p_in2.add(&post_in).unwrap().mantissa(),
            3_284_500_522_426_934
        );
    }

    #[test]
    fn fix_cleanup_3_5_0_reranks_strands_after_removing_unusable_book_tip() {
        use crate::amendments::Rules;
        use crate::directory::{book_dir_add, owner_dir_add};
        use crate::fees::FeeSettings;
        use crate::flags::ApplyFlags;
        use crate::helpers::create_account_root;
        use crate::view::{OpenView, Sandbox};

        let gw = AccountId([0x01; 20]);
        let taker = AccountId([0x02; 20]);
        let direct_maker = AccountId([0x03; 20]);
        let bridge_maker1 = AccountId([0x04; 20]);
        let bridge_maker2 = AccountId([0x05; 20]);
        let expired_maker = AccountId([0x06; 20]);
        let eur = Currency::from_iso("EUR").unwrap();
        let usd = Currency::from_iso("USD").unwrap();

        let add_line = |view: &mut OpenView, acct: AccountId, cur: Currency, bal: i128| {
            let (low, high, stored) = if gw < acct {
                (gw, acct, -bal)
            } else {
                (acct, gw, bal)
            };
            let mut line = STObject::new();
            line.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
                .unwrap();
            line.set_amount(
                sf::LOW_LIMIT,
                STAmount::iou(1_000_000, 0, cur, low).unwrap(),
            )
            .unwrap();
            line.set_amount(
                sf::HIGH_LIMIT,
                STAmount::iou(1_000_000, 0, cur, high).unwrap(),
            )
            .unwrap();
            line.set_amount(
                sf::BALANCE,
                STAmount::iou(stored, 0, cur, AccountId::NO_ACCOUNT).unwrap(),
            )
            .unwrap();
            line.set_u32(sf::FLAGS, 0).unwrap();
            view.raw_insert(Keylet::ripple_state(&low, &high, &cur).key, &line)
                .unwrap();
        };

        let add_offer = |sb: &mut Sandbox<'_>,
                         owner: AccountId,
                         seq: u32,
                         taker_pays: STAmount,
                         taker_gets: STAmount,
                         expiration: Option<u32>| {
            let offer_k = Keylet::offer(&owner, seq);
            let q = STAmount::get_rate(&taker_gets, &taker_pays);
            let book_base = Keylet::book(&taker_pays.issue(), &taker_gets.issue(), None);
            let book_dir = Keylet::quality(&book_base, q);
            let mut ofr = STObject::new();
            ofr.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())
                .unwrap();
            ofr.set_account(sf::ACCOUNT, owner).unwrap();
            ofr.set_u32(sf::SEQUENCE, seq).unwrap();
            ofr.set_amount(sf::TAKER_PAYS, taker_pays).unwrap();
            ofr.set_amount(sf::TAKER_GETS, taker_gets).unwrap();
            ofr.set_h256(sf::BOOK_DIRECTORY, book_dir.key).unwrap();
            ofr.set_u32(sf::FLAGS, 0).unwrap();
            if let Some(exp) = expiration {
                ofr.set_u32(sf::EXPIRATION, exp).unwrap();
            }
            let owner_page = owner_dir_add(sb, &owner, offer_k.key).unwrap().unwrap();
            let book_page = book_dir_add(
                sb,
                &book_dir,
                offer_k.key,
                &taker_pays.issue(),
                &taker_gets.issue(),
                q,
                None,
            )
            .unwrap()
            .unwrap();
            ofr.set_u64(sf::OWNER_NODE, owner_page).unwrap();
            ofr.set_u64(sf::BOOK_NODE, book_page).unwrap();
            sb.insert(offer_k.key, ofr).unwrap();
            let mut acct = sb.peek(&Keylet::account(&owner)).unwrap().unwrap();
            let oc = acct.get_u32(&sf::OWNER_COUNT).unwrap_or(0);
            acct.set_u32(sf::OWNER_COUNT, oc + 1).unwrap();
            sb.update(Keylet::account(&owner).key, acct).unwrap();
            offer_k.key
        };

        let run_case = |enable_350: bool| -> (STAmount, bool) {
            let mut rules = Rules::empty();
            if enable_350 {
                rules.enable(feature_ids::FIX_CLEANUP3_5_0);
            }
            let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
            for acct in [
                gw,
                taker,
                direct_maker,
                bridge_maker1,
                bridge_maker2,
                expired_maker,
            ] {
                let sle = create_account_root(acct, 500_000_000, 1).unwrap();
                view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
            }
            add_line(&mut view, taker, eur, 1000);
            add_line(&mut view, taker, usd, 0);
            add_line(&mut view, direct_maker, eur, 0);
            add_line(&mut view, direct_maker, usd, 1000);
            add_line(&mut view, bridge_maker1, eur, 0);
            add_line(&mut view, bridge_maker2, usd, 1000);
            add_line(&mut view, expired_maker, usd, 1000);

            let mut base = Sandbox::new(&view, ApplyFlags::NONE);
            // Direct EUR -> USD offer: 10 EUR for 10 USD (quality = 1.0 USD/EUR)
            let direct_k = add_offer(
                &mut base,
                direct_maker,
                1,
                STAmount::iou(10, 0, eur, gw).unwrap(),
                STAmount::iou(10, 0, usd, gw).unwrap(),
                None,
            );
            // Autobridge leg 1 (EUR -> XRP): 20 EUR for 20 XRP
            add_offer(
                &mut base,
                bridge_maker1,
                1,
                STAmount::iou(20, 0, eur, gw).unwrap(),
                STAmount::xrp(20_000_000).unwrap(),
                None,
            );
            // Autobridge leg 2 (XRP -> USD):
            //   - Expired tip offer: 10 XRP for 20 USD (appears 2.0 USD/EUR -> ranks #1!)
            add_offer(
                &mut base,
                expired_maker,
                1,
                STAmount::xrp(10_000_000).unwrap(),
                STAmount::iou(20, 0, usd, gw).unwrap(),
                Some(0),
            );
            //   - Funded deeper offer: 20 XRP for 10 USD (0.5 USD/EUR -> worse than direct 1.0!)
            add_offer(
                &mut base,
                bridge_maker2,
                1,
                STAmount::xrp(20_000_000).unwrap(),
                STAmount::iou(10, 0, usd, gw).unwrap(),
                None,
            );

            let bridge_paths = PathSet(vec![vec![xrpl_codec::PathStep {
                account: None,
                currency: Some(Currency::XRP),
                issuer: None,
                mpt_id: None,
            }]]);
            let mut sb = PaymentSandbox::new(&base);
            let res = flow(
                &mut sb,
                STAmount::iou(10, 0, usd, gw).unwrap(),
                taker,
                taker,
                Some(&bridge_paths),
                true,
                true,
                false,
                OfferCrossing::Sell,
                None,
                Some(STAmount::iou(25, 0, eur, gw).unwrap()),
                None,
            )
            .unwrap();
            assert_eq!(res.ter, TER::TesSuccess);
            let direct_still_exists = sb.exists(&Keylet::offer_by_key(direct_k)).unwrap();
            (res.actual_in, direct_still_exists)
        };

        // Pre-fixCleanup3_5_0: autobridged strand skips expired tip and fills at worse offer (20 EUR for 10 USD),
        // leaving the better direct offer untouched.
        let (in_old, direct_exists_old) = run_case(false);
        assert_eq!(in_old, STAmount::iou(20, 0, eur, gw).unwrap());
        assert!(direct_exists_old);

        // Post-fixCleanup3_5_0: expired tip is removed without filling at worse directory; strands re-rank,
        // so direct offer fills at 10 EUR for 10 USD!
        let (in_new, direct_exists_new) = run_case(true);
        assert_eq!(in_new, STAmount::iou(10, 0, eur, gw).unwrap());
        assert!(!direct_exists_new);
    }
}
