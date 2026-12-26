//! High-precision decimal [`Number`] arithmetic, cryptographic AMM derivations,
//! and XLS-30 AMM pool/deposit/withdraw/auction formulas (`rippled::Number`,
//! `AMMCore`, `AMMHelpers`, `AccountRootHelpers`).

use core::cmp::Ordering;
use core::ops::{Add, Div, Mul, Neg, Sub};

use xrpl_codec::amount::{
    canonicalize_iou, MAX_IOU_EXP, MAX_IOU_MANTISSA, MIN_IOU_EXP, MIN_IOU_MANTISSA,
};
use xrpl_codec::{Currency, Issue, RoundingMode, STAmount, K_MAX_MP_TOKEN_AMOUNT, K_MAX_NATIVE_N};
use xrpl_crypto::{sha512_half_chunks, AccountId, Hash256};

use crate::amendments::{feature_ids, Rules};
use crate::error::TxEngineError;
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::view::ReadView;

// ---------------------------------------------------------------------------
// Cryptographic Primitives & AMM Identifiers
// ---------------------------------------------------------------------------

pub use xrpl_crypto::{ripemd160, ripesha, sha256};

/// Compares two `Issue` assets using `rippled`'s `Asset` total order (`MPTIssue < Issue`).
#[must_use]
pub fn asset_cmp(a: &Issue, b: &Issue) -> Ordering {
    match (a, b) {
        (Issue::Mpt { mpt_id: ma }, Issue::Mpt { mpt_id: mb }) => ma.cmp(mb),
        (Issue::Mpt { .. }, _) => Ordering::Less,
        (_, Issue::Mpt { .. }) => Ordering::Greater,
        (Issue::Xrp, Issue::Xrp) => Ordering::Equal,
        (Issue::Xrp, Issue::Iou { currency, issuer }) => {
            (Currency::XRP, AccountId::ZERO).cmp(&(*currency, *issuer))
        }
        (Issue::Iou { currency, issuer }, Issue::Xrp) => {
            (*currency, *issuer).cmp(&(Currency::XRP, AccountId::ZERO))
        }
        (
            Issue::Iou {
                currency: ca,
                issuer: ia,
            },
            Issue::Iou {
                currency: cb,
                issuer: ib,
            },
        ) => (ca, ia).cmp(&(cb, ib)),
    }
}

/// Computes the deterministic LP token currency code (`0x03 || sha512Half(min, max)[0..19]`),
/// matching `rippled::ammLPTCurrency` (`AMMCore.cpp:28-49`).
#[must_use]
pub fn lp_token_currency(asset1: &Issue, asset2: &Issue) -> Currency {
    let (min_a, max_a) = if asset_cmp(asset1, asset2) == Ordering::Greater {
        (asset2, asset1)
    } else {
        (asset1, asset2)
    };
    fn issue_bytes(issue: &Issue) -> &[u8] {
        match issue {
            Issue::Xrp => Currency::XRP.as_bytes(),
            Issue::Iou { currency, .. } => currency.as_bytes(),
            Issue::Mpt { mpt_id } => mpt_id.as_slice(),
        }
    }
    let hash = sha512_half_chunks(&[issue_bytes(min_a), issue_bytes(max_a)]);
    let mut bytes = [0u8; 20];
    bytes[0] = 0x03;
    bytes[1..20].copy_from_slice(&hash[..19]);
    Currency::from_bytes(bytes)
}

/// Returns the AMM LP token [`Issue`] for `(asset1, asset2)` issued by `amm_account`.
#[must_use]
pub fn lp_token_issue(asset1: &Issue, asset2: &Issue, amm_account: AccountId) -> Issue {
    Issue::Iou {
        currency: lp_token_currency(asset1, asset2),
        issuer: amm_account,
    }
}

/// Derives an unused pseudo-account [`AccountId`] for `pseudo_owner_key` (`AccountRootHelpers.cpp:500-514`).
///
/// Iterates `i = 0..256`: `RipeshaHasher(sha512Half(i_u16_be, parent_hash, pseudo_owner_key))`
/// and returns the first address that does not yet exist in `view`. Returns `Ok(None)` if all 256 collide.
pub fn pseudo_account_address(
    view: &dyn ReadView,
    pseudo_owner_key: &Hash256,
) -> Result<Option<AccountId>, TxEngineError> {
    const MAX_ACCOUNT_ATTEMPTS: u16 = 256;
    let parent_hash = view.parent_hash();
    for i in 0..MAX_ACCOUNT_ATTEMPTS {
        let i_be = i.to_be_bytes();
        let hash = sha512_half_chunks(&[&i_be, &parent_hash.0, &pseudo_owner_key.0]);
        let acct = AccountId(ripesha(&hash));
        if view.read(&Keylet::account(&acct))?.is_none() {
            return Ok(Some(acct));
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// High-Precision Decimal `Number` (`rippled::Number`)
// ---------------------------------------------------------------------------

/// Minimum exponent supported by [`Number`].
pub const NUMBER_MIN_EXP: i32 = -32768;
/// Maximum exponent supported by [`Number`].
pub const NUMBER_MAX_EXP: i32 = 32768;
/// Minimum normalized positive mantissa (`10^18`), matching `Number::Large` in `rippled`.
pub const NUMBER_MIN_MANTISSA: i64 = 1_000_000_000_000_000_000;
/// Maximum normalized positive mantissa (`i64::MAX`), matching `Number::Large` in `rippled`.
pub const NUMBER_MAX_MANTISSA: i64 = i64::MAX;

/// High-precision base-10 floating point number (`mantissa * 10^exponent`), matching
/// `rippled::Number` with 18–19 significant digits (`[10^18, i64::MAX]`).
#[derive(Debug, Clone, Copy)]
pub struct Number {
    mantissa: i64,
    exponent: i32,
}

impl Default for Number {
    fn default() -> Self {
        Self::ZERO
    }
}

/// Remainder/guard state used when shrinking a `u128` magnitude into `Number` or `STAmount`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardSign {
    /// Remainder is exactly zero.
    Exact,
    /// Non-zero remainder strictly below half a ULP.
    BelowHalf,
    /// Remainder is exactly half a ULP.
    Half,
    /// Remainder is strictly above half a ULP.
    AboveHalf,
}

#[inline]
fn classify_rem(rem: u128, den: u128) -> GuardSign {
    if rem == 0 {
        GuardSign::Exact
    } else {
        let twice = rem.saturating_mul(2);
        match twice.cmp(&den) {
            Ordering::Less => GuardSign::BelowHalf,
            Ordering::Equal => GuardSign::Half,
            Ordering::Greater => GuardSign::AboveHalf,
        }
    }
}

#[inline]
fn combine_guard(digit: u128, prev_sticky: bool) -> GuardSign {
    if digit == 0 && !prev_sticky {
        GuardSign::Exact
    } else if digit < 5 {
        GuardSign::BelowHalf
    } else if digit == 5 && !prev_sticky {
        GuardSign::Half
    } else {
        GuardSign::AboveHalf
    }
}

/// `kMaxRep` (`i64::MAX`) and `kMaxRepUp` (`(kMaxRep / 10 + 1) * 10`) from rippled's `Number.h`.
const K_MAX_REP: u128 = NUMBER_MAX_MANTISSA as u128;
const K_MAX_REP_UP: u128 = (K_MAX_REP / 10 + 1) * 10;
const TEN_POW_19: u128 = 10_000_000_000_000_000_000;

/// Minimum normalized positive mantissa for `MantissaScale::Small` (`10^15`).
pub const NUMBER_SMALL_MIN_MANTISSA: i64 = 1_000_000_000_000_000;
/// Maximum normalized positive mantissa for `MantissaScale::Small` (`10^16 - 1`).
pub const NUMBER_SMALL_MAX_MANTISSA: i64 = 9_999_999_999_999_999;

/// Mantissa scale and cusp-rounding mode, matching `rippled::MantissaRange::MantissaScale`
/// (`Rules.cpp:47-72`, `Number.cpp:71-130`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MantissaScale {
    /// 16-digit mantissa `[10^15, 10^16 - 1]`, cusp fix disabled.
    Small,
    /// 19-digit mantissa `[10^18, i64::MAX]`, cusp fix disabled.
    LargeLegacy,
    /// 19-digit mantissa `[10^18, i64::MAX]`, `fixCleanup3_2_0` cusp fix enabled.
    Large320,
    /// 19-digit mantissa `[10^18, i64::MAX]`, `fixCleanup3_3_0` cusp fix enabled.
    Large330,
}

impl MantissaScale {
    /// Minimum normalized positive mantissa for this scale (`Number.cpp:95-130`).
    #[must_use]
    pub const fn min_mantissa(self) -> i64 {
        match self {
            Self::Small => NUMBER_SMALL_MIN_MANTISSA,
            Self::LargeLegacy | Self::Large320 | Self::Large330 => NUMBER_MIN_MANTISSA,
        }
    }

    /// Maximum normalized positive mantissa for this scale (`Number.cpp:95-130`).
    #[must_use]
    pub const fn max_mantissa(self) -> i64 {
        match self {
            Self::Small => NUMBER_SMALL_MAX_MANTISSA,
            Self::LargeLegacy | Self::Large320 | Self::Large330 => NUMBER_MAX_MANTISSA,
        }
    }

    /// Base-10 log of `min_mantissa` (`15` for `Small`, `18` for `Large*`), matching `Number::mantissaLog`.
    #[must_use]
    pub const fn mantissa_log(self) -> i32 {
        match self {
            Self::Small => 15,
            Self::LargeLegacy | Self::Large320 | Self::Large330 => 18,
        }
    }

    /// Converts this scale to `xrpl_codec::NumberMantissaScale`.
    #[inline]
    #[must_use]
    pub const fn to_codec_scale(self) -> xrpl_codec::NumberMantissaScale {
        match self {
            Self::Small => xrpl_codec::NumberMantissaScale::Small,
            Self::LargeLegacy => xrpl_codec::NumberMantissaScale::LargeLegacy,
            Self::Large320 => xrpl_codec::NumberMantissaScale::Large320,
            Self::Large330 => xrpl_codec::NumberMantissaScale::Large330,
        }
    }

    /// Selects the active `MantissaScale` for `rules`, matching `Rules.cpp:46-70`.
    #[must_use]
    pub fn for_rules(rules: &Rules) -> Self {
        let enable_large = rules.enabled(&feature_ids::SINGLE_ASSET_VAULT)
            || rules.enabled(&feature_ids::LENDING_PROTOCOL)
            || rules.enabled(&feature_ids::MP_TOKENS_V2);
        if enable_large {
            if rules.enabled(&feature_ids::FIX_CLEANUP3_3_0) {
                Self::Large330
            } else if rules.enabled(&feature_ids::FIX_CLEANUP3_2_0) {
                Self::Large320
            } else {
                Self::LargeLegacy
            }
        } else {
            Self::Small
        }
    }
}

thread_local! {
    /// Current per-transaction `MantissaScale` (`Number::kRange` in `rippled`).
    static MANTISSA_SCALE: std::cell::Cell<MantissaScale> =
        const { std::cell::Cell::new(MantissaScale::LargeLegacy) };
}

/// Returns the thread-local active [`MantissaScale`].
#[must_use]
pub fn current_mantissa_scale() -> MantissaScale {
    MANTISSA_SCALE.with(std::cell::Cell::get)
}

/// RAII scope for the per-transaction Number mantissa scale, mirroring rippled's
/// `NumberMantissaScaleGuard` created by `createGuards` (`Rules.cpp:47-72`).
#[derive(Debug)]
pub struct NumberScaleGuard {
    prev: MantissaScale,
}

impl NumberScaleGuard {
    /// Selects the [`MantissaScale`] for `rules` (`Rules.cpp:47-72`).
    #[must_use]
    pub fn for_rules(rules: &Rules) -> Self {
        Self::set_scale(MantissaScale::for_rules(rules))
    }

    /// Sets an explicit [`MantissaScale`] until this guard drops.
    #[must_use]
    pub fn set_scale(scale: MantissaScale) -> Self {
        xrpl_codec::set_number_mantissa_scale(scale.to_codec_scale());
        Self {
            prev: MANTISSA_SCALE.with(|c| c.replace(scale)),
        }
    }

    /// Sets `Large330` (`true`) or `LargeLegacy` (`false`) until the guard drops.
    #[must_use]
    pub fn set(large330: bool) -> Self {
        Self::set_scale(if large330 {
            MantissaScale::Large330
        } else {
            MantissaScale::LargeLegacy
        })
    }
}

impl Drop for NumberScaleGuard {
    fn drop(&mut self) {
        let prev = self.prev;
        MANTISSA_SCALE.with(|c| c.set(prev));
        xrpl_codec::set_number_mantissa_scale(prev.to_codec_scale());
    }
}

/// `Number::Guard::pushOverflow` + `doRoundUp` for `Enabled330`: a 19-digit result in
/// `[kMaxRep, kMaxRepUp)` rounds to `kMaxRep` or `kMaxRepUp` (the two representable values
/// around it) instead of being cut to 18 digits. `m` is the 19-digit truncation and `guard` the
/// dropped remainder. Returns `None` outside the cusp.
fn cusp330_round(
    m: u128,
    guard: GuardSign,
    negative: bool,
    rounding: RoundingMode,
) -> Option<bool> {
    if !(K_MAX_REP..K_MAX_REP_UP).contains(&m) || (m == K_MAX_REP && guard == GuardSign::Exact) {
        return None;
    }
    // pushOverflow step 1 bumps 807/808 by the guard; step 2 maps (807, 810) to a digit 0/3/6
    // that the final round() reads. Net effect: round among {kMaxRep, kMaxRepUp}.
    let up = match rounding {
        RoundingMode::ToNearest => {
            m == K_MAX_REP + 2
                || (m == K_MAX_REP + 1 && matches!(guard, GuardSign::Half | GuardSign::AboveHalf))
        }
        RoundingMode::Upward => !negative,
        RoundingMode::Downward => negative,
        RoundingMode::TowardsZero => false,
    };
    Some(up)
}

/// Production rounding-direction decision used by `Number::from_u128_parts`, `Number::to_int128`,
/// and `Number::to_stamount`: returns `true` iff magnitude should be incremented away from zero.
#[inline]
#[must_use]
pub const fn should_round_away(
    negative: bool,
    guard: GuardSign,
    is_odd: bool,
    mode: RoundingMode,
) -> bool {
    match guard {
        GuardSign::Exact => false,
        GuardSign::BelowHalf => match mode {
            RoundingMode::Downward => negative,
            RoundingMode::Upward => !negative,
            RoundingMode::ToNearest | RoundingMode::TowardsZero => false,
        },
        GuardSign::Half => match mode {
            RoundingMode::Downward => negative,
            RoundingMode::Upward => !negative,
            RoundingMode::TowardsZero => false,
            RoundingMode::ToNearest => is_odd,
        },
        GuardSign::AboveHalf => match mode {
            RoundingMode::Downward => negative,
            RoundingMode::Upward => !negative,
            RoundingMode::TowardsZero => false,
            RoundingMode::ToNearest => true,
        },
    }
}

impl Number {
    /// Canonical zero.
    pub const ZERO: Self = Self {
        mantissa: 0,
        exponent: i32::MIN,
    };

    /// Canonical one (`1 * 10^0` normalized to `10^18 * 10^-18`).
    pub const ONE: Self = Self {
        mantissa: NUMBER_MIN_MANTISSA,
        exponent: -18,
    };

    /// Canonical two.
    pub const TWO: Self = Self {
        mantissa: 2 * NUMBER_MIN_MANTISSA,
        exponent: -18,
    };

    /// Constructs a [`Number`] from `mantissa * 10^exponent` using `ToNearest` rounding.
    pub fn new(mantissa: i64, exponent: i32) -> Result<Self, TxEngineError> {
        Self::from_i128_with_exp(i128::from(mantissa), exponent, RoundingMode::ToNearest)
    }

    /// Constructs a [`Number`] from an `i64` integer.
    #[must_use]
    pub fn from_i64(value: i64) -> Self {
        if value == 0 {
            return Self::ZERO;
        }
        Self::from_u128_parts(
            value.unsigned_abs() as u128,
            0,
            value < 0,
            GuardSign::Exact,
            RoundingMode::ToNearest,
        )
        .unwrap_or(Self::ZERO)
    }

    /// Constructs a [`Number`] from a `u64` integer.
    #[must_use]
    pub fn from_u64(value: u64) -> Self {
        if value == 0 {
            return Self::ZERO;
        }
        Self::from_u128_parts(
            u128::from(value),
            0,
            false,
            GuardSign::Exact,
            RoundingMode::ToNearest,
        )
        .unwrap_or(Self::ZERO)
    }

    /// Constructs a [`Number`] from a `u16` integer.
    #[must_use]
    pub fn from_u16(value: u16) -> Self {
        Self::from_u64(u64::from(value))
    }

    /// Constructs a [`Number`] from `mantissa * 10^exponent` with explicit [`RoundingMode`].
    pub fn from_i128_with_exp(
        mantissa: i128,
        exponent: i32,
        rounding: RoundingMode,
    ) -> Result<Self, TxEngineError> {
        if mantissa == 0 {
            return Ok(Self::ZERO);
        }
        Self::from_u128_parts(
            mantissa.unsigned_abs(),
            exponent,
            mantissa < 0,
            GuardSign::Exact,
            rounding,
        )
    }

    fn from_u128_parts(
        mut mag: u128,
        mut exp: i32,
        negative: bool,
        mut guard: GuardSign,
        rounding: RoundingMode,
    ) -> Result<Self, TxEngineError> {
        if mag == 0 && guard == GuardSign::Exact {
            return Ok(Self::ZERO);
        }
        let scale = current_mantissa_scale();
        let min_m = scale.min_mantissa() as u128;
        let max_m = scale.max_mantissa() as u128;

        // Shrink if magnitude exceeds active max mantissa
        let mut sticky = guard != GuardSign::Exact;
        let mut last_digit = 0u128;
        let mut shifted = false;
        if scale == MantissaScale::Large330 {
            // First cut to 19 digits, where Large330 decides the [kMaxRep, kMaxRepUp) cusp.
            while mag >= TEN_POW_19 {
                if shifted {
                    sticky |= last_digit != 0;
                }
                last_digit = mag % 10;
                mag /= 10;
                exp = exp.saturating_add(1);
                shifted = true;
            }
            let g19 = if shifted {
                combine_guard(last_digit, sticky)
            } else {
                guard
            };
            if exp >= NUMBER_MIN_EXP {
                if let Some(up) = cusp330_round(mag, g19, negative, rounding) {
                    let (m, e) = if up {
                        (K_MAX_REP_UP / 10, exp.saturating_add(1))
                    } else {
                        (K_MAX_REP, exp)
                    };
                    if e > NUMBER_MAX_EXP {
                        return Err(TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow));
                    }
                    let m = m as i64;
                    return Ok(Self {
                        mantissa: if negative { -m } else { m },
                        exponent: e,
                    });
                }
            }
        }
        while mag > max_m {
            if shifted {
                sticky |= last_digit != 0;
            }
            last_digit = mag % 10;
            mag /= 10;
            exp = exp.saturating_add(1);
            shifted = true;
        }
        if shifted {
            guard = combine_guard(last_digit, sticky);
        }

        // Grow if magnitude is below 10^18 (only when guard is exact, otherwise preserve fractional round)
        if mag > 0 {
            while mag < min_m && exp > NUMBER_MIN_EXP {
                let next = mag * 10;
                if next > max_m {
                    break;
                }
                mag = next;
                exp -= 1;
            }
        }

        // Subnormal underflow check
        if exp < NUMBER_MIN_EXP {
            let diff = (NUMBER_MIN_EXP - exp) as u32;
            if diff > 38 {
                let had = mag != 0 || guard != GuardSign::Exact;
                mag = 0;
                guard = if had {
                    GuardSign::BelowHalf
                } else {
                    GuardSign::Exact
                };
            } else {
                let mut had_sticky = guard != GuardSign::Exact;
                let mut ld = 0u128;
                for _ in 0..diff {
                    had_sticky |= ld != 0;
                    ld = mag % 10;
                    mag /= 10;
                }
                guard = combine_guard(ld, had_sticky);
            }
            exp = NUMBER_MIN_EXP;
        }

        if should_round_away(negative, guard, (mag & 1) == 1, rounding) {
            if mag < max_m {
                mag += 1;
            } else if matches!(scale, MantissaScale::Large320 | MantissaScale::Large330) {
                // `Number.cpp:611-621`: drop one digit and re-round instead of truncating `mag + 1`.
                let dropped = mag % 10;
                mag /= 10;
                exp = exp.saturating_add(1);
                let new_guard = combine_guard(dropped, guard != GuardSign::Exact);
                if should_round_away(negative, new_guard, (mag & 1) == 1, rounding) {
                    mag += 1;
                }
            } else {
                mag += 1;
                if mag > max_m {
                    mag /= 10;
                    exp = exp.saturating_add(1);
                }
            }
            while mag > 0 && mag < min_m && exp > NUMBER_MIN_EXP {
                let next = mag * 10;
                if next > max_m {
                    break;
                }
                mag = next;
                exp -= 1;
            }
        }

        if mag == 0 {
            return Ok(Self::ZERO);
        }
        if exp > NUMBER_MAX_EXP {
            return Err(TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow));
        }
        let m_i64 = i64::try_from(mag)
            .map_err(|_| TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow))?;
        Ok(Self {
            mantissa: if negative { -m_i64 } else { m_i64 },
            exponent: exp,
        })
    }

    /// Converts an [`STAmount`] into a [`Number`].
    #[must_use]
    pub fn from_amount(amt: &STAmount) -> Self {
        if amt.is_zero() {
            return Self::ZERO;
        }
        let neg = amt.is_negative();
        match amt {
            STAmount::Xrp { drops, .. } => Self::from_u128_parts(
                u128::from(*drops),
                0,
                neg,
                GuardSign::Exact,
                RoundingMode::ToNearest,
            )
            .unwrap_or(Self::ZERO),
            STAmount::Iou { value, .. } => Self::from_u128_parts(
                u128::from(value.mantissa),
                i32::from(value.exponent),
                neg,
                GuardSign::Exact,
                RoundingMode::ToNearest,
            )
            .unwrap_or(Self::ZERO),
            STAmount::Mpt { value, .. } => Self::from_u128_parts(
                u128::from(*value),
                0,
                neg,
                GuardSign::Exact,
                RoundingMode::ToNearest,
            )
            .unwrap_or(Self::ZERO),
        }
    }

    /// Returns `true` if this number is zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.mantissa == 0
    }

    /// Returns `true` if this number is strictly negative.
    #[must_use]
    pub const fn is_negative(self) -> bool {
        self.mantissa < 0
    }

    /// Returns `-1`, `0`, or `1`.
    #[must_use]
    pub const fn signum(self) -> i8 {
        if self.mantissa < 0 {
            -1
        } else if self.mantissa > 0 {
            1
        } else {
            0
        }
    }

    /// Returns the raw mantissa.
    #[must_use]
    pub const fn mantissa(self) -> i64 {
        self.mantissa
    }

    /// Returns the raw base-10 exponent.
    #[must_use]
    pub const fn exponent(self) -> i32 {
        self.exponent
    }

    /// Returns `|self|`.
    #[must_use]
    pub const fn abs(self) -> Self {
        if self.mantissa < 0 {
            Self {
                mantissa: -self.mantissa,
                exponent: self.exponent,
            }
        } else {
            self
        }
    }

    /// Adds two [`Number`]s using the given [`RoundingMode`].
    pub fn add_round(self, rhs: Self, rounding: RoundingMode) -> Result<Self, TxEngineError> {
        if self.is_zero() {
            return Ok(rhs);
        }
        if rhs.is_zero() {
            return Ok(self);
        }
        let (a, b) = if self.exponent >= rhs.exponent {
            (self, rhs)
        } else {
            (rhs, self)
        };
        let delta = i64::from(a.exponent) - i64::from(b.exponent);
        if delta > 21 {
            // b is < 10^-2 of 1 ULP of a; only matters for directional rounding
            let b_neg = b.is_negative();
            let a_neg = a.is_negative();
            let guard = if a_neg == b_neg {
                GuardSign::BelowHalf
            } else {
                // Subtracting tiny magnitude
                if (rounding == RoundingMode::Downward && !a_neg)
                    || (rounding == RoundingMode::Upward && a_neg)
                {
                    // Subtract 1 ULP at a.exponent
                    let m = a.mantissa.unsigned_abs() as u128;
                    let min_m = current_mantissa_scale().min_mantissa() as u128;
                    if m > min_m {
                        return Self::from_u128_parts(
                            m - 1,
                            a.exponent,
                            a_neg,
                            GuardSign::Exact,
                            RoundingMode::TowardsZero,
                        );
                    }
                    return Self::from_u128_parts(
                        m * 10 - 1,
                        a.exponent - 1,
                        a_neg,
                        GuardSign::Exact,
                        RoundingMode::TowardsZero,
                    );
                }
                return Ok(a);
            };
            return Self::from_u128_parts(
                a.mantissa.unsigned_abs() as u128,
                a.exponent,
                a_neg,
                guard,
                rounding,
            );
        }

        let d = delta as u32;
        if d <= 19 {
            let pow10 = 10_i128.pow(d);
            let sum = i128::from(a.mantissa) * pow10 + i128::from(b.mantissa);
            Self::from_i128_with_exp(sum, b.exponent, rounding)
        } else {
            // d is 20 or 21: shift a up by 19 and b down by (d - 19) with sticky guard
            let pow_a = 10_i128.pow(19);
            let shift_b = d - 19;
            let div_b = 10_i128.pow(shift_b);
            let b_q = i128::from(b.mantissa) / div_b;
            let b_r = i128::from(b.mantissa) % div_b;
            let sum = i128::from(a.mantissa) * pow_a + b_q;
            let target_exp = a.exponent - 19;
            if b_r == 0 {
                Self::from_i128_with_exp(sum, target_exp, rounding)
            } else {
                // Adjust by tiny signed remainder
                let sum_neg = sum < 0;
                let r_neg = b_r < 0;
                if sum == 0 {
                    Self::from_i128_with_exp(b_r, target_exp - (shift_b as i32), rounding)
                } else if sum_neg == r_neg {
                    Self::from_u128_parts(
                        sum.unsigned_abs(),
                        target_exp,
                        sum_neg,
                        GuardSign::BelowHalf,
                        rounding,
                    )
                } else {
                    // Opposite sign tiny remainder: exact decrement + guard without scaling `sum * 10`
                    let guard = classify_rem(div_b as u128 - b_r.unsigned_abs(), div_b as u128);
                    Self::from_u128_parts(
                        sum.unsigned_abs() - 1,
                        target_exp,
                        sum_neg,
                        guard,
                        rounding,
                    )
                }
            }
        }
    }

    /// Subtracts `rhs` from `self` using the given [`RoundingMode`].
    pub fn sub_round(self, rhs: Self, rounding: RoundingMode) -> Result<Self, TxEngineError> {
        self.add_round(-rhs, rounding)
    }

    /// Multiplies two [`Number`]s using the given [`RoundingMode`].
    pub fn mul_round(self, rhs: Self, rounding: RoundingMode) -> Result<Self, TxEngineError> {
        if self.is_zero() || rhs.is_zero() {
            return Ok(Self::ZERO);
        }
        let neg = self.is_negative() ^ rhs.is_negative();
        let prod = (self.mantissa.unsigned_abs() as u128) * (rhs.mantissa.unsigned_abs() as u128);
        let exp = self.exponent.saturating_add(rhs.exponent);
        Self::from_u128_parts(prod, exp, neg, GuardSign::Exact, rounding)
    }

    /// Divides `self` by `rhs` using the given [`RoundingMode`], matching `rippled::Number::operator/=`
    /// (`Number.cpp:1275-1360`) across `Small`, `LargeLegacy`, `Large320`, and `Large330`.
    pub fn div_round(self, rhs: Self, rounding: RoundingMode) -> Result<Self, TxEngineError> {
        if rhs.is_zero() {
            return Err(TxEngineError::Codec(xrpl_codec::CodecError::DivisionByZero));
        }
        if self.is_zero() {
            return Ok(Self::ZERO);
        }
        let neg = self.is_negative() ^ rhs.is_negative();
        let scale = current_mantissa_scale();

        // Normalize operands if they exceed `scale.max_mantissa()` (e.g. hardcoded 19-digit
        // constants `Number::ONE`, `Number::TWO` used when `MantissaScale::Small` is active).
        let max_m = scale.max_mantissa() as u128;
        let normalize_operand = |mut m: u128, mut e: i32| -> (u128, i32) {
            while m > max_m {
                m /= 10;
                e = e.saturating_add(1);
            }
            (m, e)
        };
        let (nm, ne) = normalize_operand(self.mantissa.unsigned_abs() as u128, self.exponent);
        let (dm, de) = normalize_operand(rhs.mantissa.unsigned_abs() as u128, rhs.exponent);

        if scale == MantissaScale::Small {
            // rippled `Number.cpp:1276-1305`: Stage 1 only (`10^17`), truncated remainder (`dropped = false`).
            const FACTOR_17: u128 = 100_000_000_000_000_000;
            let zm = (nm * FACTOR_17) / dm;
            let ze = ne.saturating_sub(de).saturating_sub(17);
            return Self::from_u128_parts(zm, ze, neg, GuardSign::Exact, rounding);
        }

        if scale == MantissaScale::LargeLegacy {
            // rippled `Number.cpp:1276-1356` with `useTrailingRemainder = false`:
            // Stage 1 (`10^17`) + Stage 2 (`10^5` correction), `dropped = false`.
            const FACTOR_17: u128 = 100_000_000_000_000_000;
            const FACTOR_5: u128 = 100_000;
            let num1 = nm * FACTOR_17;
            let mut zm = num1 / dm;
            let mut ze = ne.saturating_sub(de).saturating_sub(17);
            let rem1 = num1 % dm;
            if rem1 != 0 {
                let corr = (rem1 * FACTOR_5) / dm;
                if corr != 0 {
                    zm = zm * FACTOR_5 + corr;
                    ze = ze.saturating_sub(5);
                }
            }
            return Self::from_u128_parts(zm, ze, neg, GuardSign::Exact, rounding);
        }

        // `Large320 | Large330`: exact remainder (`useTrailingRemainder = true`).
        let num = nm * 10_000_000_000_000_000_000_u128;
        let q = num / dm;
        let r = num % dm;
        let exp = ne.saturating_sub(de).saturating_sub(19);
        // Apply remainder when q already fits (or lies in the Large330 cusp `[kMaxRep, kMaxRepUp)`).
        let fits_directly = if scale == MantissaScale::Large330 {
            q < K_MAX_REP_UP
        } else {
            q <= max_m
        };
        if fits_directly {
            let guard = classify_rem(r, dm);
            Self::from_u128_parts(q, exp, neg, guard, rounding)
        } else {
            // q exceeds direct limit: do one digit shift capturing exact combined remainder
            let last_d = q % 10;
            let q_shifted = q / 10;
            let rem_total = last_d * dm + r;
            let guard = classify_rem(rem_total, 10 * dm);
            Self::from_u128_parts(q_shifted, exp.saturating_add(1), neg, guard, rounding)
        }
    }

    /// Computes `sqrt(self)` via Newton-Raphson in `Number` arithmetic, matching `rippled::root2`
    /// (`Number.cpp:1611-1653`) bit-for-bit across all `MantissaScale`s.
    pub fn root2_round(self, rounding: RoundingMode) -> Result<Self, TxEngineError> {
        if self.is_negative() {
            return Err(TxEngineError::Codec(xrpl_codec::CodecError::InvalidAmount(
                "root2 of negative number",
            )));
        }
        if self.is_zero() {
            return Ok(Self::ZERO);
        }
        let one = Self::from_u64(1);
        if self == one {
            return Ok(self);
        }
        let scale = current_mantissa_scale();
        // Ensure `self` does not exceed `scale.max_mantissa()` (e.g. 19-digit constant in Small mode).
        let max_m = scale.max_mantissa();
        let mut m = self.mantissa;
        let mut se = self.exponent;
        while m > max_m {
            m /= 10;
            se = se.saturating_add(1);
        }

        let mut e = se + scale.mantissa_log() + 1;
        if (e & 1) != 0 {
            e += 1;
        }
        // f in [0.01, 1.0)
        let f = Self {
            mantissa: m,
            exponent: se - e,
        };
        // Quadratic initial fit from `Number.cpp:1632`:
        // r = ((-60 * f + 144) * f + 18) / 105
        // Note: rippled's `root2(Number f)` runs under the ambient rounding mode (`ToNearest`
        // unless guarded); `root2_round` applies `rounding` to each step.
        let neg60 = Self::from_i64(-60);
        let c144 = Self::from_i64(144);
        let c18 = Self::from_i64(18);
        let c105 = Self::from_i64(105);
        let two = Self::from_u64(2);
        let mut r = neg60
            .mul_round(f, rounding)?
            .add_round(c144, rounding)?
            .mul_round(f, rounding)?
            .add_round(c18, rounding)?
            .div_round(c105, rounding)?;

        let mut rm1 = Self::ZERO;
        let mut rm2;
        loop {
            rm2 = rm1;
            rm1 = r;
            r = r
                .add_round(f.div_round(r, rounding)?, rounding)?
                .div_round(two, rounding)?;
            if r == rm1 || r == rm2 {
                break;
            }
        }

        let out_exp = r.exponent.saturating_add(e / 2);
        if out_exp > NUMBER_MAX_EXP {
            return Err(TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow));
        }
        if out_exp < NUMBER_MIN_EXP {
            return Ok(Self::ZERO);
        }
        Ok(Self {
            mantissa: r.mantissa,
            exponent: out_exp,
        })
    }

    /// Convenience wrapper for `root2_round(RoundingMode::ToNearest)`.
    pub fn sqrt(self) -> Result<Self, TxEngineError> {
        self.root2_round(RoundingMode::ToNearest)
    }

    /// Computes `self^n` (`power(n)` in `rippled::Number`).
    pub fn power_round(self, n: i32, rounding: RoundingMode) -> Result<Self, TxEngineError> {
        if n == 0 {
            return Ok(Self::ONE);
        }
        if self.is_zero() {
            if n < 0 {
                return Err(TxEngineError::Codec(xrpl_codec::CodecError::DivisionByZero));
            }
            return Ok(Self::ZERO);
        }
        let mut base = if n < 0 {
            Self::ONE.div_round(self, rounding)?
        } else {
            self
        };
        let mut exp_u = n.unsigned_abs();
        let mut acc = Self::ONE;
        while exp_u > 0 {
            if (exp_u & 1) == 1 {
                acc = acc.mul_round(base, rounding)?;
            }
            exp_u >>= 1;
            if exp_u > 0 {
                base = base.mul_round(base, rounding)?;
            }
        }
        Ok(acc)
    }

    /// Computes the integer `d`-th root `self^(1/d)` via Newton's method (`rippled::Number::root`).
    pub fn root(self, d: u32, rounding: RoundingMode) -> Result<Self, TxEngineError> {
        if d == 0 {
            return Err(TxEngineError::Codec(xrpl_codec::CodecError::DivisionByZero));
        }
        if d == 1 || self.is_zero() {
            return Ok(self);
        }
        if d == 2 {
            return self.root2_round(rounding);
        }
        if self.is_negative() && d.is_multiple_of(2) {
            return Err(TxEngineError::Codec(xrpl_codec::CodecError::InvalidAmount(
                "even root of negative number",
            )));
        }
        let neg = self.is_negative();
        let a = self.abs();
        // Initial guess: m^(1/d) * 10^(e/d) approximated via exp adjustment
        let e = a.exponent;
        let q_e = e.div_euclid(d as i32);
        let r_e = e.rem_euclid(d as i32);
        let scaled = a.mantissa as f64 * 10f64.powi(r_e);
        let init_m = scaled.powf(1.0 / f64::from(d));
        let mut x = Self::from_i128_with_exp(
            (init_m * 1e18_f64 / 10f64.powi((init_m.log10().floor() as i32).max(0))) as i128,
            q_e + (init_m.log10().floor() as i32) - 18,
            RoundingMode::ToNearest,
        )?;
        if x.is_zero() {
            x = Self::ONE;
        }
        let d_num = Self::from_u64(u64::from(d));
        let dm1 = Self::from_u64(u64::from(d - 1));
        for _ in 0..40 {
            let x_dm1 = x.power_round((d - 1) as i32, RoundingMode::ToNearest)?;
            let next = dm1
                .mul_round(x, RoundingMode::ToNearest)?
                .add_round(
                    a.div_round(x_dm1, RoundingMode::ToNearest)?,
                    RoundingMode::ToNearest,
                )?
                .div_round(d_num, RoundingMode::ToNearest)?;
            if next == x {
                break;
            }
            x = next;
        }
        let res = if neg { -x } else { x };
        if rounding == RoundingMode::ToNearest {
            Ok(res)
        } else {
            // Refine final ULP direction vs res^d
            let check = res.power_round(d as i32, RoundingMode::ToNearest)?;
            let m = res.mantissa.unsigned_abs() as u128;
            match (rounding, check.cmp(&self)) {
                (RoundingMode::Downward, Ordering::Greater) => {
                    if !res.is_negative() && m > current_mantissa_scale().min_mantissa() as u128 {
                        Self::from_u128_parts(
                            m - 1,
                            res.exponent,
                            false,
                            GuardSign::Exact,
                            RoundingMode::Downward,
                        )
                    } else {
                        Ok(res)
                    }
                }
                (RoundingMode::Upward, Ordering::Less) => {
                    if !res.is_negative() {
                        Self::from_u128_parts(
                            m + 1,
                            res.exponent,
                            false,
                            GuardSign::Exact,
                            RoundingMode::Upward,
                        )
                    } else {
                        Ok(res)
                    }
                }
                _ => Ok(res),
            }
        }
    }

    /// Rounds this [`Number`] to an integer `i128` using `rounding` (for XRP/MPT conversion).
    pub fn to_int128(self, rounding: RoundingMode) -> Result<i128, TxEngineError> {
        if self.is_zero() {
            return Ok(0);
        }
        let neg = self.is_negative();
        let mut mag = self.mantissa.unsigned_abs() as u128;
        let exp = self.exponent;
        let guard = if exp == 0 {
            GuardSign::Exact
        } else if exp > 0 {
            let mut e = exp as u32;
            while e > 0 {
                mag = mag
                    .checked_mul(10)
                    .ok_or(TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow))?;
                e -= 1;
            }
            GuardSign::Exact
        } else {
            let shift = (-exp) as u32;
            if shift > 38 {
                mag = 0;
                GuardSign::BelowHalf
            } else {
                let mut sticky = false;
                let mut ld = 0u128;
                for _ in 0..shift {
                    sticky |= ld != 0;
                    ld = mag % 10;
                    mag /= 10;
                }
                combine_guard(ld, sticky)
            }
        };
        if should_round_away(neg, guard, (mag & 1) == 1, rounding) {
            mag = mag
                .checked_add(1)
                .ok_or(TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow))?;
        }
        if mag == 0 {
            return Ok(0);
        }
        let signed = i128::try_from(mag)
            .map_err(|_| TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow))?;
        Ok(if neg { -signed } else { signed })
    }

    /// Converts this [`Number`] into an [`STAmount`] for `issue` under `rounding`.
    pub fn to_stamount(
        self,
        issue: Issue,
        rounding: RoundingMode,
    ) -> Result<STAmount, TxEngineError> {
        match issue {
            Issue::Xrp => {
                let drops = self.to_int128(rounding)?;
                if drops.unsigned_abs() > u128::from(K_MAX_NATIVE_N) {
                    return Err(TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow));
                }
                let d_i64 = i64::try_from(drops)
                    .map_err(|_| TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow))?;
                Ok(STAmount::xrp_signed(d_i64)?)
            }
            Issue::Mpt { mpt_id } => {
                let val = self.to_int128(rounding)?;
                let abs = val.unsigned_abs();
                if abs > u128::from(K_MAX_MP_TOKEN_AMOUNT) {
                    return Err(TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow));
                }
                Ok(STAmount::mpt(abs as u64, val < 0, mpt_id)?)
            }
            Issue::Iou { currency, issuer } => {
                if self.is_zero() {
                    return Ok(STAmount::zero_iou(currency, issuer)?);
                }
                let neg = self.is_negative();
                let mut mag = self.mantissa.unsigned_abs() as u128;
                let mut exp = self.exponent;
                let min_m = u128::from(MIN_IOU_MANTISSA);
                let max_m = u128::from(MAX_IOU_MANTISSA);

                let mut sticky = false;
                let mut last_digit = 0u128;
                let mut shifted = false;
                while mag > max_m {
                    if shifted {
                        sticky |= last_digit != 0;
                    }
                    last_digit = mag % 10;
                    mag /= 10;
                    exp += 1;
                    shifted = true;
                }
                while mag > 0 && mag < min_m && exp > i32::from(MIN_IOU_EXP) {
                    mag *= 10;
                    exp -= 1;
                }
                while exp < i32::from(MIN_IOU_EXP) && (mag > 0 || last_digit != 0) {
                    if shifted {
                        sticky |= last_digit != 0;
                    }
                    last_digit = mag % 10;
                    mag /= 10;
                    exp += 1;
                    shifted = true;
                }
                let guard = if shifted {
                    combine_guard(last_digit, sticky)
                } else {
                    GuardSign::Exact
                };
                if should_round_away(neg, guard, (mag & 1) == 1, rounding) {
                    mag += 1;
                    if mag > max_m {
                        mag /= 10;
                        exp += 1;
                    }
                    while mag > 0 && mag < min_m && exp > i32::from(MIN_IOU_EXP) {
                        mag *= 10;
                        exp -= 1;
                    }
                }
                if mag == 0 {
                    return Ok(STAmount::zero_iou(currency, issuer)?);
                }
                if exp > i32::from(MAX_IOU_EXP) || exp < i32::from(MIN_IOU_EXP) {
                    return Err(TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow));
                }
                let value = canonicalize_iou(neg, mag, exp)?;
                Ok(STAmount::Iou {
                    value,
                    currency,
                    issuer,
                })
            }
        }
    }
}

impl PartialEq for Number {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Number {}

impl PartialOrd for Number {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Number {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.is_zero() && other.is_zero() {
            return Ordering::Equal;
        }
        match self.signum().cmp(&other.signum()) {
            Ordering::Equal => {}
            ord => return ord,
        }
        let neg = self.is_negative();
        let abs_ord = match self.exponent.cmp(&other.exponent) {
            Ordering::Equal => self
                .mantissa
                .unsigned_abs()
                .cmp(&other.mantissa.unsigned_abs()),
            Ordering::Greater => {
                let d = (self.exponent - other.exponent) as u32;
                if d >= 20 {
                    Ordering::Greater
                } else {
                    let a = (self.mantissa.unsigned_abs() as u128) * 10_u128.pow(d);
                    let b = other.mantissa.unsigned_abs() as u128;
                    a.cmp(&b)
                }
            }
            Ordering::Less => {
                let d = (other.exponent - self.exponent) as u32;
                if d >= 20 {
                    Ordering::Less
                } else {
                    let a = self.mantissa.unsigned_abs() as u128;
                    let b = (other.mantissa.unsigned_abs() as u128) * 10_u128.pow(d);
                    a.cmp(&b)
                }
            }
        };
        if neg {
            abs_ord.reverse()
        } else {
            abs_ord
        }
    }
}

impl Neg for Number {
    type Output = Self;
    fn neg(self) -> Self::Output {
        if self.mantissa == 0 {
            Self::ZERO
        } else {
            Self {
                mantissa: -self.mantissa,
                exponent: self.exponent,
            }
        }
    }
}

impl Add for Number {
    type Output = Self;
    fn add(self, rhs: Self) -> Self::Output {
        self.add_round(rhs, RoundingMode::ToNearest)
            .unwrap_or(Self::ZERO)
    }
}

impl Sub for Number {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self::Output {
        self.sub_round(rhs, RoundingMode::ToNearest)
            .unwrap_or(Self::ZERO)
    }
}

impl Mul for Number {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self::Output {
        self.mul_round(rhs, RoundingMode::ToNearest)
            .unwrap_or(Self::ZERO)
    }
}

impl Div for Number {
    type Output = Self;
    fn div(self, rhs: Self) -> Self::Output {
        self.div_round(rhs, RoundingMode::ToNearest)
            .unwrap_or(Self::ZERO)
    }
}

/// Returns `true` if `calc` and `ref_val` differ by at most relative tolerance `dist`
/// (`max(a, b) - min(a, b) <= dist * max(|a|, |b|)`).
#[must_use]
pub fn within_relative_distance(calc: Number, ref_val: Number, dist: Number) -> bool {
    if calc == ref_val {
        return true;
    }
    let min_v = calc.min(ref_val);
    let max_v = calc.max(ref_val);
    let max_abs = calc.abs().max(ref_val.abs());
    if max_abs.is_zero() {
        return true;
    }
    (max_v - min_v) <= dist * max_abs
}

// ---------------------------------------------------------------------------
// XLS-30 AMM Math Formulas (`AMMHelpers.h/.cpp` & `AMMCore.h/.cpp`)
// ---------------------------------------------------------------------------

/// Basis points denominator (`100_000` -> `TradingFee` max `1_000` = `1%`).
pub const TRADING_FEE_DENOM: u64 = 100_000;
/// Total vote weight in an AMM pool (`100_000`).
pub const VOTE_WEIGHT_TOTAL: u32 = 100_000;
/// Maximum number of vote slots (`8`).
pub const MAX_VOTE_SLOTS: usize = 8;
/// Maximum number of authorized accounts in an auction slot (`4`).
pub const MAX_AUTH_ACCOUNTS: usize = 4;
/// Auction slot total duration in seconds (`24h = 86_400s`).
pub const AUCTION_TOTAL_TIME_SECS: u32 = 86_400;
/// Number of auction price intervals (`20`).
pub const AUCTION_TIME_SLOTS: u32 = 20;
/// Auction slot step duration in seconds (`4_320s = 72m`).
pub const AUCTION_TIME_SLOT_SECS: u32 = AUCTION_TOTAL_TIME_SECS / AUCTION_TIME_SLOTS;
/// Maximum AMM trustlines deleted in a single transaction before returning `TecIncomplete`.
pub const MAX_DELETABLE_AMM_TRUSTLINES: usize = 512;

/// Whether the operation is a deposit (`Yes`) or withdrawal (`No`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsDeposit {
    /// Liquidity deposit (protocol favors receiving >= required asset, issuing <= LP tokens).
    Yes,
    /// Liquidity withdrawal (protocol favors returning <= asset, burning >= LP tokens).
    No,
}

/// Returns `tfee / 100_000` (`getFee` in `AMMCore.h`).
#[must_use]
pub fn get_fee(tfee: u16) -> Number {
    Number::from_u16(tfee) / Number::from_u64(TRADING_FEE_DENOM)
}

/// Returns `1 - get_fee(tfee)` (`feeMult` in `AMMCore.h`).
#[must_use]
pub fn fee_mult(tfee: u16) -> Number {
    Number::ONE - get_fee(tfee)
}

/// Returns `1 - get_fee(tfee) / 2` (`feeMultHalf` in `AMMCore.h`).
#[must_use]
pub fn fee_mult_half(tfee: u16) -> Number {
    Number::ONE - get_fee(tfee) / Number::TWO
}

/// Returns the protocol-favoring LP-token rounding mode (`Downward` on deposit, `Upward` on withdrawal).
#[inline]
#[must_use]
pub const fn lp_rounding(is_deposit: IsDeposit) -> RoundingMode {
    match is_deposit {
        IsDeposit::Yes => RoundingMode::Downward,
        IsDeposit::No => RoundingMode::Upward,
    }
}

/// Returns the protocol-favoring asset rounding mode (`Upward` on deposit, `Downward` on withdrawal).
#[inline]
#[must_use]
pub const fn asset_rounding(is_deposit: IsDeposit) -> RoundingMode {
    match is_deposit {
        IsDeposit::Yes => RoundingMode::Upward,
        IsDeposit::No => RoundingMode::Downward,
    }
}

/// Computes initial LP tokens `sqrt(asset1 * asset2)` (`ammLPTokens`, `AMMHelpers.cpp:46-54`).
pub fn amm_lp_tokens(
    asset1: &STAmount,
    asset2: &STAmount,
    lp_issue: Issue,
    rules: &Rules,
) -> Result<STAmount, TxEngineError> {
    let rm = if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
        RoundingMode::Downward
    } else {
        RoundingMode::ToNearest
    };
    let a1 = Number::from_amount(asset1);
    let a2 = Number::from_amount(asset2);
    let prod = a1.mul_round(a2, rm)?;
    let root = prod.root2_round(rm)?;
    root.to_stamount(lp_issue, rm)
}

/// Solves `a*x^2 + b*x + c = 0` returning the larger root `(-b + sqrt(b^2 - 4ac)) / 2a`
/// or `0` if `b^2 < 4ac` or `a == 0`.
pub fn solve_quadratic_eq(
    a: Number,
    b: Number,
    c: Number,
    rounding: RoundingMode,
) -> Result<Number, TxEngineError> {
    if a.is_zero() {
        return Ok(Number::ZERO);
    }
    let four = Number::from_u64(4);
    let two = Number::TWO;
    let b2 = b.mul_round(b, rounding)?;
    let four_ac = four.mul_round(a, rounding)?.mul_round(c, rounding)?;
    let disc = b2.sub_round(four_ac, rounding)?;
    if disc.is_negative() {
        return Ok(Number::ZERO);
    }
    let s = disc.root2_round(rounding)?;
    (-b).add_round(s, rounding)?
        .div_round(two.mul_round(a, rounding)?, rounding)
}

/// Solves `a*x^2 + b*x + c = 0` returning the smaller root `(-b - sqrt(b^2 - 4ac)) / 2a`
/// or `0` if `b^2 < 4ac` or `a == 0`.
pub fn solve_quadratic_eq_smallest(
    a: Number,
    b: Number,
    c: Number,
    rounding: RoundingMode,
) -> Result<Number, TxEngineError> {
    if a.is_zero() {
        return Ok(Number::ZERO);
    }
    let four = Number::from_u64(4);
    let two = Number::TWO;
    let b2 = b.mul_round(b, rounding)?;
    let four_ac = four.mul_round(a, rounding)?.mul_round(c, rounding)?;
    let disc = b2.sub_round(four_ac, rounding)?;
    if disc.is_negative() {
        return Ok(Number::ZERO);
    }
    let s = disc.root2_round(rounding)?;
    (-b).sub_round(s, rounding)?
        .div_round(two.mul_round(a, rounding)?, rounding)
}

/// Computes LP tokens minted for a single-asset deposit (`lpTokensOut`, `AMMHelpers.cpp:62-82`).
pub fn lp_tokens_out(
    asset1_balance: &STAmount,
    asset1_deposit: &STAmount,
    lpt_amm_balance: &STAmount,
    tfee: u16,
    rules: &Rules,
) -> Result<STAmount, TxEngineError> {
    let f1 = fee_mult(tfee);
    let f2 = fee_mult_half(tfee) / f1;
    let b1 = Number::from_amount(asset1_balance);
    let d1 = Number::from_amount(asset1_deposit);
    let lpt = Number::from_amount(lpt_amm_balance);
    let r = d1 / b1;
    let c = (f2 * f2 + r / f1).sqrt()? - f2;

    if !rules.enabled(&feature_ids::FIX_AM_MV1_3) {
        let t = lpt * (r - c) / (Number::ONE + c);
        return t.to_stamount(lpt_amm_balance.issue(), RoundingMode::ToNearest);
    }

    // minimize tokens out: multiply(lptAMMBalance, frac, Downward)
    let frac = (r - c) / (Number::ONE + c);
    lpt.mul_round(frac, RoundingMode::Downward)?
        .to_stamount(lpt_amm_balance.issue(), RoundingMode::Downward)
}

/// Computes single-asset deposit amount required to mint `lp_tokens` (`ammAssetIn`, `AMMHelpers.cpp:95-118`).
pub fn amm_asset_in(
    asset1_balance: &STAmount,
    lpt_amm_balance: &STAmount,
    lp_tokens: &STAmount,
    tfee: u16,
    rules: &Rules,
) -> Result<STAmount, TxEngineError> {
    let f1 = fee_mult(tfee);
    let f2 = fee_mult_half(tfee) / f1;
    let b1 = Number::from_amount(asset1_balance);
    let lpt = Number::from_amount(lpt_amm_balance);
    let tok = Number::from_amount(lp_tokens);
    let t1 = tok / lpt;
    let t2 = Number::ONE + t1;
    let d = f2 - t1 / t2;
    let a = Number::ONE / (t2 * t2);
    let b = (Number::TWO * d) / t2 - Number::ONE / f1;
    let c = d * d - f2 * f2;
    let frac = solve_quadratic_eq(a, b, c, RoundingMode::ToNearest)?;

    if !rules.enabled(&feature_ids::FIX_AM_MV1_3) {
        return (b1 * frac).to_stamount(asset1_balance.issue(), RoundingMode::ToNearest);
    }

    // maximize deposit: multiply(asset1Balance, frac, Upward)
    b1.mul_round(frac, RoundingMode::Upward)?
        .to_stamount(asset1_balance.issue(), RoundingMode::Upward)
}

/// Computes LP tokens burned for withdrawing `asset1_withdraw` of a single asset (`lpTokensIn`, `AMMHelpers.cpp:124-143`).
pub fn lp_tokens_in(
    asset1_balance: &STAmount,
    asset1_withdraw: &STAmount,
    lpt_amm_balance: &STAmount,
    tfee: u16,
    rules: &Rules,
) -> Result<STAmount, TxEngineError> {
    let b1 = Number::from_amount(asset1_balance);
    let w1 = Number::from_amount(asset1_withdraw);
    let lpt = Number::from_amount(lpt_amm_balance);
    let fr = w1 / b1;
    let f1 = get_fee(tfee);
    let c = fr * f1 + Number::TWO - f1;

    if !rules.enabled(&feature_ids::FIX_AM_MV1_3) {
        let t = lpt * (c - (c * c - Number::from_u64(4) * fr).sqrt()?) / Number::TWO;
        return t.to_stamount(lpt_amm_balance.issue(), RoundingMode::ToNearest);
    }

    // maximize tokens in: multiply(lptAMMBalance, frac, Upward)
    let frac = (c - (c * c - Number::from_u64(4) * fr).sqrt()?) / Number::TWO;
    lpt.mul_round(frac, RoundingMode::Upward)?
        .to_stamount(lpt_amm_balance.issue(), RoundingMode::Upward)
}

/// Computes single-asset withdrawal amount for burning `lp_tokens` (`ammAssetOut`, `AMMHelpers.cpp:155-173`).
pub fn amm_asset_out(
    asset_balance: &STAmount,
    lpt_amm_balance: &STAmount,
    lp_tokens: &STAmount,
    tfee: u16,
    rules: &Rules,
) -> Result<STAmount, TxEngineError> {
    let f = get_fee(tfee);
    let b_amt = Number::from_amount(asset_balance);
    let lpt = Number::from_amount(lpt_amm_balance);
    let tok = Number::from_amount(lp_tokens);
    let t1 = tok / lpt;

    if !rules.enabled(&feature_ids::FIX_AM_MV1_3) {
        let b = b_amt * (t1 * t1 - t1 * (Number::TWO - f)) / (t1 * f - Number::ONE);
        return b.to_stamount(asset_balance.issue(), RoundingMode::ToNearest);
    }

    // minimize withdraw: multiply(assetBalance, frac, Downward)
    let frac = (t1 * t1 - t1 * (Number::TWO - f)) / (t1 * f - Number::ONE);
    b_amt
        .mul_round(frac, RoundingMode::Downward)?
        .to_stamount(asset_balance.issue(), RoundingMode::Downward)
}

/// Adjusts `lp_tokens` by 1 ULP if precision changed `lpt_amm_balance +/- lp_tokens` (`adjustLPTokens`, `AMMHelpers.cpp:181-190`).
pub fn adjust_lp_tokens(
    lpt_amm_balance: &STAmount,
    lp_tokens: &STAmount,
    is_deposit: IsDeposit,
) -> Result<STAmount, TxEngineError> {
    let issue = lpt_amm_balance.issue();
    let lpt = Number::from_amount(lpt_amm_balance);
    let tok = Number::from_amount(lp_tokens);
    let rm = RoundingMode::Downward;
    // In rippled (`AMMHelpers.cpp::adjustLPTokens`), both `(lptAMMBalance + lpTokens) - lptAMMBalance`
    // and `(lpTokens - lptAMMBalance) + lptAMMBalance` force `Number::RoundingMode::Downward`,
    // with the intermediate result quantized to 16-digit STAmount precision.
    let diff = match is_deposit {
        IsDeposit::Yes => {
            let sum_st = lpt.add_round(tok, rm)?.to_stamount(issue, rm)?;
            Number::from_amount(&sum_st).sub_round(lpt, rm)?
        }
        IsDeposit::No => {
            let sub_st = tok.sub_round(lpt, rm)?.to_stamount(issue, rm)?;
            Number::from_amount(&sub_st).add_round(lpt, rm)?
        }
    };
    diff.to_stamount(issue, rm)
}

/// Pre-`fixAMMv1_3` helper adjusting `(amount, amount2, lp_tokens)` (`adjustAmountsByLPTokens`, `AMMHelpers.cpp:197-225`).
pub fn adjust_amounts_by_lp_tokens(
    amount: &STAmount,
    amount2: &STAmount,
    lpt_amm_balance: &STAmount,
    lp_tokens: &STAmount,
    is_deposit: IsDeposit,
    rules: &Rules,
) -> Result<(STAmount, STAmount, STAmount), TxEngineError> {
    if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
        return Ok((*amount, *amount2, *lp_tokens));
    }
    let lp_tokens_actual = adjust_lp_tokens(lpt_amm_balance, lp_tokens, is_deposit)?;
    if lp_tokens_actual.is_zero() {
        return Ok((
            *amount,
            *amount2,
            STAmount::zero_for_issue(lp_tokens.issue()),
        ));
    }
    if lp_tokens_actual != *lp_tokens {
        let frac = Number::from_amount(&lp_tokens_actual) / Number::from_amount(lp_tokens);
        let amount_actual = (Number::from_amount(amount) * frac)
            .to_stamount(amount.issue(), RoundingMode::ToNearest)?;
        let amount2_actual = if !amount2.is_zero() {
            (Number::from_amount(amount2) * frac)
                .to_stamount(amount2.issue(), RoundingMode::ToNearest)?
        } else {
            *amount2
        };
        return Ok((amount_actual, amount2_actual, lp_tokens_actual));
    }
    Ok((*amount, *amount2, lp_tokens_actual))
}

/// Pre-`fixAMMv1_3` single-asset counterpart of [`adjust_amounts_by_lp_tokens`]
/// (`adjustAmountsByLPTokens` when `amount2 == std::nullopt`, `AMMHelpers.cpp:193-238`).
pub fn adjust_single_amount_by_lp_tokens(
    amount_balance: &STAmount,
    amount: &STAmount,
    lpt_amm_balance: &STAmount,
    lp_tokens: &STAmount,
    tfee: u16,
    is_deposit: IsDeposit,
    rules: &Rules,
) -> Result<(STAmount, STAmount), TxEngineError> {
    if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
        return Ok((*amount, *lp_tokens));
    }
    let lp_tokens_actual = adjust_lp_tokens(lpt_amm_balance, lp_tokens, is_deposit)?;
    if lp_tokens_actual.is_zero() {
        return Ok((
            STAmount::zero_for_issue(amount.issue()),
            STAmount::zero_for_issue(lp_tokens.issue()),
        ));
    }
    if lp_tokens_actual < *lp_tokens {
        let amount_actual = match is_deposit {
            IsDeposit::Yes => {
                let recomputed = amm_asset_in(
                    amount_balance,
                    lpt_amm_balance,
                    &lp_tokens_actual,
                    tfee,
                    rules,
                )?;
                if !rules.enabled(&feature_ids::FIX_AM_MV1_1) && recomputed > *amount {
                    *amount
                } else {
                    recomputed
                }
            }
            IsDeposit::No => amm_asset_out(
                amount_balance,
                lpt_amm_balance,
                &lp_tokens_actual,
                tfee,
                rules,
            )?,
        };
        return Ok((amount_actual, lp_tokens_actual));
    }
    Ok((*amount, lp_tokens_actual))
}

/// Converts a `Number` to `STAmount` matching `balance.issue()`, rounding according to `is_deposit` under `fixAMMv1_3`.
pub fn get_rounded_asset_cb<F1, F2>(
    rules: &Rules,
    no_round_cb: F1,
    balance: &STAmount,
    product_cb: F2,
    is_deposit: IsDeposit,
) -> Result<STAmount, TxEngineError>
where
    F1: FnOnce() -> Result<Number, TxEngineError>,
    F2: FnOnce(RoundingMode) -> Result<Number, TxEngineError>,
{
    if !rules.enabled(&feature_ids::FIX_AM_MV1_3) {
        return no_round_cb()?.to_stamount(balance.issue(), RoundingMode::ToNearest);
    }
    let rm = asset_rounding(is_deposit);
    let n = product_cb(rm)?;
    if is_deposit == IsDeposit::Yes {
        let mut res = n.to_stamount(balance.issue(), rm)?;
        if balance.is_native() || matches!(balance.issue(), Issue::Mpt { .. }) {
            // Integer assets already rounded up in `to_stamount(..., Upward)`
            let _ = &mut res;
        }
        Ok(res)
    } else {
        n.to_stamount(balance.issue(), rm)
    }
}

/// Computes `balance * frac` rounded for deposit/withdraw asset (`getRoundedAsset`, `AMMHelpers.cpp:289-302`).
pub fn get_rounded_asset(
    rules: &Rules,
    balance: &STAmount,
    frac: Number,
    is_deposit: IsDeposit,
) -> Result<STAmount, TxEngineError> {
    if !rules.enabled(&feature_ids::FIX_AM_MV1_3) {
        return (Number::from_amount(balance) * frac)
            .to_stamount(balance.issue(), RoundingMode::ToNearest);
    }
    let rm = asset_rounding(is_deposit);
    let prod = Number::from_amount(balance).mul_round(frac, rm)?;
    prod.to_stamount(balance.issue(), rm)
}

/// Computes `lpt_amm_balance * frac` rounded for LP token mint/burn (`getRoundedLPTokens`, `AMMHelpers.cpp`).
pub fn get_rounded_lp_tokens(
    rules: &Rules,
    lpt_amm_balance: &STAmount,
    frac: Number,
    is_deposit: IsDeposit,
) -> Result<STAmount, TxEngineError> {
    if !rules.enabled(&feature_ids::FIX_AM_MV1_3) {
        return (Number::from_amount(lpt_amm_balance) * frac)
            .to_stamount(lpt_amm_balance.issue(), RoundingMode::ToNearest);
    }
    let rm = lp_rounding(is_deposit);
    let tokens = Number::from_amount(lpt_amm_balance)
        .mul_round(frac, rm)?
        .to_stamount(lpt_amm_balance.issue(), rm)?;
    adjust_lp_tokens(lpt_amm_balance, &tokens, is_deposit)
}

/// Computes LP tokens via `product_cb` under directional LP rounding (`getRoundedLPTokens`).
pub fn get_rounded_lp_tokens_cb<F1, F2>(
    rules: &Rules,
    no_round_cb: F1,
    lpt_amm_balance: &STAmount,
    product_cb: F2,
    is_deposit: IsDeposit,
) -> Result<STAmount, TxEngineError>
where
    F1: FnOnce() -> Result<Number, TxEngineError>,
    F2: FnOnce(RoundingMode) -> Result<Number, TxEngineError>,
{
    if !rules.enabled(&feature_ids::FIX_AM_MV1_3) {
        return no_round_cb()?.to_stamount(lpt_amm_balance.issue(), RoundingMode::ToNearest);
    }
    let rm = lp_rounding(is_deposit);
    let tokens = product_cb(rm)?.to_stamount(lpt_amm_balance.issue(), rm)?;
    adjust_lp_tokens(lpt_amm_balance, &tokens, is_deposit)
}

/// Adjusts `(tokens, amount_deposit)` when `fixAMMv1_3` detects rounding asymmetry (`adjustAssetInByTokens`, `AMMHelpers.cpp:326-350`).
pub fn adjust_asset_in_by_tokens(
    rules: &Rules,
    balance: &STAmount,
    amount: &STAmount,
    lpt_amm_balance: &STAmount,
    tokens: &STAmount,
    tfee: u16,
) -> Result<(STAmount, STAmount), TxEngineError> {
    if !rules.enabled(&feature_ids::FIX_AM_MV1_3) {
        return Ok((*tokens, *amount));
    }
    let mut asset_adj = amm_asset_in(balance, lpt_amm_balance, tokens, tfee, rules)?;
    let mut tokens_adj = *tokens;
    if asset_adj > *amount {
        let diff = asset_adj.sub(amount)?;
        if diff >= *amount {
            return Ok((STAmount::zero_for_issue(tokens.issue()), *amount));
        }
        let adj_amount = amount.sub(&diff)?;
        let t = lp_tokens_out(balance, &adj_amount, lpt_amm_balance, tfee, rules)?;
        tokens_adj = adjust_lp_tokens(lpt_amm_balance, &t, IsDeposit::Yes)?;
        asset_adj = amm_asset_in(balance, lpt_amm_balance, &tokens_adj, tfee, rules)?;
    }
    Ok((
        tokens_adj,
        if *amount < asset_adj {
            *amount
        } else {
            asset_adj
        },
    ))
}

/// Adjusts `(tokens, amount_withdraw)` under `fixAMMv1_3` (`adjustAssetOutByTokens`, `AMMHelpers.cpp:352-376`).
pub fn adjust_asset_out_by_tokens(
    rules: &Rules,
    balance: &STAmount,
    amount: &STAmount,
    lpt_amm_balance: &STAmount,
    tokens: &STAmount,
    tfee: u16,
) -> Result<(STAmount, STAmount), TxEngineError> {
    if !rules.enabled(&feature_ids::FIX_AM_MV1_3) {
        return Ok((*tokens, *amount));
    }
    let mut asset_adj = amm_asset_out(balance, lpt_amm_balance, tokens, tfee, rules)?;
    let mut tokens_adj = *tokens;
    if asset_adj > *amount {
        let diff = asset_adj.sub(amount)?;
        if diff >= *amount {
            return Ok((STAmount::zero_for_issue(tokens.issue()), *amount));
        }
        let adj_amount = amount.sub(&diff)?;
        let t = lp_tokens_in(balance, &adj_amount, lpt_amm_balance, tfee, rules)?;
        tokens_adj = adjust_lp_tokens(lpt_amm_balance, &t, IsDeposit::No)?;
        asset_adj = amm_asset_out(balance, lpt_amm_balance, &tokens_adj, tfee, rules)?;
    }
    Ok((
        tokens_adj,
        if *amount < asset_adj {
            *amount
        } else {
            asset_adj
        },
    ))
}

/// Recomputes `tokens / lpt_amm_balance` under `fixAMMv1_3` (`adjustFracByTokens`, `AMMHelpers.cpp:380-388`).
#[must_use]
pub fn adjust_frac_by_tokens(
    rules: &Rules,
    lpt_amm_balance: &STAmount,
    tokens: &STAmount,
    frac: Number,
) -> Number {
    if !rules.enabled(&feature_ids::FIX_AM_MV1_3) {
        return frac;
    }
    Number::from_amount(tokens) / Number::from_amount(lpt_amm_balance)
}

/// Checks whether AMM precision loss (`sqrt(bal1 * bal2) < new_lp_tokens` beyond `1e-11`) occurred (`checkAMMPrecisionLoss`).
pub fn check_amm_precision_loss(
    bal1: &STAmount,
    bal2: &STAmount,
    new_lpt_balance: &STAmount,
) -> TER {
    if new_lpt_balance.is_zero() {
        return TER::TesSuccess;
    }
    let a1 = Number::from_amount(bal1);
    let a2 = Number::from_amount(bal2);
    let lpt = Number::from_amount(new_lpt_balance);
    let Ok(sqrt_prod) = (a1 * a2).sqrt() else {
        return TER::TecInternal;
    };
    if sqrt_prod >= lpt {
        return TER::TesSuccess;
    }
    let tol = Number::new(1, -11).unwrap_or(Number::ZERO);
    if within_relative_distance(sqrt_prod, lpt, tol) {
        TER::TesSuccess
    } else {
        TER::TecPrecisionLoss
    }
}

/// Returns current auction time slot `0..=19`, or `None` if expired (`Expiration <= parent_close_time`).
#[must_use]
pub fn amm_auction_time_slot(parent_close_time: u32, expiration: u32) -> Option<u32> {
    if expiration <= parent_close_time {
        return None;
    }
    let time_left = expiration - parent_close_time;
    if time_left > AUCTION_TOTAL_TIME_SECS {
        return None;
    }
    let elapsed = AUCTION_TOTAL_TIME_SECS - time_left;
    let slot = elapsed / AUCTION_TIME_SLOT_SECS;
    Some(slot.min(AUCTION_TIME_SLOTS - 1))
}

/// Computes AMM auction `computedPrice` in [`Number`] (`AMMBid.cpp:193, 318-327`).
///
/// - `time_slot == None` (unowned/expired) or `slot == 19`: `min_slot_price`
/// - `slot == 0`: `price * 1.05 + min_slot_price`
/// - `1..=18`: `price * 1.05 * (1 - ((slot + 1) / 20)^60) + min_slot_price`
pub fn amm_auction_computed_bid_price(
    current_price: Number,
    min_slot_price: Number,
    time_slot: Option<u32>,
) -> Result<Number, TxEngineError> {
    let one_point_05 = Number::new(105, -2)?;
    let computed = match time_slot {
        None => min_slot_price,
        Some(0) => current_price * one_point_05 + min_slot_price,
        Some(slot) if slot >= AUCTION_TIME_SLOTS - 1 => min_slot_price,
        Some(slot) => {
            let frac = Number::from_u64(u64::from(slot) + 1)
                / Number::from_u64(u64::from(AUCTION_TIME_SLOTS));
            let frac60 = frac.power_round(60, RoundingMode::ToNearest)?;
            current_price * one_point_05 * (Number::ONE - frac60) + min_slot_price
        }
    };
    Ok(computed)
}

/// Computes effective AMM auction bid price in [`Number`] (`AMMBid.cpp:257-263`),
/// enforcing the `LPTokenBalance / 2_500_000` floor after `computedPrice` when
/// `fixCleanup3_4_0` is enabled and `trading_fee == 0`.
pub fn amm_auction_effective_bid_price(
    lpt_bal: &STAmount,
    trading_fee: u16,
    current_price: &STAmount,
    time_slot: Option<u32>,
    rules: &Rules,
) -> Result<Number, TxEngineError> {
    let lpt_n = Number::from_amount(lpt_bal);
    let min_slot_price = (lpt_n * get_fee(trading_fee)) / Number::from_u64(25);
    let computed = amm_auction_computed_bid_price(
        Number::from_amount(current_price),
        min_slot_price,
        time_slot,
    )?;
    if rules.enabled(&feature_ids::FIX_CLEANUP3_4_0) && trading_fee == 0 {
        let floor = (lpt_n * get_fee(1)) / Number::from_u64(25);
        if floor > computed {
            return Ok(floor);
        }
    }
    Ok(computed)
}

/// Computes minimum AMM auction bid price in LP tokens (`minSlotPrice`, `AMMBid.cpp:250-327`).
///
/// - `time_slot == None` (unowned/expired) or `slot == 19`: `min_slot_price` (`LPTokenBalance * fee / 25`).
/// - `slot == 0`: `price * 1.05 + min_slot_price`
/// - `1..=18`: `price * 1.05 * (1 - ((slot + 1) / 20)^60) + min_slot_price`
pub fn amm_auction_bid_price(
    current_price: &STAmount,
    min_slot_price: &STAmount,
    time_slot: Option<u32>,
    lp_issue: Issue,
    _rules: &Rules,
) -> Result<STAmount, TxEngineError> {
    let computed = amm_auction_computed_bid_price(
        Number::from_amount(current_price),
        Number::from_amount(min_slot_price),
        time_slot,
    )?;
    computed.to_stamount(lp_issue, RoundingMode::ToNearest)
}

/// Returns the maximum representable positive [`STAmount`] for `issue` (`toMaxAmount`).
pub fn max_amount_for_issue(issue: Issue) -> Result<STAmount, TxEngineError> {
    match issue {
        Issue::Xrp => Ok(STAmount::xrp(K_MAX_NATIVE_N)?),
        Issue::Mpt { mpt_id } => Ok(STAmount::mpt(K_MAX_MP_TOKEN_AMOUNT, false, mpt_id)?),
        Issue::Iou { currency, issuer } => Ok(STAmount::iou_from_u64(
            MAX_IOU_MANTISSA,
            i32::from(MAX_IOU_EXP),
            false,
            currency,
            issuer,
        )?),
    }
}

/// Computes `swapAssetIn` for AMM constant-product swap (`AMMHelpers.h:397-442`).
///
/// Always rounds conservatively in favor of the AMM pool (maximizes pool product).
pub fn amm_swap_asset_in(
    pool_in: &STAmount,
    pool_out: &STAmount,
    asset_in: &STAmount,
    tfee: u16,
) -> Result<STAmount, TxEngineError> {
    if asset_in.is_zero() || asset_in.is_negative() {
        return Ok(STAmount::zero_for_issue(pool_out.issue()));
    }
    let p_in = Number::from_amount(pool_in);
    let p_out = Number::from_amount(pool_out);
    let a_in = Number::from_amount(asset_in);
    let numerator = p_in.mul_round(p_out, RoundingMode::Upward)?;
    let fee = Number::from_u16(tfee)
        .div_round(Number::from_u64(TRADING_FEE_DENOM), RoundingMode::Upward)?;
    let one_minus_fee = Number::ONE.sub_round(fee, RoundingMode::Downward)?;
    let fee_scaled_in = a_in.mul_round(one_minus_fee, RoundingMode::Downward)?;
    let denom = p_in.add_round(fee_scaled_in, RoundingMode::Downward)?;
    if denom <= Number::ZERO {
        return Ok(STAmount::zero_for_issue(pool_out.issue()));
    }
    let ratio = numerator.div_round(denom, RoundingMode::Upward)?;
    let swap_out = p_out.sub_round(ratio, RoundingMode::Downward)?;
    if swap_out <= Number::ZERO {
        return Ok(STAmount::zero_for_issue(pool_out.issue()));
    }
    swap_out.to_stamount(pool_out.issue(), RoundingMode::Downward)
}

/// Computes `swapAssetOut` for AMM constant-product swap (`AMMHelpers.h:456-501`).
///
/// Always rounds conservatively in favor of the AMM pool (maximizes pool product).
pub fn amm_swap_asset_out(
    pool_in: &STAmount,
    pool_out: &STAmount,
    asset_out: &STAmount,
    tfee: u16,
) -> Result<STAmount, TxEngineError> {
    if asset_out.is_zero() || asset_out.is_negative() {
        return Ok(STAmount::zero_for_issue(pool_in.issue()));
    }
    let p_in = Number::from_amount(pool_in);
    let p_out = Number::from_amount(pool_out);
    let a_out = Number::from_amount(asset_out);
    let numerator = p_in.mul_round(p_out, RoundingMode::Upward)?;
    let denom = p_out.sub_round(a_out, RoundingMode::Downward)?;
    if denom <= Number::ZERO {
        return max_amount_for_issue(pool_in.issue());
    }
    let ratio = numerator.div_round(denom, RoundingMode::Upward)?;
    let numerator2 = ratio.sub_round(p_in, RoundingMode::Upward)?;
    let fee = Number::from_u16(tfee)
        .div_round(Number::from_u64(TRADING_FEE_DENOM), RoundingMode::Upward)?;
    let one_minus_fee = Number::ONE.sub_round(fee, RoundingMode::Downward)?;
    let swap_in = numerator2.div_round(one_minus_fee, RoundingMode::Upward)?;
    if swap_in <= Number::ZERO {
        return Ok(STAmount::zero_for_issue(pool_in.issue()));
    }
    swap_in.to_stamount(pool_in.issue(), RoundingMode::Upward)
}

/// AMM swap-in matching `rippled` `AMMHelpers.h::swapAssetIn`, gating directional
/// pool-favoring rounding on `fixAMMv1_1`.
pub fn amm_swap_asset_in_with_fix(
    pool_in: &STAmount,
    pool_out: &STAmount,
    asset_in: &STAmount,
    tfee: u16,
    fix_amm_v1_1: bool,
) -> Result<STAmount, TxEngineError> {
    if fix_amm_v1_1 {
        return amm_swap_asset_in(pool_in, pool_out, asset_in, tfee);
    }
    if asset_in.is_zero() || asset_in.is_negative() {
        return Ok(STAmount::zero_for_issue(pool_out.issue()));
    }
    let p_in = Number::from_amount(pool_in);
    let p_out = Number::from_amount(pool_out);
    let a_in = Number::from_amount(asset_in);
    let denom = p_in + a_in * fee_mult(tfee);
    if denom <= Number::ZERO {
        return Ok(STAmount::zero_for_issue(pool_out.issue()));
    }
    let swap_out = p_out - (p_in * p_out).div_round(denom, RoundingMode::ToNearest)?;
    if swap_out <= Number::ZERO {
        return Ok(STAmount::zero_for_issue(pool_out.issue()));
    }
    let out_mode = if pool_out.is_integral() {
        RoundingMode::Downward
    } else {
        RoundingMode::ToNearest
    };
    swap_out.to_stamount(pool_out.issue(), out_mode)
}

/// AMM swap-out matching `rippled` `AMMHelpers.h::swapAssetOut`, gating directional
/// pool-favoring rounding on `fixAMMv1_1`.
pub fn amm_swap_asset_out_with_fix(
    pool_in: &STAmount,
    pool_out: &STAmount,
    asset_out: &STAmount,
    tfee: u16,
    fix_amm_v1_1: bool,
) -> Result<STAmount, TxEngineError> {
    if fix_amm_v1_1 {
        return amm_swap_asset_out(pool_in, pool_out, asset_out, tfee);
    }
    if asset_out.is_zero() || asset_out.is_negative() {
        return Ok(STAmount::zero_for_issue(pool_in.issue()));
    }
    let p_in = Number::from_amount(pool_in);
    let p_out = Number::from_amount(pool_out);
    let a_out = Number::from_amount(asset_out);
    let denom = p_out - a_out;
    if denom <= Number::ZERO {
        return amm_swap_asset_out(pool_in, pool_out, asset_out, tfee);
    }
    let ratio = (p_in * p_out).div_round(denom, RoundingMode::ToNearest)?;
    let swap_in = (ratio - p_in).div_round(fee_mult(tfee), RoundingMode::ToNearest)?;
    if swap_in <= Number::ZERO {
        return Ok(STAmount::zero_for_issue(pool_in.issue()));
    }
    let in_mode = if pool_in.is_integral() {
        RoundingMode::Upward
    } else {
        RoundingMode::ToNearest
    };
    swap_in.to_stamount(pool_in.issue(), in_mode)
}

/// Citardauq quadratic solver matching `rippled`'s `AMMHelpers.cpp:247-260`:
/// when `b > 0`, returns `2c / (-b - sqrt(b^2 - 4ac))` (positive root if `c < 0`);
/// when `b <= 0`, returns `2c / (-b + sqrt(b^2 - 4ac))` (smaller positive root if `c > 0`).
#[must_use]
pub fn solve_quadratic_eq_amm(a: Number, b: Number, c: Number) -> Option<Number> {
    let four = Number::from_u64(4);
    let d = b * b - four * a * c;
    if d < Number::ZERO {
        return None;
    }
    let sqrt_d = d.sqrt().ok()?;
    if b > Number::ZERO {
        let denom = (-b) - sqrt_d;
        if denom.is_zero() {
            return None;
        }
        Some((Number::TWO * c) / denom)
    } else {
        let denom = (-b) + sqrt_d;
        if denom.is_zero() {
            return None;
        }
        Some((Number::TWO * c) / denom)
    }
}

fn reduce_offer_number(amount: &STAmount) -> Result<Number, TxEngineError> {
    let pct = Number::new(9999, -4)?;
    Number::from_amount(amount).mul_round(pct, RoundingMode::TowardsZero)
}

/// Generates an AMM offer `(in, out)` to bring AMM spot price quality down to `target_rate`
/// or match `target_quality_key` (`changeSpotPriceQuality` in `AMMHelpers.h:198-370`).
///
/// `target_rate` is `STAmount::amount_from_quality(target_quality_key)` (`in / out`).
pub fn change_spot_price_quality(
    pool_in: &STAmount,
    pool_out: &STAmount,
    target_quality_key: u64,
    target_rate: &STAmount,
    tfee: u16,
    fix_amm_v1_1: bool,
) -> Result<Option<(STAmount, STAmount)>, TxEngineError> {
    if target_rate.is_zero() {
        return Ok(None);
    }
    let in_integral = matches!(pool_in.issue(), Issue::Xrp | Issue::Mpt { .. });
    let out_integral = matches!(pool_out.issue(), Issue::Xrp | Issue::Mpt { .. });
    let q_rate = Number::from_amount(target_rate);
    let f = fee_mult(tfee);
    let p_in = Number::from_amount(pool_in);
    let p_out = Number::from_amount(pool_out);

    let proposed = if out_integral && (!in_integral || q_rate >= Number::ONE) {
        // getAMMOfferStartWithTakerGets
        let a = Number::ONE;
        let b = p_in * (Number::ONE - Number::ONE / f) / q_rate - Number::TWO * p_out;
        let c = p_out * p_out - (p_in * p_out) / q_rate;
        let Some(mut n_gets) = solve_quadratic_eq_amm(a, b, c) else {
            return Ok(None);
        };
        if n_gets <= Number::ZERO {
            return Ok(None);
        }
        let n_gets_constraint = p_out - p_in / (q_rate * f);
        if n_gets_constraint <= Number::ZERO {
            return Ok(None);
        }
        if n_gets_constraint < n_gets {
            n_gets = n_gets_constraint;
        }
        let make_gets = |n: Number| -> Result<(STAmount, STAmount), TxEngineError> {
            let tg = n.to_stamount(pool_out.issue(), RoundingMode::Downward)?;
            if &tg >= pool_out {
                return Ok((
                    STAmount::zero_for_issue(pool_in.issue()),
                    STAmount::zero_for_issue(pool_out.issue()),
                ));
            }
            let tp = amm_swap_asset_out_with_fix(pool_in, pool_out, &tg, tfee, fix_amm_v1_1)?;
            Ok((tp, tg))
        };
        let mut amts = make_gets(n_gets)?;
        let q = STAmount::get_rate(&amts.1, &amts.0);
        if q == 0 || q > target_quality_key {
            let reduced = reduce_offer_number(&amts.1)?;
            if reduced > Number::ZERO {
                amts = make_gets(reduced)?;
            }
        }
        amts
    } else {
        // getAMMOfferStartWithTakerPays
        let a = f;
        let b = p_in * (Number::ONE + f);
        let c = p_in * p_in - p_in * p_out * q_rate;
        let Some(mut n_pays) = solve_quadratic_eq_amm(a, b, c) else {
            return Ok(None);
        };
        if n_pays <= Number::ZERO {
            return Ok(None);
        }
        let n_pays_constraint = p_out * q_rate - p_in / f;
        if n_pays_constraint <= Number::ZERO {
            return Ok(None);
        }
        if n_pays_constraint < n_pays {
            n_pays = n_pays_constraint;
        }
        let make_pays = |n: Number| -> Result<(STAmount, STAmount), TxEngineError> {
            let tp = n.to_stamount(pool_in.issue(), RoundingMode::Downward)?;
            let tg = amm_swap_asset_in_with_fix(pool_in, pool_out, &tp, tfee, fix_amm_v1_1)?;
            Ok((tp, tg))
        };
        let mut amts = make_pays(n_pays)?;
        let q = STAmount::get_rate(&amts.1, &amts.0);
        if q == 0 || q > target_quality_key {
            let reduced = reduce_offer_number(&amts.0)?;
            if reduced > Number::ZERO {
                amts = make_pays(reduced)?;
            }
        }
        amts
    };

    if proposed.0.is_zero() || proposed.1.is_zero() {
        return Ok(None);
    }
    let final_q = STAmount::get_rate(&proposed.1, &proposed.0);
    if final_q == 0 || final_q > target_quality_key {
        return Ok(None);
    }
    Ok(Some(proposed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_crypto::AccountId;

    #[test]
    fn ripesha_matches_crypto_account_id_from_public_key() {
        let mut pk = [0u8; 33];
        pk[0] = 0x02;
        for (i, b) in pk[1..].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        assert_eq!(ripesha(&pk), AccountId::from_public_key(&pk).0);
    }

    #[test]
    fn number_basic_arithmetic_and_sqrt_power() {
        let a = Number::from_u64(100);
        let b = Number::from_u64(25);
        assert_eq!((a + b).to_int128(RoundingMode::ToNearest).unwrap(), 125);
        assert_eq!((a - b).to_int128(RoundingMode::ToNearest).unwrap(), 75);
        assert_eq!((a * b).to_int128(RoundingMode::ToNearest).unwrap(), 2500);
        assert_eq!((a / b).to_int128(RoundingMode::ToNearest).unwrap(), 4);
        assert_eq!(
            a.sqrt()
                .unwrap()
                .to_int128(RoundingMode::ToNearest)
                .unwrap(),
            10
        );

        let two = Number::from_u64(2);
        let p = two.power_round(10, RoundingMode::ToNearest).unwrap();
        assert_eq!(p.to_int128(RoundingMode::ToNearest).unwrap(), 1024);

        let half = Number::ONE / Number::TWO;
        let half60 = half.power_round(60, RoundingMode::ToNearest).unwrap();
        assert!(half60 < Number::new(1, -17).unwrap());
    }

    #[test]
    fn lp_token_currency_prefix_and_symmetry() {
        let acct1 = AccountId([1u8; 20]);
        let acct2 = AccountId([2u8; 20]);
        let usd = Issue::Iou {
            currency: Currency::from_iso("USD").unwrap(),
            issuer: acct1,
        };
        let eur = Issue::Iou {
            currency: Currency::from_iso("EUR").unwrap(),
            issuer: acct2,
        };
        let c1 = lp_token_currency(&Issue::Xrp, &usd);
        let c2 = lp_token_currency(&usd, &Issue::Xrp);
        assert_eq!(c1, c2);
        assert_eq!(c1.as_bytes()[0], 0x03);

        let c3 = lp_token_currency(&usd, &eur);
        let c4 = lp_token_currency(&eur, &usd);
        assert_eq!(c3, c4);
        assert_eq!(c3.as_bytes()[0], 0x03);
    }

    #[test]
    fn amm_lp_tokens_and_single_deposit_formulas() {
        let rules = Rules::empty();
        let issuer = AccountId([7u8; 20]);
        let amm_acct = AccountId([9u8; 20]);
        let usd = Currency::from_iso("USD").unwrap();
        let xrp_1m = STAmount::xrp(1_000_000_000_000).unwrap();
        let usd_1m = STAmount::iou(1_000_000, 0, usd, issuer).unwrap();
        let lpt_iss = lp_token_issue(&Issue::Xrp, &usd_1m.issue(), amm_acct);
        let lpt = amm_lp_tokens(&xrp_1m, &usd_1m, lpt_iss, &rules).unwrap();
        // sqrt(1e12 * 1e6) = 1e9
        assert_eq!(
            Number::from_amount(&lpt)
                .to_int128(RoundingMode::ToNearest)
                .unwrap(),
            1_000_000_000
        );

        let dep_xrp = STAmount::xrp(100_000_000_000).unwrap();
        let minted = lp_tokens_out(&xrp_1m, &dep_xrp, &lpt, 0, &rules).unwrap();
        // sqrt(1.1) - 1 ≈ 0.04880884817 -> ~48_808_848 LP tokens
        let m_val = Number::from_amount(&minted)
            .to_int128(RoundingMode::ToNearest)
            .unwrap();
        assert!((m_val - 48_808_848).abs() <= 1, "minted={m_val}");

        // Withdraw inverse consistency with non-zero trading fee (tfee = 500 = 0.5%)
        let w_xrp = STAmount::xrp(50_000_000_000).unwrap();
        let burned = lp_tokens_in(&xrp_1m, &w_xrp, &lpt, 500, &rules).unwrap();
        let recovered = amm_asset_out(&xrp_1m, &lpt, &burned, 500, &rules).unwrap();
        let diff = (recovered.mantissa() as i128 - w_xrp.mantissa() as i128).abs();
        assert!(diff <= 2, "withdraw inverse diff={diff}");

        // Auction pricing slot 0 (1.05x + min) vs slot 19 (min)
        let prev = STAmount::iou(1_000, 0, Currency::from_iso("USD").unwrap(), issuer).unwrap();
        let min_p = STAmount::iou(10, 0, Currency::from_iso("USD").unwrap(), issuer).unwrap();
        let p0 = amm_auction_bid_price(&prev, &min_p, Some(0), prev.issue(), &rules).unwrap();
        let p19 = amm_auction_bid_price(&prev, &min_p, Some(19), prev.issue(), &rules).unwrap();
        assert_eq!(
            Number::from_amount(&p0)
                .to_int128(RoundingMode::ToNearest)
                .unwrap(),
            1_060
        );
        assert_eq!(p19, min_p);
    }

    #[test]
    fn add_round_delta_20_21_large_mantissa_opposite_sign_no_overflow() {
        // |a.mantissa| = 9_000_000_000_000_000_000 exceeds i128::MAX / (10^20) (~1.70e18),
        // which previously overflowed `sum * 10` when delta in {20, 21} and signs differed.
        let a_pos = Number::new(9_000_000_000_000_000_000, 0).unwrap();
        let a_neg = Number::new(-9_000_000_000_000_000_000, 0).unwrap();

        for exp in [-20_i32, -21_i32] {
            // Non-zero remainder after dividing by 10^(delta - 19): b.mantissa = 1_000_000_000_000_000_003
            let b_neg = Number::new(-1_000_000_000_000_000_003, exp).unwrap();
            let b_pos = Number::new(1_000_000_000_000_000_003, exp).unwrap();

            for mode in [
                RoundingMode::ToNearest,
                RoundingMode::TowardsZero,
                RoundingMode::Downward,
                RoundingMode::Upward,
            ] {
                let r1 = a_pos.add_round(b_neg, mode).unwrap();
                let r2 = a_neg.add_round(b_pos, mode).unwrap();
                assert!(!r1.is_negative());
                assert!(r2.is_negative());
                assert_eq!(r1.exponent(), 0);
                assert_eq!(r2.exponent(), 0);
                // Result must be within 1 ULP of a_pos / a_neg
                assert!(
                    (r1.mantissa() - a_pos.mantissa()).abs() <= 1,
                    "exp={exp} mode={mode:?} r1={r1:?}"
                );
                assert!(
                    (r2.mantissa() - a_neg.mantissa()).abs() <= 1,
                    "exp={exp} mode={mode:?} r2={r2:?}"
                );
            }

            // Downward on positive minus tiny must subtract 1 ULP; Upward on negative plus tiny must add 1 ULP
            let down = a_pos.add_round(b_neg, RoundingMode::Downward).unwrap();
            assert_eq!(down.mantissa(), 8_999_999_999_999_999_999);
            let up = a_neg.add_round(b_pos, RoundingMode::Upward).unwrap();
            assert_eq!(up.mantissa(), -8_999_999_999_999_999_999);
        }
    }

    #[test]
    fn single_asset_withdraw_pre_ammv1_3_adjusts_lp_tokens_downward() {
        // Reproduces diff-fuzz-rippled#17/tx002/AMMWithdraw/3E74919DAA34:
        // Pre-fixAMMv1_3 (`MantissaScale::Small`), `AMMWithdraw::withdraw` calls
        // `adjustAmountsByLPTokens` which calls `adjustLPTokens(..., IsDeposit::No)`
        // with Downward rounding, preventing a 1-ULP LP token over-burn.
        let _guard = NumberScaleGuard::set_scale(MantissaScale::Small);
        let rules = Rules::from_ids([feature_ids::AMM, feature_ids::FIX_UNIVERSAL_NUMBER]);
        let amm_acct = AccountId::from_bytes([0x6Du8; 20]);
        let lpt_cur = Currency::from_bytes([0x03u8; 20]);
        let bal = STAmount::xrp(65_999_999).unwrap();
        let amt = STAmount::xrp(10_000).unwrap();
        let lpt_bal = STAmount::iou(7_872_153_948_534_458, -11, lpt_cur, amm_acct).unwrap();
        let tfee = 476;

        let raw_tokens = lp_tokens_in(&bal, &amt, &lpt_bal, tfee, &rules).unwrap();
        let (amt_adj, tokens_adj) = adjust_single_amount_by_lp_tokens(
            &bal,
            &amt,
            &lpt_bal,
            &raw_tokens,
            tfee,
            IsDeposit::No,
            &rules,
        )
        .unwrap();

        assert_eq!(amt_adj, amt);
        assert!(tokens_adj < raw_tokens);
        let new_lpt = lpt_bal.sub(&tokens_adj).unwrap();
        assert_eq!(new_lpt.mantissa(), 7_871_556_127_929_232);
        assert_eq!(new_lpt.exponent(), -11);

        // With fixAMMv1_3 enabled, adjust_single_amount_by_lp_tokens is a no-op.
        let rules_v13 = Rules::from_ids([
            feature_ids::AMM,
            feature_ids::FIX_UNIVERSAL_NUMBER,
            feature_ids::FIX_AM_MV1_3,
        ]);
        let (amt_v13, tok_v13) = adjust_single_amount_by_lp_tokens(
            &bal,
            &amt,
            &lpt_bal,
            &raw_tokens,
            tfee,
            IsDeposit::No,
            &rules_v13,
        )
        .unwrap();
        assert_eq!(amt_v13, amt);
        assert_eq!(tok_v13, raw_tokens);
    }
}
