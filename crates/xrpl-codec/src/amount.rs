//! XRPL `Currency`, `Issue`, and `STAmount` binary codec and canonical arithmetic.
//!
//! Implements bit-exact `rippled` wire serialization and arithmetic:
//! - XRP (8B BE): zero = `0x4000_0000_0000_0000`, negative zero `0x0000_0000_0000_0000` rejected,
//!   `K_MAX_NATIVE_N = 100_000_000_000_000_000`.
//! - IOU (48B): zero = `0x8000_0000_0000_0000`, `exponent in [-96, 80]`,
//!   `mantissa in [10^15, 10^16 - 1]`, rejects `isXRP(currency)` / `isXRP(issuer)`.
//! - MPT (33B): `0x60`/`0x20` || 8B BE value || 24B `MPTID`.

use core::cmp::Ordering;
use core::fmt;
use core::str::FromStr;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use xrpl_crypto::AccountId;

use crate::error::CodecError;

/// Maximum XRP drops in circulation (`10^17`, 100 billion XRP).
pub const K_MAX_NATIVE_N: u64 = 100_000_000_000_000_000;

/// Legacy internal XRP bound (`9 * 10^18`).
pub const K_MAX_NATIVE: u64 = 9_000_000_000_000_000_000;

/// Maximum MPToken amount (`i64::MAX`).
pub const K_MAX_MP_TOKEN_AMOUNT: u64 = i64::MAX as u64;

/// Minimum canonical IOU mantissa (`10^15`).
pub const MIN_IOU_MANTISSA: u64 = 1_000_000_000_000_000;

/// Maximum canonical IOU mantissa (`10^16 - 1`).
pub const MAX_IOU_MANTISSA: u64 = 9_999_999_999_999_999;

/// Minimum canonical IOU exponent (`-96`).
pub const MIN_IOU_EXP: i16 = -96;

/// Maximum canonical IOU exponent (`80`).
pub const MAX_IOU_EXP: i16 = 80;

/// Wire bit 63: IOU issued currency flag (`0x8000_0000_0000_0000`).
pub const K_ISSUED_CURRENCY: u64 = 0x8000_0000_0000_0000;

/// Wire bit 62: positive sign flag (`0x4000_0000_0000_0000`).
pub const K_POSITIVE: u64 = 0x4000_0000_0000_0000;

/// Wire bit 61: MPToken flag (`0x2000_0000_0000_0000`).
pub const K_MP_TOKEN: u64 = 0x2000_0000_0000_0000;

/// Mask matching `rippled`'s `kValueMask` (`!(K_POSITIVE | K_MP_TOKEN)`), used when decoding
/// 8-byte XRP after confirming `K_ISSUED_CURRENCY == 0` and `K_MP_TOKEN == 0`.
///
/// Wire-encodable XRP drops are strictly `< K_MP_TOKEN` (61 bits, `<= 0x1FFF_FFFF_FFFF_FFFF`).
pub const K_VALUE_MASK: u64 = !(K_POSITIVE | K_MP_TOKEN);

const K_ISO_CHAR_SET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<>(){}[]|?!@#$%^&*";

const TEN_TO_14: u128 = 100_000_000_000_000;
const TEN_TO_14_M1: u128 = TEN_TO_14 - 1;
const TEN_TO_17: u128 = 100_000_000_000_000_000;
const SMALL_MIN_NUM_MANTISSA: u128 = 1_000_000_000_000_000; // 10^15
const SMALL_MAX_NUM_MANTISSA: u128 = 9_999_999_999_999_999; // 10^16 - 1
const TEN_TO_16: u128 = 10_000_000_000_000_000;
const MIN_NUM_MANTISSA: u128 = 1_000_000_000_000_000_000; // 10^18
const MAX_NUM_MANTISSA: u128 = 9_999_999_999_999_999_999; // 10^19 - 1
const TEN_TO_19: u128 = 10_000_000_000_000_000_000;

/// Mantissa scale and cusp-rounding mode for `STAmount`'s internal `DecimalNumber`
/// arithmetic, matching `rippled::MantissaRange::MantissaScale`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumberMantissaScale {
    /// 16-digit mantissa (`[10^15, 10^16 - 1]`), `CuspRoundingFix::Disabled`.
    Small,
    /// 19-digit mantissa (`[10^18, 10^19 - 1]`), `CuspRoundingFix::Disabled`.
    LargeLegacy,
    /// 19-digit mantissa (`[10^18, 10^19 - 1]`), `CuspRoundingFix::Enabled320`.
    Large320,
    /// 19-digit mantissa (`[10^18, 10^19 - 1]`), `CuspRoundingFix::Enabled330`.
    Large330,
}

std::thread_local! {
    static NUMBER_MANTISSA_SCALE: std::cell::Cell<NumberMantissaScale> =
        const { std::cell::Cell::new(NumberMantissaScale::LargeLegacy) };
}

/// Switches `STAmount` internal `DecimalNumber` arithmetic between `rippled`'s
/// `MantissaScale` modes, returning the previous setting.
pub fn set_number_mantissa_scale(scale: NumberMantissaScale) -> NumberMantissaScale {
    NUMBER_MANTISSA_SCALE.with(|c| c.replace(scale))
}

/// Switches `STAmount` internal `DecimalNumber` arithmetic between `rippled`'s
/// 16-digit `MantissaScale::Small` (`true`) and 19-digit `LargeLegacy` (`false`),
/// returning whether `Small` was previously active.
pub fn set_small_number_mantissa(small: bool) -> bool {
    let next = if small {
        NumberMantissaScale::Small
    } else {
        NumberMantissaScale::LargeLegacy
    };
    set_number_mantissa_scale(next) == NumberMantissaScale::Small
}

#[inline]
fn num_mantissa_bounds() -> (u128, u128, i64, u128) {
    if NUMBER_MANTISSA_SCALE.with(std::cell::Cell::get) == NumberMantissaScale::Small {
        (
            SMALL_MIN_NUM_MANTISSA,
            SMALL_MAX_NUM_MANTISSA,
            15,
            TEN_TO_16,
        )
    } else {
        (MIN_NUM_MANTISSA, MAX_NUM_MANTISSA, 18, TEN_TO_19)
    }
}

/// Rounding mode matching `rippled`'s `Number::RoundingMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundingMode {
    /// Round to nearest, ties to even.
    ToNearest,
    /// Round toward zero (truncate).
    TowardsZero,
    /// Round toward negative infinity.
    Downward,
    /// Round toward positive infinity.
    Upward,
}

/// 20-byte (160-bit) XRPL currency code (`Currency` / `UInt160`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Currency(pub [u8; 20]);

impl Currency {
    /// Native XRP currency (`0x00..00`).
    pub const XRP: Self = Self([0u8; 20]);

    /// `noCurrency()` sentinel (`0x00..01`, rendered as `"1"`).
    pub const NO_CURRENCY: Self =
        Self([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

    /// Disallowed ISO-encoded `"XRP"` currency (`badCurrency()` in `rippled`).
    pub const BAD_CURRENCY: Self = Self([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'X', b'R', b'P', 0, 0, 0, 0, 0,
    ]);

    /// Wraps a raw 20-byte array.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }

    /// Parses a 20-byte `Currency` from a slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CodecError> {
        if slice.len() != 20 {
            return Err(CodecError::InvalidValueLength {
                field: "Currency",
                expected: 20,
                actual: slice.len(),
            });
        }
        let mut bytes = [0u8; 20];
        bytes.copy_from_slice(slice);
        Ok(Self(bytes))
    }

    /// Returns the underlying 20-byte slice.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }

    /// Returns `true` if this is the native XRP currency (`[0; 20]`).
    #[must_use]
    pub fn is_xrp(&self) -> bool {
        self.0 == [0u8; 20]
    }

    /// Returns `true` if this is the ISO-encoded `"XRP"` `badCurrency()` sentinel.
    #[must_use]
    pub fn is_bad_currency(&self) -> bool {
        *self == Self::BAD_CURRENCY
    }

    /// Constructs a standard 3-character ASCII currency code at bytes `12..15`.
    ///
    /// Rejects `"XRP"` (`badCurrency()`) and characters outside `rippled`'s `kIsoCharSet`.
    pub fn from_iso(code: &str) -> Result<Self, CodecError> {
        let bytes = code.as_bytes();
        if bytes.len() != 3 || bytes == b"XRP" || !bytes.iter().all(|b| K_ISO_CHAR_SET.contains(b))
        {
            return Err(CodecError::InvalidCurrency(code.to_string()));
        }
        let mut out = [0u8; 20];
        out[12..15].copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Parses a 40-character hexadecimal non-standard currency code.
    pub fn from_hex(hex_str: &str) -> Result<Self, CodecError> {
        if hex_str.len() != 40 {
            return Err(CodecError::InvalidCurrency(hex_str.to_string()));
        }
        let mut out = [0u8; 20];
        hex::decode_to_slice(hex_str, &mut out)
            .map_err(|_| CodecError::InvalidCurrency(hex_str.to_string()))?;
        Ok(Self(out))
    }

    /// Returns the 3-character ISO code if this currency is a valid non-`"XRP"` standard code.
    #[must_use]
    pub fn as_iso(&self) -> Option<&str> {
        if self.0[..12] == [0u8; 12] && self.0[15..] == [0u8; 5] {
            let tri = &self.0[12..15];
            if tri != b"XRP" && tri.iter().all(|b| K_ISO_CHAR_SET.contains(b)) {
                return core::str::from_utf8(tri).ok();
            }
        }
        None
    }
}

impl FromStr for Currency {
    type Err = CodecError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() || s == "XRP" {
            return Ok(Self::XRP);
        }
        if s.len() == 3 {
            return Self::from_iso(s);
        }
        if s.len() == 40 {
            return Self::from_hex(s);
        }
        Err(CodecError::InvalidCurrency(s.to_string()))
    }
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_xrp() {
            f.write_str("XRP")
        } else if *self == Self::NO_CURRENCY {
            f.write_str("1")
        } else if let Some(iso) = self.as_iso() {
            f.write_str(iso)
        } else {
            f.write_str(&hex::encode_upper(self.0))
        }
    }
}

impl fmt::Debug for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Currency({self})")
    }
}

impl From<[u8; 20]> for Currency {
    fn from(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }
}

impl Serialize for Currency {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_string())
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for Currency {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            s.parse().map_err(de::Error::custom)
        } else {
            let bytes = <[u8; 20]>::deserialize(deserializer)?;
            Ok(Self(bytes))
        }
    }
}

/// XRPL asset identifier (`Asset` / `STIssue`): native XRP, an IOU `(Currency, Issuer)`, or an MPT (`[u8; 24]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Issue {
    /// Native XRP.
    Xrp,
    /// Issued currency + issuer account.
    Iou {
        /// 20-byte currency code (non-XRP).
        currency: Currency,
        /// 20-byte issuer account ID.
        issuer: AccountId,
    },
    /// Multi-purpose token (`MPTID`, 24 bytes = 4B BE sequence + 20B issuer).
    Mpt {
        /// 24-byte `MPTID`.
        mpt_id: [u8; 24],
    },
}

impl Issue {
    /// Constructs an IOU `Issue`, validating that `currency` and `issuer` are consistent.
    pub fn iou(currency: Currency, issuer: AccountId) -> Result<Self, CodecError> {
        if currency.is_xrp()
            || currency.is_bad_currency()
            || currency == Currency::NO_CURRENCY
            || issuer.is_zero()
            || issuer == AccountId::NO_ACCOUNT
        {
            return Err(CodecError::InvalidIssue("invalid IOU currency or issuer"));
        }
        Ok(Self::Iou { currency, issuer })
    }

    /// Constructs an `Issue::Mpt` from a 24-byte `MPTID`.
    #[must_use]
    pub const fn mpt(mpt_id: [u8; 24]) -> Self {
        Self::Mpt { mpt_id }
    }

    /// Encodes this `Issue` in `STI_ISSUE` wire format (20B XRP, 40B IOU, 44B MPT).
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), CodecError> {
        match self {
            Self::Xrp => out.extend_from_slice(&[0u8; 20]),
            Self::Iou { currency, issuer } => {
                if currency.is_xrp() || issuer.is_zero() || *issuer == AccountId::NO_ACCOUNT {
                    return Err(CodecError::InvalidIssue(
                        "currency and account native mismatch",
                    ));
                }
                out.extend_from_slice(currency.as_bytes());
                out.extend_from_slice(issuer.as_bytes());
            }
            Self::Mpt { mpt_id } => {
                if mpt_id[4..24] == [0u8; 20] {
                    return Err(CodecError::InvalidIssue(
                        "MPT issuer cannot be zero account",
                    ));
                }
                // STIssue::add: issuer (20B) || noAccount (20B) || seq (4B LE-on-wire)
                out.extend_from_slice(&mpt_id[4..24]);
                out.extend_from_slice(AccountId::NO_ACCOUNT.as_bytes());
                out.extend_from_slice(&[mpt_id[3], mpt_id[2], mpt_id[1], mpt_id[0]]);
            }
        }
        Ok(())
    }

    /// Decodes an `Issue` from `STI_ISSUE` wire bytes.
    pub fn decode(input: &mut &[u8]) -> Result<Self, CodecError> {
        if input.len() < 20 {
            return Err(CodecError::UnexpectedEof);
        }
        let (first20, rest) = input.split_at(20);
        *input = rest;

        let currency_or_account = Currency::from_slice(first20)?;
        if currency_or_account.is_xrp() {
            return Ok(Self::Xrp);
        }

        if input.len() < 20 {
            return Err(CodecError::UnexpectedEof);
        }
        let (second20, rest2) = input.split_at(20);
        *input = rest2;

        let account = AccountId::from_slice(second20)?;
        if account == AccountId::NO_ACCOUNT {
            if input.len() < 4 {
                return Err(CodecError::UnexpectedEof);
            }
            let (seq4, rest3) = input.split_at(4);
            *input = rest3;

            let mut mpt_id = [0u8; 24];
            mpt_id[0] = seq4[3];
            mpt_id[1] = seq4[2];
            mpt_id[2] = seq4[1];
            mpt_id[3] = seq4[0];
            mpt_id[4..24].copy_from_slice(first20);
            Ok(Self::Mpt { mpt_id })
        } else {
            if account.is_zero() {
                return Err(CodecError::InvalidIssue(
                    "currency and account native mismatch",
                ));
            }
            Ok(Self::Iou {
                currency: currency_or_account,
                issuer: account,
            })
        }
    }
}

/// Canonical IOU scalar value.
///
/// Invariant: either zero (`mantissa == 0, exponent == -100, negative == false`)
/// or `MIN_IOU_MANTISSA <= mantissa <= MAX_IOU_MANTISSA` and `MIN_IOU_EXP <= exponent <= MAX_IOU_EXP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IouValue {
    /// Canonical 16-digit mantissa (`0` or `10^15..=10^16-1`).
    pub mantissa: u64,
    /// Canonical base-10 exponent (`-100` for zero, or `-96..=80`).
    pub exponent: i16,
    /// Sign flag (always `false` for zero).
    pub negative: bool,
}

impl IouValue {
    /// Canonical IOU zero.
    pub const ZERO: Self = Self {
        mantissa: 0,
        exponent: -100,
        negative: false,
    };

    /// Returns `true` if the value is zero.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.mantissa == 0
    }
}

/// Canonical XRPL `STAmount` supporting native XRP drops, issued currencies (IOUs), and MPTokens.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum STAmount {
    /// Native XRP amount in drops (`1 XRP = 1_000_000 drops`).
    Xrp {
        /// Unsigned drop magnitude.
        drops: u64,
        /// Sign flag (always `false` for zero).
        negative: bool,
    },
    /// Issued currency (IOU) amount with canonical 16-digit mantissa and base-10 exponent.
    Iou {
        /// Canonical IOU mantissa, exponent, and sign.
        value: IouValue,
        /// 20-byte currency code.
        currency: Currency,
        /// 20-byte issuer `AccountId`.
        issuer: AccountId,
    },
    /// Multi-purpose token (`MPT`) integer amount.
    Mpt {
        /// Unsigned integer units.
        value: u64,
        /// Sign flag (always `false` for zero).
        negative: bool,
        /// 24-byte `MPTID`.
        mpt_id: [u8; 24],
    },
}

// ============================================================================
// High-precision 19-digit decimal Number (matching `rippled`'s `Number`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DecimalNumber {
    negative: bool,
    mantissa: u128, // 0 or [10^18, 10^19 - 1]
    exponent: i64,
}

impl DecimalNumber {
    const ZERO: Self = Self {
        negative: false,
        mantissa: 0,
        exponent: 0,
    };

    fn from_parts_with_round(
        negative: bool,
        mut mantissa: u128,
        mut exponent: i64,
        mut last_dropped: u8,
        mut sticky: bool,
        mode: RoundingMode,
    ) -> Result<Self, CodecError> {
        if mantissa == 0 && last_dropped == 0 && !sticky {
            return Ok(Self::ZERO);
        }
        let scale = NUMBER_MANTISSA_SCALE.with(std::cell::Cell::get);
        let (min_m, max_m, log_m, _) = num_mantissa_bounds();
        const K_MAX_REP: u128 = i64::MAX as u128;
        const K_MAX_REP_UP: u128 = ((K_MAX_REP / 10) + 1) * 10;
        let rep_limit = if scale == NumberMantissaScale::Large330 {
            K_MAX_REP_UP
        } else {
            K_MAX_REP
        };

        if mantissa > 0 {
            while mantissa < min_m {
                mantissa *= 10;
                if last_dropped != 0 {
                    mantissa += u128::from(last_dropped);
                    last_dropped = 0;
                }
                exponent = exponent.checked_sub(1).ok_or(CodecError::AmountOverflow)?;
            }
            while mantissa > max_m {
                sticky |= last_dropped != 0;
                last_dropped = (mantissa % 10) as u8;
                mantissa /= 10;
                exponent = exponent.checked_add(1).ok_or(CodecError::AmountOverflow)?;
            }
            // Match `rippled::doNormalize` (`Number.cpp:794-821`): under `Large`,
            // values above `repLimit` (`kMaxRep` for `LargeLegacy`/`Large320`,
            // `kMaxRepUp` for `Large330`) drop one digit before rounding so the
            // intermediate mantissa fits, then scale back into `[min_m, max_m]`.
            if mantissa > rep_limit {
                sticky |= last_dropped != 0;
                last_dropped = (mantissa % 10) as u8;
                mantissa /= 10;
                exponent = exponent.checked_add(1).ok_or(CodecError::AmountOverflow)?;
            }
        }

        if scale == NumberMantissaScale::Large330
            && (K_MAX_REP..K_MAX_REP_UP).contains(&mantissa)
            && !(mantissa == K_MAX_REP && last_dropped == 0 && !sticky)
        {
            // Match `rippled::Number::Guard::pushOverflow` + `doRoundUp` for
            // `Enabled330` (`Number.cpp:447-500, 567-633`): values in
            // `(kMaxRep, kMaxRepUp)` (and `kMaxRep` with non-empty guard) round
            // directly to `kMaxRep` or `kMaxRepUp`.
            let round_up = match mode {
                RoundingMode::ToNearest => {
                    mantissa == K_MAX_REP + 2 || (mantissa == K_MAX_REP + 1 && last_dropped >= 5)
                }
                RoundingMode::Upward => !negative,
                RoundingMode::Downward => negative,
                RoundingMode::TowardsZero => false,
            };
            mantissa = if round_up { K_MAX_REP_UP } else { K_MAX_REP };
        } else {
            let round_away = should_round_away(negative, mantissa, last_dropped, sticky, mode);
            if round_away {
                if mantissa == 0 {
                    mantissa = min_m;
                    exponent = exponent
                        .checked_sub(log_m)
                        .ok_or(CodecError::AmountOverflow)?;
                } else if matches!(
                    scale,
                    NumberMantissaScale::Large320 | NumberMantissaScale::Large330
                ) && (mantissa >= max_m || mantissa >= K_MAX_REP)
                {
                    // Match `doRoundUp` (`Number.cpp:587-612`): when incrementing
                    // would exceed `maxMantissa` or `kMaxRep`, drop a digit and
                    // re-round once instead of incrementing and truncating.
                    sticky |= last_dropped != 0;
                    last_dropped = (mantissa % 10) as u8;
                    mantissa /= 10;
                    exponent = exponent.checked_add(1).ok_or(CodecError::AmountOverflow)?;
                    if should_round_away(negative, mantissa, last_dropped, sticky, mode) {
                        mantissa += 1;
                    }
                } else {
                    mantissa += 1;
                    if mantissa > max_m || mantissa > K_MAX_REP {
                        mantissa /= 10;
                        exponent = exponent.checked_add(1).ok_or(CodecError::AmountOverflow)?;
                    }
                }
            }
        }

        if mantissa > 0 && mantissa < min_m {
            mantissa *= 10;
            exponent = exponent.checked_sub(1).ok_or(CodecError::AmountOverflow)?;
        }

        if mantissa == 0 {
            Ok(Self::ZERO)
        } else {
            Ok(Self {
                negative,
                mantissa,
                exponent,
            })
        }
    }

    fn from_amount(amt: &STAmount) -> Self {
        match amt {
            STAmount::Xrp { drops, negative } => {
                if *drops == 0 {
                    Self::ZERO
                } else {
                    Self::from_parts_with_round(
                        *negative,
                        u128::from(*drops),
                        0,
                        0,
                        false,
                        RoundingMode::ToNearest,
                    )
                    .expect("XRP drops fit in DecimalNumber")
                }
            }
            STAmount::Iou { value, .. } => {
                if value.is_zero() {
                    Self::ZERO
                } else {
                    Self::from_parts_with_round(
                        value.negative,
                        u128::from(value.mantissa),
                        i64::from(value.exponent),
                        0,
                        false,
                        RoundingMode::ToNearest,
                    )
                    .expect("canonical IOU fits in DecimalNumber")
                }
            }
            STAmount::Mpt {
                value, negative, ..
            } => {
                if *value == 0 {
                    Self::ZERO
                } else {
                    Self::from_parts_with_round(
                        *negative,
                        u128::from(*value),
                        0,
                        0,
                        false,
                        RoundingMode::ToNearest,
                    )
                    .expect("MPT value fits in DecimalNumber")
                }
            }
        }
    }

    fn add(self, other: Self, mode: RoundingMode) -> Result<Self, CodecError> {
        if other.mantissa == 0 {
            return Ok(self);
        }
        if self.mantissa == 0 {
            return Ok(other);
        }
        if self.negative != other.negative
            && self.mantissa == other.mantissa
            && self.exponent == other.exponent
        {
            return Ok(Self::ZERO);
        }

        if NUMBER_MANTISSA_SCALE.with(std::cell::Cell::get) == NumberMantissaScale::Small {
            return self.add_small_guard(other, mode);
        }

        // Order so `big` has the larger exponent (or larger mantissa if equal).
        let (big, small) = if self.exponent >= other.exponent {
            (self, other)
        } else {
            (other, self)
        };

        let diff = big.exponent.saturating_sub(small.exponent);
        // If difference > 25, `small` is tiny relative to `big` (only sticky sign matters).
        if diff > 25 {
            let same_sign = big.negative == small.negative;
            if same_sign {
                // Adding a tiny same-sign epsilon: sticky=true, last_dropped=0
                return Self::from_parts_with_round(
                    big.negative,
                    big.mantissa,
                    big.exponent,
                    0,
                    true,
                    mode,
                );
            } else {
                // Subtracting a tiny opposite-sign epsilon: borrow 1 from lowest digit.
                // Represent big.mantissa * 10 - 1 with sticky = true (since epsilon < 0.1 ULP).
                let mut m = big.mantissa * 10 - 1;
                let mut exp = big
                    .exponent
                    .checked_sub(1)
                    .ok_or(CodecError::AmountOverflow)?;
                let last_dropped = (m % 10) as u8;
                m /= 10;
                exp = exp.checked_add(1).ok_or(CodecError::AmountOverflow)?;
                let (min_m, max_m, _, _) = num_mantissa_bounds();
                if m < min_m {
                    m = max_m;
                    exp = exp.checked_sub(1).ok_or(CodecError::AmountOverflow)?;
                }
                return Self::from_parts_with_round(big.negative, m, exp, last_dropped, true, mode);
            }
        }

        // Shift `small` down by `diff` digits, keeping 2 guard digits + sticky bit!
        // We compute in scale of `big.exponent - 2` (2 guard digits = * 100).
        let mut s_m = small.mantissa;
        let mut s_sticky = false;

        let big_scaled: i128 = (big.mantissa as i128) * 100 * if big.negative { -1 } else { 1 };
        let small_scaled_abs: u128 = if diff == 0 {
            s_m * 100
        } else if diff == 1 {
            s_m * 10
        } else {
            // diff >= 2: divide s_m by 10^(diff - 2)
            let shift = diff - 2;
            for _ in 0..shift {
                if s_m == 0 {
                    break;
                }
                if s_m % 10 != 0 {
                    s_sticky = true;
                }
                s_m /= 10;
            }
            s_m
        };

        let small_scaled: i128 = (small_scaled_abs as i128) * if small.negative { -1 } else { 1 };
        let sum = big_scaled + small_scaled;

        if sum == 0 && !s_sticky {
            return Ok(Self::ZERO);
        }

        let (res_neg, res_abs, final_sticky, borrow_guard) = if !s_sticky {
            (sum < 0, sum.unsigned_abs(), false, 0u128)
        } else {
            let eps_neg = small.negative;
            if sum == 0 {
                (eps_neg, 0, true, 0)
            } else if (sum < 0) == eps_neg {
                (sum < 0, sum.unsigned_abs(), true, 0)
            } else {
                (sum < 0, sum.unsigned_abs() - 1, true, 9)
            }
        };

        let (mant, exp, ld, st) = if borrow_guard != 0 {
            let m = res_abs * 10 + borrow_guard;
            let e = big
                .exponent
                .checked_sub(3)
                .ok_or(CodecError::AmountOverflow)?;
            (m, e, 0u8, final_sticky)
        } else {
            let e = big
                .exponent
                .checked_sub(2)
                .ok_or(CodecError::AmountOverflow)?;
            (res_abs, e, 0u8, final_sticky)
        };

        Self::from_parts_with_round(res_neg, mant, exp, ld, st, mode)
    }

    /// Mirrors `rippled`'s `Number::operator+=` (`Number.cpp:920-1129`) under
    /// `MantissaScale::Small` (`CuspRoundingFix::Disabled`): aligns exponents by
    /// shifting only the smaller-exponent operand into a 16-nibble + sticky
    /// `Guard`, without expanding the larger-exponent mantissa.
    fn add_small_guard(self, other: Self, mode: RoundingMode) -> Result<Self, CodecError> {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum GuardRound {
            Down,
            Even,
            Up,
        }

        struct SmallGuard {
            digits: u64,
            xbit: bool,
            sbit: bool,
        }

        impl SmallGuard {
            const fn new() -> Self {
                Self {
                    digits: 0,
                    xbit: false,
                    sbit: false,
                }
            }

            fn push(&mut self, d: u8) {
                self.xbit |= (self.digits & 0xF) != 0;
                self.digits >>= 4;
                self.digits |= u64::from(d & 0xF) << 60;
            }

            fn pop(&mut self) -> u8 {
                let d = ((self.digits & 0xF000_0000_0000_0000) >> 60) as u8;
                self.digits <<= 4;
                d
            }

            const fn empty(&self) -> bool {
                self.digits == 0 && !self.xbit
            }

            fn do_drop_digit(&mut self, m: &mut u128, e: &mut i64) {
                self.push((*m % 10) as u8);
                *m /= 10;
                *e += 1;
            }

            fn do_drop_digit_with_target(&mut self, m: &mut u128, e: &mut i64, target_e: i64) {
                while *e < target_e {
                    if *m == 0 && self.digits == 0 {
                        *e = target_e;
                        return;
                    }
                    self.do_drop_digit(m, e);
                }
            }

            fn round(&self, mode: RoundingMode) -> GuardRound {
                match mode {
                    RoundingMode::TowardsZero => GuardRound::Down,
                    RoundingMode::Downward if !self.sbit => GuardRound::Down,
                    RoundingMode::Upward if self.sbit => GuardRound::Down,
                    RoundingMode::Downward | RoundingMode::Upward => {
                        if self.empty() {
                            GuardRound::Down
                        } else {
                            GuardRound::Up
                        }
                    }
                    RoundingMode::ToNearest => {
                        if self.digits > 0x5000_0000_0000_0000 {
                            GuardRound::Up
                        } else if self.digits < 0x5000_0000_0000_0000 {
                            GuardRound::Down
                        } else if self.xbit {
                            GuardRound::Up
                        } else {
                            GuardRound::Even
                        }
                    }
                }
            }
        }

        let mut xn = self.negative;
        let mut xm = self.mantissa;
        let mut xe = self.exponent;

        let yn = other.negative;
        let mut ym = other.mantissa;
        let mut ye = other.exponent;
        let mut g = SmallGuard::new();

        if xe < ye {
            if xn {
                g.sbit = true;
            }
            g.do_drop_digit_with_target(&mut xm, &mut xe, ye);
        } else if xe > ye {
            if yn {
                g.sbit = true;
            }
            g.do_drop_digit_with_target(&mut ym, &mut ye, xe);
        }

        if xn == yn {
            xm += ym;
            if xm > SMALL_MAX_NUM_MANTISSA {
                g.do_drop_digit(&mut xm, &mut xe);
            }
            let r = g.round(mode);
            if r == GuardRound::Up || (r == GuardRound::Even && (xm & 1) == 1) {
                xm += 1;
                if xm > SMALL_MAX_NUM_MANTISSA {
                    xm /= 10;
                    xe = xe.checked_add(1).ok_or(CodecError::AmountOverflow)?;
                }
            }
        } else {
            if xm > ym {
                xm -= ym;
            } else {
                xm = ym - xm;
                xe = ye;
                xn = yn;
            }
            while xm < SMALL_MIN_NUM_MANTISSA {
                xm *= 10;
                xm -= u128::from(g.pop());
                xe = xe.checked_sub(1).ok_or(CodecError::AmountOverflow)?;
            }
            let r = g.round(mode);
            if r == GuardRound::Up || (r == GuardRound::Even && (xm & 1) == 1) {
                xm -= 1;
                if xm < SMALL_MIN_NUM_MANTISSA {
                    xm *= 10;
                    xe = xe.checked_sub(1).ok_or(CodecError::AmountOverflow)?;
                }
            }
        }

        if xm < SMALL_MIN_NUM_MANTISSA {
            xm *= 10;
            xe = xe.checked_sub(1).ok_or(CodecError::AmountOverflow)?;
        }

        Ok(Self {
            negative: xn,
            mantissa: xm,
            exponent: xe,
        })
    }

    fn mul(self, other: Self, mode: RoundingMode) -> Result<Self, CodecError> {
        if self.mantissa == 0 || other.mantissa == 0 {
            return Ok(Self::ZERO);
        }
        let neg = self.negative != other.negative;
        let prod = self.mantissa * other.mantissa; // < 10^38 < u128::MAX
        let exp = self
            .exponent
            .checked_add(other.exponent)
            .ok_or(CodecError::AmountOverflow)?;
        Self::from_parts_with_round(neg, prod, exp, 0, false, mode)
    }

    fn div(self, other: Self, mode: RoundingMode) -> Result<Self, CodecError> {
        if other.mantissa == 0 {
            return Err(CodecError::DivisionByZero);
        }
        if self.mantissa == 0 {
            return Ok(Self::ZERO);
        }
        let neg = self.negative != other.negative;
        let (_, max_m, log_m, ten_to_log_p1) = num_mantissa_bounds();
        let scaled = self.mantissa * ten_to_log_p1; // < 10^38 < u128::MAX
        let mut q = scaled / other.mantissa;
        let rem = scaled % other.mantissa;
        let mut exp = self
            .exponent
            .checked_sub(other.exponent)
            .and_then(|v| v.checked_sub(log_m + 1))
            .ok_or(CodecError::AmountOverflow)?;

        let (last_dropped, sticky) = if q > max_m {
            let ld = (q % 10) as u8;
            q /= 10;
            exp = exp.checked_add(1).ok_or(CodecError::AmountOverflow)?;
            (ld, rem != 0)
        } else {
            let rem10 = rem * 10;
            let ld = (rem10 / other.mantissa) as u8;
            let st = !rem10.is_multiple_of(other.mantissa);
            (ld, st)
        };

        Self::from_parts_with_round(neg, q, exp, last_dropped, sticky, mode)
    }

    fn to_iou_value(self, mode: RoundingMode) -> Result<IouValue, CodecError> {
        if self.mantissa == 0 {
            return Ok(IouValue::ZERO);
        }
        let mut m = self.mantissa;
        let mut exp = self.exponent;
        let mut last_dropped: u8 = 0;
        let mut sticky = false;

        while m > u128::from(MAX_IOU_MANTISSA) {
            sticky |= last_dropped != 0;
            last_dropped = (m % 10) as u8;
            m /= 10;
            exp = exp.checked_add(1).ok_or(CodecError::AmountOverflow)?;
        }
        while m < u128::from(MIN_IOU_MANTISSA) {
            m *= 10;
            exp = exp.checked_sub(1).ok_or(CodecError::AmountOverflow)?;
        }

        if should_round_away(self.negative, m, last_dropped, sticky, mode) {
            m += 1;
            if m > u128::from(MAX_IOU_MANTISSA) {
                m /= 10;
                exp = exp.checked_add(1).ok_or(CodecError::AmountOverflow)?;
            }
        }

        if exp > i64::from(MAX_IOU_EXP) {
            return Err(CodecError::AmountOverflow);
        }
        if exp < i64::from(MIN_IOU_EXP) || m == 0 {
            return Ok(IouValue::ZERO);
        }

        Ok(IouValue {
            mantissa: m as u64,
            exponent: exp as i16,
            negative: self.negative,
        })
    }

    fn to_integral_u64(self, max_val: u64, mode: RoundingMode) -> Result<(u64, bool), CodecError> {
        if self.mantissa == 0 {
            return Ok((0, false));
        }
        if self.exponent <= -20 {
            let round_away = matches!(
                (mode, self.negative),
                (RoundingMode::Upward, false) | (RoundingMode::Downward, true)
            );
            return Ok(if round_away {
                (1, self.negative)
            } else {
                (0, false)
            });
        }
        if self.exponent > 20 {
            return Err(CodecError::AmountOverflow);
        }

        let mut m = self.mantissa;
        let mut exp = self.exponent;
        let mut last_dropped: u8 = 0;
        let mut sticky = false;

        while exp < 0 && m > 0 {
            sticky |= last_dropped != 0;
            last_dropped = (m % 10) as u8;
            m /= 10;
            exp += 1;
        }
        if exp < 0 {
            sticky |= last_dropped != 0;
            last_dropped = 0;
            exp = 0;
        }

        while exp > 0 {
            m = m.checked_mul(10).ok_or(CodecError::AmountOverflow)?;
            if m > u128::from(max_val) * 10 {
                return Err(CodecError::AmountOverflow);
            }
            exp -= 1;
        }

        if should_round_away(self.negative, m, last_dropped, sticky, mode) {
            m += 1;
        }

        if m == 0 {
            return Ok((0, false));
        }
        if m > u128::from(max_val) {
            return Err(CodecError::AmountOverflow);
        }
        Ok((m as u64, self.negative))
    }
}

#[inline]
fn should_round_away(
    negative: bool,
    mantissa: u128,
    last_dropped: u8,
    sticky: bool,
    mode: RoundingMode,
) -> bool {
    match mode {
        RoundingMode::TowardsZero => false,
        RoundingMode::Upward => !negative && (last_dropped != 0 || sticky),
        RoundingMode::Downward => negative && (last_dropped != 0 || sticky),
        RoundingMode::ToNearest => {
            last_dropped > 5 || (last_dropped == 5 && (sticky || (mantissa % 2 == 1)))
        }
    }
}

/// Canonicalizes an unnormalized IOU `(negative, mantissa, exponent)` into `IouValue`.
///
/// Scales `mantissa` directly into `[10^15, 10^16 - 1]` in a single rounding step.
/// Flushes `mantissa == 0` or normalized `exponent < -96` to `IouValue::ZERO`;
/// errors with `AmountOverflow` if normalized `exponent > 80`.
pub fn canonicalize_iou(
    negative: bool,
    mantissa: u128,
    exponent: i32,
) -> Result<IouValue, CodecError> {
    canonicalize_iou_with_mode(negative, mantissa, exponent, RoundingMode::ToNearest)
}

fn canonicalize_iou_with_mode(
    negative: bool,
    mantissa: u128,
    exponent: i32,
    mode: RoundingMode,
) -> Result<IouValue, CodecError> {
    canonicalize_iou_parts(negative, mantissa, i64::from(exponent), 0, false, mode)
}

fn canonicalize_iou_parts(
    negative: bool,
    mut mantissa: u128,
    mut exponent: i64,
    mut last_dropped: u8,
    mut sticky: bool,
    mode: RoundingMode,
) -> Result<IouValue, CodecError> {
    if mantissa == 0 && last_dropped == 0 && !sticky {
        return Ok(IouValue::ZERO);
    }

    if mantissa > 0 {
        while mantissa < u128::from(MIN_IOU_MANTISSA) {
            mantissa *= 10;
            if last_dropped != 0 {
                mantissa += u128::from(last_dropped);
                last_dropped = 0;
            }
            exponent = exponent.checked_sub(1).ok_or(CodecError::AmountOverflow)?;
        }
        while mantissa > u128::from(MAX_IOU_MANTISSA) {
            sticky |= last_dropped != 0;
            last_dropped = (mantissa % 10) as u8;
            mantissa /= 10;
            exponent = exponent.checked_add(1).ok_or(CodecError::AmountOverflow)?;
        }
    }

    if should_round_away(negative, mantissa, last_dropped, sticky, mode) {
        if mantissa == 0 {
            mantissa = u128::from(MIN_IOU_MANTISSA);
            exponent = exponent.checked_sub(15).ok_or(CodecError::AmountOverflow)?;
        } else {
            mantissa += 1;
            if mantissa > u128::from(MAX_IOU_MANTISSA) {
                mantissa /= 10;
                exponent = exponent.checked_add(1).ok_or(CodecError::AmountOverflow)?;
            }
        }
    }

    if exponent > i64::from(MAX_IOU_EXP) {
        return Err(CodecError::AmountOverflow);
    }
    if exponent < i64::from(MIN_IOU_EXP) || mantissa == 0 {
        return Ok(IouValue::ZERO);
    }

    Ok(IouValue {
        mantissa: mantissa as u64,
        exponent: exponent as i16,
        negative,
    })
}

impl STAmount {
    /// Returns canonical zero XRP (`drops = 0, negative = false`).
    #[must_use]
    pub const fn zero_xrp() -> Self {
        Self::Xrp {
            drops: 0,
            negative: false,
        }
    }

    /// Constructs a non-negative XRP `STAmount` in drops (`drops < K_MP_TOKEN`, 61-bit wire limit).
    pub fn xrp(drops: u64) -> Result<Self, CodecError> {
        if drops >= K_MP_TOKEN {
            return Err(CodecError::InvalidAmount(
                "XRP drops exceed 61-bit wire range",
            ));
        }
        Ok(Self::Xrp {
            drops,
            negative: false,
        })
    }

    /// Constructs a signed XRP `STAmount` from `i64` drops (`abs(drops) < K_MP_TOKEN`).
    pub fn xrp_signed(drops: i64) -> Result<Self, CodecError> {
        if drops == i64::MIN {
            return Err(CodecError::AmountOverflow);
        }
        let abs = drops.unsigned_abs();
        if abs >= K_MP_TOKEN {
            return Err(CodecError::InvalidAmount(
                "XRP drops exceed 61-bit wire range",
            ));
        }
        if abs == 0 {
            Ok(Self::zero_xrp())
        } else {
            Ok(Self::Xrp {
                drops: abs,
                negative: drops < 0,
            })
        }
    }

    /// Constructs a signed XRP `STAmount` from magnitude and sign (`drops < K_MP_TOKEN`).
    pub(crate) fn xrp_from_parts(drops: u64, negative: bool) -> Result<Self, CodecError> {
        if drops >= K_MP_TOKEN {
            return Err(CodecError::InvalidAmount(
                "XRP drops exceed 61-bit wire range",
            ));
        }
        if drops == 0 {
            Ok(Self::zero_xrp())
        } else {
            Ok(Self::Xrp { drops, negative })
        }
    }

    /// Constructs canonical zero IOU for `(currency, issuer)`.
    pub fn zero_iou(currency: Currency, issuer: AccountId) -> Result<Self, CodecError> {
        if currency.is_xrp() {
            return Err(CodecError::InvalidAmount("IOU cannot use XRP currency"));
        }
        if currency.is_bad_currency() {
            return Err(CodecError::InvalidAmount("IOU cannot use badCurrency"));
        }
        Ok(Self::Iou {
            value: IouValue::ZERO,
            currency,
            issuer,
        })
    }

    /// Constructs a canonicalized IOU `STAmount` from signed `i128` mantissa and `i32` exponent.
    pub fn iou(
        mantissa: i128,
        exponent: i32,
        currency: Currency,
        issuer: AccountId,
    ) -> Result<Self, CodecError> {
        if currency.is_xrp() {
            return Err(CodecError::InvalidAmount("IOU cannot use XRP currency"));
        }
        if currency.is_bad_currency() {
            return Err(CodecError::InvalidAmount("IOU cannot use badCurrency"));
        }
        let negative = mantissa < 0;
        let abs_m = mantissa.unsigned_abs();
        let value = canonicalize_iou(negative, abs_m, exponent)?;
        Ok(Self::Iou {
            value,
            currency,
            issuer,
        })
    }

    /// Constructs a canonicalized IOU `STAmount` from unsigned `u64` mantissa, `i32` exponent, and sign.
    pub fn iou_from_u64(
        mantissa: u64,
        exponent: i32,
        negative: bool,
        currency: Currency,
        issuer: AccountId,
    ) -> Result<Self, CodecError> {
        if currency.is_xrp() {
            return Err(CodecError::InvalidAmount("IOU cannot use XRP currency"));
        }
        if currency.is_bad_currency() {
            return Err(CodecError::InvalidAmount("IOU cannot use badCurrency"));
        }
        let value = canonicalize_iou(negative, u128::from(mantissa), exponent)?;
        Ok(Self::Iou {
            value,
            currency,
            issuer,
        })
    }

    /// Constructs an MPT `STAmount`.
    pub fn mpt(value: u64, negative: bool, mpt_id: [u8; 24]) -> Result<Self, CodecError> {
        if value > K_MAX_MP_TOKEN_AMOUNT {
            return Err(CodecError::InvalidAmount("MPT amount exceeds i64::MAX"));
        }
        Ok(Self::Mpt {
            value,
            negative: if value == 0 { false } else { negative },
            mpt_id,
        })
    }

    /// Returns `true` if this is native XRP.
    #[must_use]
    pub const fn is_native(&self) -> bool {
        matches!(self, Self::Xrp { .. })
    }

    /// Returns `true` if this is an integral type (`Xrp` or `Mpt`).
    #[must_use]
    pub const fn is_integral(&self) -> bool {
        matches!(self, Self::Xrp { .. } | Self::Mpt { .. })
    }

    /// Returns `true` if this amount is zero.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        match self {
            Self::Xrp { drops, .. } => *drops == 0,
            Self::Iou { value, .. } => value.is_zero(),
            Self::Mpt { value, .. } => *value == 0,
        }
    }

    /// Returns `true` if this amount is strictly negative.
    #[must_use]
    pub const fn is_negative(&self) -> bool {
        match self {
            Self::Xrp { drops, negative } => *drops != 0 && *negative,
            Self::Iou { value, .. } => !value.is_zero() && value.negative,
            Self::Mpt {
                value, negative, ..
            } => *value != 0 && *negative,
        }
    }

    /// Returns `-1` if negative, `0` if zero, `1` if positive.
    #[must_use]
    pub const fn signum(&self) -> i8 {
        if self.is_zero() {
            0
        } else if self.is_negative() {
            -1
        } else {
            1
        }
    }

    /// Returns the mantissa/drops magnitude (`u64`).
    #[must_use]
    pub const fn mantissa(&self) -> u64 {
        match self {
            Self::Xrp { drops, .. } => *drops,
            Self::Iou { value, .. } => value.mantissa,
            Self::Mpt { value, .. } => *value,
        }
    }

    /// Returns the base-10 exponent (`0` for XRP/MPT, `-100` for zero IOU, `-96..=80` for non-zero IOU).
    #[must_use]
    pub const fn exponent(&self) -> i16 {
        match self {
            Self::Xrp { .. } | Self::Mpt { .. } => 0,
            Self::Iou { value, .. } => value.exponent,
        }
    }

    /// Returns `true` if a native XRP amount is within the legal ledger cap (`<= K_MAX_NATIVE_N`).
    #[must_use]
    pub const fn is_legal_net(&self) -> bool {
        match self {
            Self::Xrp { drops, .. } => *drops <= K_MAX_NATIVE_N,
            _ => true,
        }
    }

    /// Returns `true` if an MPT amount is within `K_MAX_MP_TOKEN_AMOUNT`.
    #[must_use]
    pub const fn is_legal_mpt(&self) -> bool {
        match self {
            Self::Mpt { value, .. } => *value <= K_MAX_MP_TOKEN_AMOUNT,
            _ => true,
        }
    }

    /// Returns the `Currency` for XRP (`Currency::XRP`) or IOU, or `None` for MPT.
    #[must_use]
    pub const fn currency(&self) -> Option<Currency> {
        match self {
            Self::Xrp { .. } => Some(Currency::XRP),
            Self::Iou { currency, .. } => Some(*currency),
            Self::Mpt { .. } => None,
        }
    }

    /// Returns the `Issue` corresponding to this amount's asset.
    #[must_use]
    pub const fn issue(&self) -> Issue {
        match self {
            Self::Xrp { .. } => Issue::Xrp,
            Self::Iou {
                currency, issuer, ..
            } => Issue::Iou {
                currency: *currency,
                issuer: *issuer,
            },
            Self::Mpt { mpt_id, .. } => Issue::Mpt { mpt_id: *mpt_id },
        }
    }

    /// Returns `true` if `self` and `other` are comparable per `rippled`'s `areComparable`.
    ///
    /// Note: For IOU amounts, `rippled` compares `currency` and ignores `issuer`.
    #[must_use]
    pub fn are_comparable(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Xrp { .. }, Self::Xrp { .. }) => true,
            (Self::Iou { currency: c1, .. }, Self::Iou { currency: c2, .. }) => c1 == c2,
            (Self::Mpt { mpt_id: m1, .. }, Self::Mpt { mpt_id: m2, .. }) => m1 == m2,
            _ => false,
        }
    }

    /// Re-canonicalizes this `STAmount`.
    pub fn canonicalize(&self) -> Result<Self, CodecError> {
        match *self {
            Self::Xrp { drops, negative } => Self::xrp_from_parts(drops, negative),
            Self::Iou {
                value,
                currency,
                issuer,
            } => {
                let c = canonicalize_iou(
                    value.negative,
                    u128::from(value.mantissa),
                    i32::from(value.exponent),
                )?;
                Ok(Self::Iou {
                    value: c,
                    currency,
                    issuer,
                })
            }
            Self::Mpt {
                value,
                negative,
                mpt_id,
            } => Self::mpt(value, negative, mpt_id),
        }
    }

    /// Encodes this `STAmount` to canonical XRPL wire bytes (8B XRP, 48B IOU, or 33B MPT).
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), CodecError> {
        match self {
            Self::Xrp { drops, negative } => {
                if *drops >= K_MP_TOKEN {
                    return Err(CodecError::InvalidAmount(
                        "XRP drops out of 61-bit wire range",
                    ));
                }
                let wire = if *drops == 0 || !*negative {
                    *drops | K_POSITIVE
                } else {
                    *drops
                };
                out.extend_from_slice(&wire.to_be_bytes());
            }
            Self::Iou {
                value,
                currency,
                issuer,
            } => {
                if currency.is_xrp() || issuer.is_zero() {
                    return Err(CodecError::InvalidAmount(
                        "IOU wire encoding requires non-zero currency and issuer",
                    ));
                }
                let header: u64 = if value.is_zero() {
                    K_ISSUED_CURRENCY
                } else {
                    if !(MIN_IOU_MANTISSA..=MAX_IOU_MANTISSA).contains(&value.mantissa)
                        || !(MIN_IOU_EXP..=MAX_IOU_EXP).contains(&value.exponent)
                    {
                        return Err(CodecError::InvalidAmount(
                            "IOU mantissa or exponent out of canonical bounds",
                        ));
                    }
                    let biased = (i64::from(value.exponent) + 97) as u64;
                    let sign_bit = if value.negative { 0u64 } else { 256u64 };
                    let top10 = 512u64 | sign_bit | biased;
                    (top10 << 54) | value.mantissa
                };
                out.extend_from_slice(&header.to_be_bytes());
                out.extend_from_slice(currency.as_bytes());
                out.extend_from_slice(issuer.as_bytes());
            }
            Self::Mpt {
                value,
                negative,
                mpt_id,
            } => {
                if *value > K_MAX_MP_TOKEN_AMOUNT {
                    return Err(CodecError::InvalidAmount(
                        "MPT amount exceeds K_MAX_MP_TOKEN_AMOUNT",
                    ));
                }
                let mut tag = (K_MP_TOKEN >> 56) as u8;
                if *value == 0 || !*negative {
                    tag |= (K_POSITIVE >> 56) as u8;
                }
                out.push(tag);
                out.extend_from_slice(&value.to_be_bytes());
                out.extend_from_slice(mpt_id);
            }
        }
        Ok(())
    }

    /// Decodes an `STAmount` from canonical XRPL wire bytes.
    pub fn decode(input: &mut &[u8]) -> Result<Self, CodecError> {
        if input.len() < 8 {
            return Err(CodecError::UnexpectedEof);
        }
        let (hdr_bytes, rest) = input.split_at(8);
        *input = rest;
        let value = u64::from_be_bytes(hdr_bytes.try_into().unwrap());

        if (value & K_ISSUED_CURRENCY) == 0 {
            if (value & K_MP_TOKEN) != 0 {
                // 33B MPT: 1B header (msb of `value`), 8B u64 value, 24B MPTID
                if input.len() < 25 {
                    return Err(CodecError::UnexpectedEof);
                }
                let header_tag = hdr_bytes[0];
                if header_tag != 0x60 && header_tag != 0x20 {
                    return Err(CodecError::InvalidAmount("non-canonical MPT header byte"));
                }
                let negative = (value & K_POSITIVE) == 0;
                let (&low_byte, rest2) = input.split_first().ok_or(CodecError::UnexpectedEof)?;
                let mpt_val = (value << 8) | u64::from(low_byte);
                if mpt_val > K_MAX_MP_TOKEN_AMOUNT {
                    return Err(CodecError::InvalidAmount("MPT amount exceeds i64::MAX"));
                }
                if mpt_val == 0 && negative {
                    return Err(CodecError::InvalidAmount(
                        "negative MPT zero is not canonical",
                    ));
                }
                let (mpt_bytes, rest3) = rest2.split_at(24);
                *input = rest3;
                let mut mpt_id = [0u8; 24];
                mpt_id.copy_from_slice(mpt_bytes);
                return Ok(Self::Mpt {
                    value: mpt_val,
                    negative,
                    mpt_id,
                });
            }

            // 8B XRP
            if (value & K_POSITIVE) != 0 {
                return Ok(Self::Xrp {
                    drops: value & K_VALUE_MASK,
                    negative: false,
                });
            }
            if value == 0 {
                return Err(CodecError::InvalidAmount("negative zero is not canonical"));
            }
            return Ok(Self::Xrp {
                drops: value & K_VALUE_MASK,
                negative: true,
            });
        }

        // 48B IOU
        if input.len() < 40 {
            return Err(CodecError::UnexpectedEof);
        }
        let (curr_bytes, rest2) = input.split_at(20);
        let (iss_bytes, rest3) = rest2.split_at(20);
        *input = rest3;

        let currency = Currency::from_slice(curr_bytes)?;
        if currency.is_xrp() {
            return Err(CodecError::InvalidAmount("invalid native currency"));
        }
        let issuer = AccountId::from_slice(iss_bytes)?;
        if issuer.is_zero() {
            return Err(CodecError::InvalidAmount("invalid native account"));
        }

        let offset_bits = (value >> 54) as i32;
        let mantissa = value & !(1023u64 << 54);

        if mantissa != 0 {
            let negative = (offset_bits & 256) == 0;
            let exponent = (offset_bits & 255) - 97;
            if !(MIN_IOU_MANTISSA..=MAX_IOU_MANTISSA).contains(&mantissa)
                || !(i32::from(MIN_IOU_EXP)..=i32::from(MAX_IOU_EXP)).contains(&exponent)
            {
                return Err(CodecError::InvalidAmount("invalid currency value"));
            }
            Ok(Self::Iou {
                value: IouValue {
                    mantissa,
                    exponent: exponent as i16,
                    negative,
                },
                currency,
                issuer,
            })
        } else {
            if offset_bits != 512 {
                return Err(CodecError::InvalidAmount("invalid currency value"));
            }
            Ok(Self::Iou {
                value: IouValue::ZERO,
                currency,
                issuer,
            })
        }
    }

    /// Negates this `STAmount` (zero remains non-negative).
    #[must_use]
    pub const fn neg(&self) -> Self {
        if self.is_zero() {
            return *self;
        }
        match *self {
            Self::Xrp { drops, negative } => Self::Xrp {
                drops,
                negative: !negative,
            },
            Self::Iou {
                mut value,
                currency,
                issuer,
            } => {
                value.negative = !value.negative;
                Self::Iou {
                    value,
                    currency,
                    issuer,
                }
            }
            Self::Mpt {
                value,
                negative,
                mpt_id,
            } => Self::Mpt {
                value,
                negative: !negative,
                mpt_id,
            },
        }
    }

    /// Returns the absolute value of this `STAmount`.
    #[must_use]
    pub const fn abs(&self) -> Self {
        if self.is_negative() {
            self.neg()
        } else {
            *self
        }
    }

    /// Adds two comparable `STAmount`s, inheriting `self`'s asset/issuer.
    pub fn add(&self, other: &Self) -> Result<Self, CodecError> {
        self.add_with_mode(other, RoundingMode::ToNearest)
    }

    fn add_with_mode(&self, other: &Self, mode: RoundingMode) -> Result<Self, CodecError> {
        if !self.are_comparable(other) {
            return Err(CodecError::IncomparableAmounts);
        }
        match (*self, *other) {
            (
                Self::Xrp {
                    drops: d1,
                    negative: n1,
                },
                Self::Xrp {
                    drops: d2,
                    negative: n2,
                },
            ) => {
                let s1 = signed_u64_to_i128(d1, n1);
                let s2 = signed_u64_to_i128(d2, n2);
                let sum = s1 + s2;
                let abs = sum.unsigned_abs();
                if abs >= u128::from(K_MP_TOKEN) {
                    return Err(CodecError::AmountOverflow);
                }
                Ok(Self::Xrp {
                    drops: abs as u64,
                    negative: sum < 0,
                })
            }
            (
                Self::Iou {
                    value: v1,
                    currency,
                    issuer,
                },
                Self::Iou { value: v2, .. },
            ) => {
                if v2.is_zero() {
                    return Ok(*self);
                }
                if v1.is_zero() {
                    return Ok(Self::Iou {
                        value: v2,
                        currency,
                        issuer,
                    });
                }
                let n1 = DecimalNumber::from_amount(self);
                let n2 = DecimalNumber::from_amount(other);
                let sum = n1.add(n2, mode)?;
                let value = sum.to_iou_value(mode)?;
                Ok(Self::Iou {
                    value,
                    currency,
                    issuer,
                })
            }
            (
                Self::Mpt {
                    value: v1,
                    negative: n1,
                    mpt_id,
                },
                Self::Mpt {
                    value: v2,
                    negative: n2,
                    ..
                },
            ) => {
                let s1 = signed_u64_to_i128(v1, n1);
                let s2 = signed_u64_to_i128(v2, n2);
                let sum = s1 + s2;
                let abs = sum.unsigned_abs();
                if abs > u128::from(K_MAX_MP_TOKEN_AMOUNT) {
                    return Err(CodecError::AmountOverflow);
                }
                Ok(Self::Mpt {
                    value: abs as u64,
                    negative: sum < 0,
                    mpt_id,
                })
            }
            _ => Err(CodecError::IncomparableAmounts),
        }
    }

    /// Subtracts `other` from `self`, inheriting `self`'s asset/issuer.
    pub fn sub(&self, other: &Self) -> Result<Self, CodecError> {
        self.add(&other.neg())
    }

    /// Multiplies `self * other` into `result_asset` (defaults to `self`'s `Issue`).
    ///
    /// Pass `Some(Issue::Xrp)` or `Some(Issue::Iou { .. })` or `None` to inherit `self`'s issue.
    pub fn mul(&self, other: &Self, result_asset: Option<Issue>) -> Result<Self, CodecError> {
        let target = result_asset.unwrap_or_else(|| self.issue());
        if self.is_zero() || other.is_zero() {
            return Ok(Self::zero_for_issue(target));
        }

        if self.is_native() && other.is_native() && matches!(target, Issue::Xrp) {
            if self.is_negative() || other.is_negative() {
                return Err(CodecError::AmountOverflow);
            }
            let v1 = self.mantissa();
            let v2 = other.mantissa();
            let min_v = v1.min(v2);
            let max_v = v1.max(v2);
            if min_v > 3_000_000_000 || ((max_v >> 32) * min_v) > 2_095_475_792 {
                return Err(CodecError::AmountOverflow);
            }
            let prod = min_v * max_v;
            if prod > K_MAX_NATIVE {
                return Err(CodecError::AmountOverflow);
            }
            return Ok(Self::Xrp {
                drops: prod,
                negative: false,
            });
        }

        if matches!(self, Self::Mpt { .. })
            && matches!(other, Self::Mpt { .. })
            && matches!(target, Issue::Mpt { .. })
        {
            let v1 = self.mantissa();
            let v2 = other.mantissa();
            let min_v = v1.min(v2);
            let max_v = v1.max(v2);
            if min_v > 3_037_000_499 || ((max_v >> 32) * min_v) > 2_147_483_648 {
                return Err(CodecError::AmountOverflow);
            }
            let prod = min_v * max_v;
            let neg = self.is_negative() != other.is_negative();
            return Self::mpt(
                prod,
                neg,
                match target {
                    Issue::Mpt { mpt_id } => mpt_id,
                    _ => unreachable!(),
                },
            );
        }

        let n1 = DecimalNumber::from_amount(self);
        let n2 = DecimalNumber::from_amount(other);
        let prod = n1.mul(n2, RoundingMode::ToNearest)?;
        from_decimal_number(target, prod, RoundingMode::ToNearest)
    }

    /// Divides `self / other` into `result_asset` (defaults to `self`'s `Issue`), matching `rippled::divide`.
    pub fn div(&self, other: &Self, result_asset: Option<Issue>) -> Result<Self, CodecError> {
        let target = result_asset.unwrap_or_else(|| self.issue());
        if other.is_zero() {
            return Err(CodecError::DivisionByZero);
        }
        if self.is_zero() {
            return Ok(Self::zero_for_issue(target));
        }

        if matches!(target, Issue::Mpt { .. })
            || matches!(self, Self::Mpt { .. })
            || matches!(other, Self::Mpt { .. })
        {
            let n1 = DecimalNumber::from_amount(self);
            let n2 = DecimalNumber::from_amount(other);
            let q = n1.div(n2, RoundingMode::ToNearest)?;
            return from_decimal_number(target, q, RoundingMode::ToNearest);
        }

        let (mut num_val, mut num_offset) = integral_or_iou_parts(self);
        let (mut den_val, mut den_offset) = integral_or_iou_parts(other);

        if self.is_integral() {
            while num_val < u128::from(MIN_IOU_MANTISSA) {
                num_val *= 10;
                num_offset -= 1;
            }
        }
        if other.is_integral() {
            while den_val < u128::from(MIN_IOU_MANTISSA) {
                den_val *= 10;
                den_offset -= 1;
            }
        }

        let quot_128 = (num_val * TEN_TO_17) / den_val;
        if quot_128 > u128::from(u64::MAX) {
            return Err(CodecError::AmountOverflow);
        }
        let mut quotient = quot_128 as u64;
        let mut offset = num_offset - den_offset - 17;

        // Match rippled (STAmount.cpp:1277-1282, MPTokensV2): drop a digit before `+ 5`
        // when `quotient > i64::MAX - 5` so the value cannot wrap or exceed signed range.
        if quotient > (i64::MAX as u64) - 5 {
            quotient /= 10;
            offset += 1;
        }

        let neg = self.is_negative() != other.is_negative();
        from_raw_parts(
            target,
            u128::from(quotient) + 5,
            offset,
            neg,
            RoundingMode::ToNearest,
        )
    }

    /// Multiplies `self * other` with directed rounding (`round_up` = away from zero when positive).
    pub fn mul_round(
        &self,
        other: &Self,
        result_asset: Option<Issue>,
        round_up: bool,
    ) -> Result<Self, CodecError> {
        self.mul_round_impl(other, result_asset, round_up, false)
    }

    /// Strict variant of `mul_round` matching `rippled::mulRoundStrict`.
    pub fn mul_round_strict(
        &self,
        other: &Self,
        result_asset: Option<Issue>,
        round_up: bool,
    ) -> Result<Self, CodecError> {
        self.mul_round_impl(other, result_asset, round_up, true)
    }

    fn mul_round_impl(
        &self,
        other: &Self,
        result_asset: Option<Issue>,
        round_up: bool,
        strict: bool,
    ) -> Result<Self, CodecError> {
        let target = result_asset.unwrap_or_else(|| self.issue());
        if self.is_zero() || other.is_zero() {
            return Ok(Self::zero_for_issue(target));
        }
        if (self.is_native() && other.is_native() && matches!(target, Issue::Xrp))
            || (matches!(self, Self::Mpt { .. })
                && matches!(other, Self::Mpt { .. })
                && matches!(target, Issue::Mpt { .. }))
        {
            return self.mul(other, Some(target));
        }

        let result_negative = self.is_negative() != other.is_negative();
        if matches!(target, Issue::Mpt { .. })
            || matches!(self, Self::Mpt { .. })
            || matches!(other, Self::Mpt { .. })
        {
            let mode = directed_round_mode(result_negative, round_up);
            let n1 = DecimalNumber::from_amount(self);
            let n2 = DecimalNumber::from_amount(other);
            let r = n1.mul(n2, mode)?;
            return round_number_result(target, result_negative, round_up, r);
        }

        let (mut v1, mut o1) = integral_or_iou_parts(self);
        let (mut v2, mut o2) = integral_or_iou_parts(other);
        if self.is_integral() {
            while v1 < u128::from(MIN_IOU_MANTISSA) {
                v1 *= 10;
                o1 -= 1;
            }
        }
        if other.is_integral() {
            while v2 < u128::from(MIN_IOU_MANTISSA) {
                v2 *= 10;
                o2 -= 1;
            }
        }

        let round_away = result_negative != round_up;
        let add_bias = if round_away { TEN_TO_14_M1 } else { 0 };
        let prod_128 = ((v1 * v2) + add_bias) / TEN_TO_14;
        if prod_128 > u128::from(u64::MAX) {
            return Err(CodecError::AmountOverflow);
        }
        let mut amount = prod_128 as u64;
        let mut offset = o1 + o2 + 14;

        let target_integral = !matches!(target, Issue::Iou { .. });
        if round_away {
            if strict {
                canonicalize_round_strict(target_integral, &mut amount, &mut offset, round_up);
            } else {
                canonicalize_round_legacy(target_integral, &mut amount, &mut offset);
            }
        }

        let final_mode = if strict {
            RoundingMode::TowardsZero
        } else {
            RoundingMode::ToNearest
        };
        let mut res = from_raw_parts(
            target,
            u128::from(amount),
            offset,
            result_negative,
            final_mode,
        )?;
        if round_up && !result_negative && res.is_zero() {
            res = smallest_positive_for_issue(target);
        }
        Ok(res)
    }

    /// Divides `self / other` with directed rounding (`round_up` = away from zero when positive).
    pub fn div_round(
        &self,
        other: &Self,
        result_asset: Option<Issue>,
        round_up: bool,
    ) -> Result<Self, CodecError> {
        self.div_round_impl(other, result_asset, round_up, false)
    }

    /// Strict variant of `div_round` matching `rippled::divRoundStrict`.
    pub fn div_round_strict(
        &self,
        other: &Self,
        result_asset: Option<Issue>,
        round_up: bool,
    ) -> Result<Self, CodecError> {
        self.div_round_impl(other, result_asset, round_up, true)
    }

    fn div_round_impl(
        &self,
        other: &Self,
        result_asset: Option<Issue>,
        round_up: bool,
        strict: bool,
    ) -> Result<Self, CodecError> {
        let target = result_asset.unwrap_or_else(|| self.issue());
        if other.is_zero() {
            return Err(CodecError::DivisionByZero);
        }
        if self.is_zero() {
            return Ok(Self::zero_for_issue(target));
        }

        let result_negative = self.is_negative() != other.is_negative();
        if matches!(target, Issue::Mpt { .. })
            || matches!(self, Self::Mpt { .. })
            || matches!(other, Self::Mpt { .. })
        {
            let mode = directed_round_mode(result_negative, round_up);
            let n1 = DecimalNumber::from_amount(self);
            let n2 = DecimalNumber::from_amount(other);
            let r = n1.div(n2, mode)?;
            return round_number_result(target, result_negative, round_up, r);
        }

        let (mut num_val, mut num_offset) = integral_or_iou_parts(self);
        let (mut den_val, mut den_offset) = integral_or_iou_parts(other);
        if self.is_integral() {
            while num_val < u128::from(MIN_IOU_MANTISSA) {
                num_val *= 10;
                num_offset -= 1;
            }
        }
        if other.is_integral() {
            while den_val < u128::from(MIN_IOU_MANTISSA) {
                den_val *= 10;
                den_offset -= 1;
            }
        }

        let round_away = result_negative != round_up;
        let add_bias = if round_away { den_val - 1 } else { 0 };
        let quot_128 = ((num_val * TEN_TO_17) + add_bias) / den_val;
        if quot_128 > u128::from(u64::MAX) {
            return Err(CodecError::AmountOverflow);
        }
        let mut amount = quot_128 as u64;
        let mut offset = num_offset - den_offset - 17;

        let target_integral = !matches!(target, Issue::Iou { .. });
        if round_away {
            canonicalize_round_legacy(target_integral, &mut amount, &mut offset);
        }

        let final_mode = if strict {
            directed_round_mode(result_negative, round_up)
        } else {
            RoundingMode::ToNearest
        };
        let mut res = from_raw_parts(
            target,
            u128::from(amount),
            offset,
            result_negative,
            final_mode,
        )?;
        if round_up && !result_negative && res.is_zero() {
            res = smallest_positive_for_issue(target);
        }
        Ok(res)
    }

    /// Computes DEX offer book quality key `getRate(offer_out, offer_in)` (`offer_in / offer_out`).
    ///
    /// Returns `0` if `offer_out` is zero, rate underflows to zero, or overflows.
    #[must_use]
    pub fn get_rate(offer_out: &Self, offer_in: &Self) -> u64 {
        if offer_out.is_zero() {
            return 0;
        }
        let no_issue = Issue::Iou {
            currency: Currency::NO_CURRENCY,
            issuer: AccountId::ZERO,
        };
        // Use Number path for large integral numerators/denominators (matching MPTokensV2/fixCleanup)
        // and standard divide otherwise: note `divide` already handles both cleanly,
        // wait: for `dust` / `largeMpt` or `one` / `hugeXrp` in STAmount_test.cpp:1503-1525,
        // `rippled` RPC/post-amendment uses `Number{offer_in} / Number{offer_out}` when overflow would occur on legacy path!
        let Ok(r) = offer_in.div(offer_out, Some(no_issue)) else {
            return 0;
        };
        if r.is_zero() {
            return 0;
        }
        let exp = (i64::from(r.exponent()) + 100) as u64;
        (exp << 56) | r.mantissa()
    }

    /// Reconstructs an IOU (`noCurrency`) `STAmount` from a 64-bit offer directory quality key.
    pub fn amount_from_quality(rate: u64) -> Result<Self, CodecError> {
        if rate == 0 {
            return Ok(Self::Iou {
                value: IouValue::ZERO,
                currency: Currency::NO_CURRENCY,
                issuer: AccountId::ZERO,
            });
        }
        let mantissa = rate & !(255u64 << 56);
        let exponent = ((rate >> 56) as i32) - 100;
        Self::iou_from_u64(
            mantissa,
            exponent,
            false,
            Currency::NO_CURRENCY,
            AccountId::ZERO,
        )
    }

    /// Rounds this `STAmount` to the given base-10 `scale` using `rounding` (matching `rippled::roundToScale`).
    pub fn round_to_scale(&self, scale: i32, rounding: RoundingMode) -> Result<Self, CodecError> {
        if self.is_integral() || self.is_zero() || i32::from(self.exponent()) >= scale {
            return Ok(*self);
        }
        let (currency, issuer) = match *self {
            Self::Iou {
                currency, issuer, ..
            } => (currency, issuer),
            _ => unreachable!(),
        };
        let reference = Self::iou_from_u64(
            MIN_IOU_MANTISSA,
            scale,
            self.is_negative(),
            currency,
            issuer,
        )?;
        let sum = self.add_with_mode(&reference, rounding)?;
        sum.add_with_mode(&reference.neg(), rounding)
    }

    /// Returns `true` if `round_to_scale(*self, scale, RoundingMode::ToNearest)` equals zero.
    #[must_use]
    pub fn is_zero_at_scale(&self, scale: i32) -> bool {
        self.round_to_scale(scale, RoundingMode::ToNearest)
            .map(|v| v.is_zero())
            .unwrap_or(false)
    }

    /// Returns a zero `STAmount` for the given `Issue`.
    #[must_use]
    pub const fn zero_for_issue(issue: Issue) -> Self {
        match issue {
            Issue::Xrp => Self::zero_xrp(),
            Issue::Iou { currency, issuer } => Self::Iou {
                value: IouValue::ZERO,
                currency,
                issuer,
            },
            Issue::Mpt { mpt_id } => Self::Mpt {
                value: 0,
                negative: false,
                mpt_id,
            },
        }
    }

    /// Formats the numeric value string matching `rippled`'s `STAmount::getText()`.
    #[must_use]
    pub fn value_text(&self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let raw = self.mantissa().to_string();
        let mut ret = String::new();
        if self.is_negative() {
            ret.push('-');
        }
        let exp = self.exponent();
        let scientific = exp != 0 && !(-25..=-5).contains(&exp);
        if self.is_integral() || scientific {
            ret.push_str(&raw);
            if scientific {
                ret.push('e');
                ret.push_str(&exp.to_string());
            }
            return ret;
        }

        // Fixed-point decimal formatting for IOU with exp == 0 or -25 <= exp <= -5
        let pad_prefix = 27usize;
        let pad_suffix = 23usize;
        let mut val = Vec::with_capacity(raw.len() + pad_prefix + pad_suffix);
        val.resize(pad_prefix, b'0');
        val.extend_from_slice(raw.as_bytes());
        val.resize(val.len() + pad_suffix, b'0');

        let offset = (i32::from(exp) + 43) as usize;
        let pre = &val[..offset];
        let post = &val[offset..];

        let pre_start = pre.iter().position(|&b| b != b'0').unwrap_or(pre.len());
        let pre_trimmed = &pre[pre_start..];

        let post_end = post.iter().rposition(|&b| b != b'0').map_or(0, |i| i + 1);
        let post_trimmed = &post[..post_end];

        if pre_trimmed.is_empty() {
            ret.push('0');
        } else {
            ret.push_str(core::str::from_utf8(pre_trimmed).unwrap());
        }
        if !post_trimmed.is_empty() {
            ret.push('.');
            ret.push_str(core::str::from_utf8(post_trimmed).unwrap());
        }
        ret
    }

    /// Parses an IOU decimal/scientific string (e.g., `"12.34"`, `"-1e-5"`, `"100"`) into canonical `STAmount::Iou`.
    pub fn parse_iou_str(
        s: &str,
        currency: Currency,
        issuer: AccountId,
    ) -> Result<Self, CodecError> {
        let parsed = parse_decimal_parts(s)?;
        if currency.is_xrp() || currency.is_bad_currency() {
            return Err(CodecError::InvalidAmount("IOU cannot use XRP currency"));
        }
        let value = canonicalize_iou_parts(
            parsed.negative,
            parsed.mantissa,
            parsed.exponent,
            parsed.last_dropped,
            parsed.sticky,
            RoundingMode::ToNearest,
        )?;
        Ok(Self::Iou {
            value,
            currency,
            issuer,
        })
    }
}

impl PartialEq for STAmount {
    fn eq(&self, other: &Self) -> bool {
        self.are_comparable(other)
            && self.is_negative() == other.is_negative()
            && self.exponent() == other.exponent()
            && self.mantissa() == other.mantissa()
    }
}

impl Eq for STAmount {}

impl PartialOrd for STAmount {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        if !self.are_comparable(other) {
            return None;
        }
        if self == other {
            return Some(Ordering::Equal);
        }
        if self.is_negative() != other.is_negative() {
            return Some(if self.is_negative() {
                Ordering::Less
            } else {
                Ordering::Greater
            });
        }
        if self.is_zero() {
            return Some(if other.is_negative() {
                Ordering::Greater
            } else {
                Ordering::Less
            });
        }
        if other.is_zero() {
            return Some(if self.is_negative() {
                Ordering::Less
            } else {
                Ordering::Greater
            });
        }

        let mag_ord = self
            .exponent()
            .cmp(&other.exponent())
            .then_with(|| self.mantissa().cmp(&other.mantissa()));
        Some(if self.is_negative() {
            mag_ord.reverse()
        } else {
            mag_ord
        })
    }
}

impl fmt::Display for STAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Xrp { .. } => write!(f, "{}/XRP", self.value_text()),
            Self::Iou {
                currency, issuer, ..
            } => write!(f, "{}/{currency}/{issuer}", self.value_text()),
            Self::Mpt { mpt_id, .. } => {
                write!(f, "{}/{}", self.value_text(), hex::encode_upper(mpt_id))
            }
        }
    }
}

fn signed_u64_to_i128(val: u64, negative: bool) -> i128 {
    let v = i128::from(val);
    if negative && val != 0 {
        -v
    } else {
        v
    }
}

fn integral_or_iou_parts(amt: &STAmount) -> (u128, i32) {
    (u128::from(amt.mantissa()), i32::from(amt.exponent()))
}

fn directed_round_mode(result_negative: bool, round_up: bool) -> RoundingMode {
    if round_up ^ result_negative {
        RoundingMode::Upward
    } else {
        RoundingMode::Downward
    }
}

fn from_decimal_number(
    issue: Issue,
    num: DecimalNumber,
    mode: RoundingMode,
) -> Result<STAmount, CodecError> {
    match issue {
        Issue::Xrp => {
            let (drops, negative) = num.to_integral_u64(K_MAX_NATIVE_N, mode)?;
            Ok(STAmount::Xrp { drops, negative })
        }
        Issue::Iou { currency, issuer } => {
            let value = num.to_iou_value(mode)?;
            Ok(STAmount::Iou {
                value,
                currency,
                issuer,
            })
        }
        Issue::Mpt { mpt_id } => {
            let (value, negative) = num.to_integral_u64(K_MAX_MP_TOKEN_AMOUNT, mode)?;
            Ok(STAmount::Mpt {
                value,
                negative,
                mpt_id,
            })
        }
    }
}

fn from_raw_parts(
    issue: Issue,
    mantissa: u128,
    exponent: i32,
    negative: bool,
    mode: RoundingMode,
) -> Result<STAmount, CodecError> {
    if mantissa == 0 {
        return Ok(STAmount::zero_for_issue(issue));
    }
    let num = DecimalNumber::from_parts_with_round(
        negative,
        mantissa,
        i64::from(exponent),
        0,
        false,
        mode,
    )?;
    from_decimal_number(issue, num, mode)
}

fn round_number_result(
    issue: Issue,
    result_negative: bool,
    round_up: bool,
    number: DecimalNumber,
) -> Result<STAmount, CodecError> {
    let mode = directed_round_mode(result_negative, round_up);
    let result = from_decimal_number(issue, number, mode)?;
    if round_up && !result_negative && result.is_zero() && number.mantissa != 0 {
        return Ok(smallest_positive_for_issue(issue));
    }
    Ok(result)
}

fn smallest_positive_for_issue(issue: Issue) -> STAmount {
    match issue {
        Issue::Xrp => STAmount::Xrp {
            drops: 1,
            negative: false,
        },
        Issue::Iou { currency, issuer } => STAmount::Iou {
            value: IouValue {
                mantissa: MIN_IOU_MANTISSA,
                exponent: MIN_IOU_EXP,
                negative: false,
            },
            currency,
            issuer,
        },
        Issue::Mpt { mpt_id } => STAmount::Mpt {
            value: 1,
            negative: false,
            mpt_id,
        },
    }
}

fn canonicalize_round_legacy(integral: bool, value: &mut u64, offset: &mut i32) {
    let mut v = u128::from(*value);
    if integral {
        if *offset < 0 {
            let mut loops = 0;
            while *offset < -1 {
                v /= 10;
                *offset += 1;
                loops += 1;
            }
            v += if loops >= 2 { 9 } else { 10 };
            v /= 10;
            *offset += 1;
        }
    } else if v > u128::from(MAX_IOU_MANTISSA) {
        while v > 10 * u128::from(MAX_IOU_MANTISSA) {
            v /= 10;
            *offset += 1;
        }
        v += 9;
        v /= 10;
        *offset += 1;
    }
    *value = v as u64;
}

fn canonicalize_round_strict(integral: bool, value: &mut u64, offset: &mut i32, round_up: bool) {
    let mut v = u128::from(*value);
    if integral {
        if *offset < 0 {
            let mut had_remainder = false;
            while *offset < -1 {
                let new_val = v / 10;
                had_remainder |= v != new_val * 10;
                v = new_val;
                *offset += 1;
            }
            v += if had_remainder && round_up { 10 } else { 9 };
            v /= 10;
            *offset += 1;
        }
    } else if v > u128::from(MAX_IOU_MANTISSA) {
        while v > 10 * u128::from(MAX_IOU_MANTISSA) {
            v /= 10;
            *offset += 1;
        }
        v += 9;
        v /= 10;
        *offset += 1;
    }
    *value = v as u64;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParsedDecimal {
    pub negative: bool,
    pub mantissa: u128,
    pub exponent: i64,
    pub raw_exponent: i64,
    pub last_dropped: u8,
    pub sticky: bool,
}

/// Parses a decimal/scientific number string matching `rippled`'s `kReNumber` grammar.
pub(crate) fn parse_decimal_parts(s: &str) -> Result<ParsedDecimal, CodecError> {
    if s.is_empty() {
        return Err(CodecError::InvalidAmount("empty amount string"));
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    if rest.is_empty() {
        return Err(CodecError::InvalidAmount("missing digits in amount"));
    }

    let (mant_part, exp_part) = match rest.find(['e', 'E']) {
        Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
        None => (rest, None),
    };

    let explicit_exp: i64 = match exp_part {
        Some(ep) => {
            let (exp_neg, exp_digits) = if let Some(r) = ep.strip_prefix('-') {
                (true, r)
            } else if let Some(r) = ep.strip_prefix('+') {
                (false, r)
            } else {
                (false, ep)
            };
            if exp_digits.is_empty() || !exp_digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(CodecError::InvalidAmount("invalid exponent"));
            }
            let mag: i32 = exp_digits
                .parse::<i32>()
                .map_err(|_| CodecError::AmountOverflow)?;
            if exp_neg {
                -i64::from(mag)
            } else {
                i64::from(mag)
            }
        }
        None => 0,
    };

    let (int_digits, frac_digits) = match mant_part.find('.') {
        Some(idx) => (&mant_part[..idx], Some(&mant_part[idx + 1..])),
        None => (mant_part, None),
    };

    if int_digits.is_empty() || !int_digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CodecError::InvalidAmount("invalid integer digit"));
    }
    if int_digits.len() > 1 && int_digits.starts_with('0') {
        return Err(CodecError::InvalidAmount("leading zeros are not allowed"));
    }
    if let Some(fd) = frac_digits {
        if fd.is_empty() || !fd.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CodecError::InvalidAmount("invalid fractional digit"));
        }
    }

    let frac_str = frac_digits.unwrap_or("");
    let frac_len_i64 = i64::try_from(frac_str.len()).map_err(|_| CodecError::AmountOverflow)?;
    let raw_exponent = explicit_exp
        .checked_sub(frac_len_i64)
        .ok_or(CodecError::AmountOverflow)?;

    let int_bytes = int_digits.as_bytes();
    let frac_bytes = frac_str.as_bytes();
    let total_len = int_bytes.len() + frac_bytes.len();
    let byte_at = |i: usize| -> u8 {
        if i < int_bytes.len() {
            int_bytes[i]
        } else {
            frac_bytes[i - int_bytes.len()]
        }
    };

    let Some(sig_start) = (0..total_len).find(|&i| byte_at(i) != b'0') else {
        return Ok(ParsedDecimal {
            negative: false,
            mantissa: 0,
            exponent: 0,
            raw_exponent,
            last_dropped: 0,
            sticky: false,
        });
    };
    let sig_end = (sig_start..total_len)
        .rfind(|&i| byte_at(i) != b'0')
        .unwrap();

    let trailing_zeros = (total_len - 1) - sig_end;
    let sig_len = sig_end - sig_start + 1;
    let keep = sig_len.min(38);
    let mut mantissa: u128 = 0;
    for i in sig_start..(sig_start + keep) {
        mantissa = mantissa * 10 + u128::from(byte_at(i) - b'0');
    }

    let (last_dropped, sticky, dropped_sig) = if sig_len > 38 {
        let ld = byte_at(sig_start + 38) - b'0';
        let st = ((sig_start + 39)..=sig_end).any(|i| byte_at(i) != b'0');
        (ld, st, sig_len - 38)
    } else {
        (0, false, 0)
    };

    let adj =
        i64::try_from(trailing_zeros + dropped_sig).map_err(|_| CodecError::AmountOverflow)?;
    let exponent = raw_exponent
        .checked_add(adj)
        .ok_or(CodecError::AmountOverflow)?;

    Ok(ParsedDecimal {
        negative: neg,
        mantissa,
        exponent,
        raw_exponent,
        last_dropped,
        sticky,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xrp_and_iou_wire_encoding_edges() {
        let mut out = Vec::new();
        STAmount::zero_xrp().encode(&mut out).unwrap();
        assert_eq!(out, 0x4000_0000_0000_0000u64.to_be_bytes());
        assert_eq!(
            STAmount::decode(&mut out.as_slice()).unwrap(),
            STAmount::zero_xrp()
        );

        let mut neg_zero = 0x0000_0000_0000_0000u64.to_be_bytes().to_vec();
        assert_eq!(
            STAmount::decode(&mut neg_zero.as_slice()),
            Err(CodecError::InvalidAmount("negative zero is not canonical"))
        );
        neg_zero.clear();

        let one_xrp = STAmount::xrp(1_000_000).unwrap();
        one_xrp.encode(&mut out).unwrap();
        // Zero XRP (8B) + 1 XRP (8B)
        assert_eq!(&out[8..], &0x4000_0000_000F_4240u64.to_be_bytes());

        // Zero IOU
        let usd = Currency::from_iso("USD").unwrap();
        let issuer = AccountId::from_bytes([0x11; 20]);
        let zero_usd = STAmount::zero_iou(usd, issuer).unwrap();
        let mut iou_buf = Vec::new();
        zero_usd.encode(&mut iou_buf).unwrap();
        assert_eq!(iou_buf.len(), 48);
        assert_eq!(&iou_buf[..8], &0x8000_0000_0000_0000u64.to_be_bytes());
        assert_eq!(STAmount::decode(&mut iou_buf.as_slice()).unwrap(), zero_usd);

        // Non-512 zero IOU rejected
        iou_buf[..8].copy_from_slice(&0xC000_0000_0000_0000u64.to_be_bytes());
        assert!(STAmount::decode(&mut iou_buf.as_slice()).is_err());
    }

    #[test]
    fn currency_iso_and_bad_currency() {
        assert_eq!(Currency::XRP.to_string(), "XRP");
        assert!("XRP".parse::<Currency>().unwrap().is_xrp());
        assert!(Currency::from_iso("XRP").is_err());
        let usd = Currency::from_iso("USD").unwrap();
        assert_eq!(usd.to_string(), "USD");
        assert_eq!(usd.as_bytes()[12..15], *b"USD");
    }

    #[test]
    fn iou_issuer_ignored_in_comparison_and_arithmetic() {
        let usd = Currency::from_iso("USD").unwrap();
        let iss1 = AccountId::from_bytes([1u8; 20]);
        let iss2 = AccountId::from_bytes([2u8; 20]);
        let a = STAmount::iou(10, 0, usd, iss1).unwrap();
        let b = STAmount::iou(10, 0, usd, iss2).unwrap();
        assert_eq!(a, b);
        let sum = a.add(&b).unwrap();
        assert_eq!(sum, STAmount::iou(20, 0, usd, iss1).unwrap());
    }

    #[test]
    fn xrp_mul_ceiling_and_negative_rejection() {
        // Exact boundary: 3_000_000_000 * 3_000_000_000 == 9_000_000_000_000_000_000 (cMaxNative)
        let max_sqrt = STAmount::xrp(3_000_000_000).unwrap();
        assert_eq!(
            max_sqrt.mul(&max_sqrt, Some(Issue::Xrp)).unwrap(),
            STAmount::Xrp {
                drops: K_MAX_NATIVE,
                negative: false,
            }
        );

        // Exceeds sqrt(cMaxNative)
        let over_sqrt = STAmount::xrp(3_000_000_001).unwrap();
        assert_eq!(
            over_sqrt.mul(&over_sqrt, Some(Issue::Xrp)),
            Err(CodecError::AmountOverflow)
        );

        // High-word check: (maxV >> 32) * minV > 2_095_475_792
        let big = STAmount::xrp(1u64 << 32).unwrap();
        let ok_min = STAmount::xrp(2_095_475_792).unwrap();
        assert!(big.mul(&ok_min, Some(Issue::Xrp)).is_ok());
        let bad_min = STAmount::xrp(2_095_475_793).unwrap();
        assert_eq!(
            big.mul(&bad_min, Some(Issue::Xrp)),
            Err(CodecError::AmountOverflow)
        );

        // Negative XRP operands rejected (matches rippled getSNValue uint64_t wrap)
        let neg = STAmount::xrp_from_parts(10, true).unwrap();
        let pos = STAmount::xrp(10).unwrap();
        assert_eq!(
            neg.mul(&pos, Some(Issue::Xrp)),
            Err(CodecError::AmountOverflow)
        );
        assert_eq!(
            neg.mul(&neg, Some(Issue::Xrp)),
            Err(CodecError::AmountOverflow)
        );
    }

    #[test]
    fn div_drops_digit_when_quotient_exceeds_i64_max_minus_5() {
        let usd = Currency::from_iso("USD").unwrap();
        let issuer = AccountId::from_bytes([1u8; 20]);
        // num = 10^17 drops, den = 10^15 * 10^0 -> quot = 10^19 > i64::MAX - 5
        let num = STAmount::xrp(K_MAX_NATIVE_N).unwrap();
        let den = STAmount::iou(i128::from(MIN_IOU_MANTISSA), 0, usd, issuer).unwrap();
        let res = num
            .div(&den, Some(Issue::iou(usd, issuer).unwrap()))
            .unwrap();
        assert_eq!(res, STAmount::iou(100, 0, usd, issuer).unwrap());
    }

    #[test]
    fn small_mantissa_to_integral_rounds_fractional_digits_properly() {
        // 6_000_000_000_000_000 * 10^-17 == 0.06
        let zero_point_zero_six = DecimalNumber {
            negative: false,
            mantissa: 6_000_000_000_000_000,
            exponent: -17,
        };
        assert_eq!(
            zero_point_zero_six
                .to_integral_u64(u64::MAX, RoundingMode::ToNearest)
                .unwrap(),
            (0, false)
        );
        assert_eq!(
            zero_point_zero_six
                .to_integral_u64(u64::MAX, RoundingMode::TowardsZero)
                .unwrap(),
            (0, false)
        );
        assert_eq!(
            zero_point_zero_six
                .to_integral_u64(u64::MAX, RoundingMode::Downward)
                .unwrap(),
            (0, false)
        );
        assert_eq!(
            zero_point_zero_six
                .to_integral_u64(u64::MAX, RoundingMode::Upward)
                .unwrap(),
            (1, false)
        );

        let neg_zero_point_zero_six = DecimalNumber {
            negative: true,
            ..zero_point_zero_six
        };
        assert_eq!(
            neg_zero_point_zero_six
                .to_integral_u64(u64::MAX, RoundingMode::ToNearest)
                .unwrap(),
            (0, false)
        );
        assert_eq!(
            neg_zero_point_zero_six
                .to_integral_u64(u64::MAX, RoundingMode::Downward)
                .unwrap(),
            (1, true)
        );

        // 6_000_000_000_000_000 * 10^-16 == 0.6
        let zero_point_six = DecimalNumber {
            negative: false,
            mantissa: 6_000_000_000_000_000,
            exponent: -16,
        };
        assert_eq!(
            zero_point_six
                .to_integral_u64(u64::MAX, RoundingMode::ToNearest)
                .unwrap(),
            (1, false)
        );
        assert_eq!(
            zero_point_six
                .to_integral_u64(u64::MAX, RoundingMode::TowardsZero)
                .unwrap(),
            (0, false)
        );
        assert_eq!(
            zero_point_six
                .to_integral_u64(u64::MAX, RoundingMode::Upward)
                .unwrap(),
            (1, false)
        );
    }

    #[test]
    fn small_mantissa_sub_uses_rippled_guard_without_expanding_big() {
        struct Reset(bool);
        impl Drop for Reset {
            fn drop(&mut self) {
                set_small_number_mantissa(self.0);
            }
        }
        let _guard = Reset(set_small_number_mantissa(true));

        let cur = Currency::from_iso("ETH").unwrap();
        let iss = AccountId([1u8; 20]);
        // Mainnet #108769428 tx010 Batch inner Payment:
        // 0.001111729826259463 - 0.0001117298262594633
        // Under MantissaScale::Small, rippled shifts only the smaller-exponent
        // operand into Guard (dropping digit 3 < 5), yielding 0.001 rather than
        // 0.0009999999999999997.
        let a = STAmount::iou(1_111_729_826_259_463, -18, cur, iss).unwrap();
        let b = STAmount::iou(1_117_298_262_594_633, -19, cur, iss).unwrap();
        let diff = a.sub(&b).unwrap();
        assert_eq!(diff.mantissa(), 1_000_000_000_000_000);
        assert_eq!(diff.exponent(), -18);

        // When the dropped guard digit is > 5 at the 10^15 boundary, rippled's
        // legacy doRoundDown decrements 10^15 -> 999_999_999_999_999 and scales
        // by 10 -> 9_999_999_999_999_990e-19.
        let c = STAmount::iou(1_111_729_826_259_463, -18, cur, iss).unwrap();
        let d = STAmount::iou(1_117_298_262_594_637, -19, cur, iss).unwrap();
        let diff2 = c.sub(&d).unwrap();
        assert_eq!(diff2.mantissa(), 9_999_999_999_999_990);
        assert_eq!(diff2.exponent(), -19);

        // Exact cancellation returns zero.
        let zero = a.sub(&a).unwrap();
        assert!(zero.is_zero());
    }

    #[test]
    fn large_mantissa_sub_drops_digit_above_i64_max_before_rounding() {
        struct Reset(bool);
        impl Drop for Reset {
            fn drop(&mut self) {
                set_small_number_mantissa(self.0);
            }
        }
        let _guard = Reset(set_small_number_mantissa(false));

        let cur = Currency::from_iso("USD").unwrap();
        let iss = AccountId([2u8; 20]);
        // Reproduces diff-fuzz-rippled#89/tx001/AMMDeposit/462CB678DABD:
        // 971.6948648627710 - 0.1575760805178501 = 9_715_372_887_822_531_499e-16.
        // Because the 19-digit mantissa exceeds `i64::MAX` (`Number::kMaxRep`),
        // `rippled::doNormalize` drops the 19th digit (`9`) and rounds to
        // `971_537_288_782_253_150e-15` before converting to 16-digit `IOUAmount`,
        // where banker's rounding on the exact `.50` midpoint yields `...2532`.
        let a = STAmount::iou(9_716_948_648_627_710, -13, cur, iss).unwrap();
        let b = STAmount::iou(1_575_760_805_178_501, -16, cur, iss).unwrap();
        let diff = a.sub(&b).unwrap();
        assert_eq!(diff.mantissa(), 9_715_372_887_822_532);
        assert_eq!(diff.exponent(), -13);
    }

    #[test]
    fn kmaxrep_plus_one_rounding_parity_large330_and_large_legacy() {
        struct Reset(NumberMantissaScale);
        impl Drop for Reset {
            fn drop(&mut self) {
                set_number_mantissa_scale(self.0);
            }
        }

        const K_MAX_REP: u128 = i64::MAX as u128; // 9_223_372_036_854_775_807
        const K_MAX_REP_P1: u128 = K_MAX_REP + 1; // 9_223_372_036_854_775_808
        const K_MAX_REP_UP: u128 = 9_223_372_036_854_775_810;
        const K_MAX_REP_DOWN: u128 = 9_223_372_036_854_775_800;

        let _guard = Reset(set_number_mantissa_scale(NumberMantissaScale::Large330));
        let large330_cases = [
            (false, RoundingMode::ToNearest, K_MAX_REP),
            (true, RoundingMode::ToNearest, K_MAX_REP),
            (false, RoundingMode::TowardsZero, K_MAX_REP),
            (true, RoundingMode::TowardsZero, K_MAX_REP),
            (false, RoundingMode::Upward, K_MAX_REP_UP),
            (true, RoundingMode::Upward, K_MAX_REP),
            (false, RoundingMode::Downward, K_MAX_REP),
            (true, RoundingMode::Downward, K_MAX_REP_UP),
        ];
        for (neg, mode, expected) in large330_cases {
            let n = DecimalNumber::from_parts_with_round(neg, K_MAX_REP_P1, 0, 0, false, mode)
                .unwrap();
            assert_eq!(
                (n.negative, n.mantissa, n.exponent),
                (neg, expected, 0),
                "Large330 mismatch for neg={neg}, mode={mode:?}"
            );
        }

        set_number_mantissa_scale(NumberMantissaScale::LargeLegacy);
        let large_legacy_cases = [
            (false, RoundingMode::ToNearest, K_MAX_REP_UP),
            (true, RoundingMode::ToNearest, K_MAX_REP_UP),
            (false, RoundingMode::TowardsZero, K_MAX_REP_DOWN),
            (true, RoundingMode::TowardsZero, K_MAX_REP_DOWN),
            (false, RoundingMode::Upward, K_MAX_REP_UP),
            (true, RoundingMode::Upward, K_MAX_REP_DOWN),
            (false, RoundingMode::Downward, K_MAX_REP_DOWN),
            (true, RoundingMode::Downward, K_MAX_REP_UP),
        ];
        for (neg, mode, expected) in large_legacy_cases {
            let n = DecimalNumber::from_parts_with_round(neg, K_MAX_REP_P1, 0, 0, false, mode)
                .unwrap();
            assert_eq!(
                (n.negative, n.mantissa, n.exponent),
                (neg, expected, 0),
                "LargeLegacy mismatch for neg={neg}, mode={mode:?}"
            );
        }
    }
}
