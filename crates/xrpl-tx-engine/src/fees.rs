//! XRPL fee settings, reserve calculations, and load-based fee scaling.
//!
//! Matches `rippled`'s `Fees.h`, `Ledger.cpp:608-672`, and `LoadFeeTrack.h/.cpp`.

use serde::{Deserialize, Serialize};
use xrpl_codec::{sf, LedgerEntryType, STAmount, STObject};

use crate::error::TxEngineError;

/// Default base transaction cost in drops (`10` drops).
pub const DEFAULT_BASE_FEE_DROPS: u64 = 10;

/// Default base account reserve in drops (`10 XRP = 10_000_000` drops).
pub const DEFAULT_RESERVE_BASE_DROPS: u64 = 10_000_000;

/// Default per-owned-object reserve increment in drops (`2 XRP = 2_000_000` drops).
pub const DEFAULT_RESERVE_INCREMENT_DROPS: u64 = 2_000_000;

/// Default legacy `ReferenceFeeUnits` (`10`).
pub const DEFAULT_REFERENCE_FEE_UNITS: u32 = 10;

/// Load scaling denominator (`256`, matching `LoadFeeTrack::kLftNormalFee`).
pub const LOAD_BASE: u64 = 256;

/// Normal (unloaded) fee multiplier (`256`).
pub const LFT_NORMAL_FEE: u32 = 256;

/// Maximum load fee multiplier (`256 * 1_000_000`).
pub const LFT_FEE_MAX: u32 = 256 * 1_000_000;

/// Ledger fee schedule (`ltFEE_SETTINGS`, `rippled::Fees`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeSettings {
    /// Base transaction fee in drops (`sfBaseFeeDrops` / `sfBaseFee`).
    pub base_drops: u64,
    /// Account base reserve in drops (`sfReserveBaseDrops` / `sfReserveBase`).
    pub reserve_base_drops: u64,
    /// Per-owner-item reserve increment in drops (`sfReserveIncrementDrops` / `sfReserveIncrement`).
    pub reserve_increment_drops: u64,
    /// Legacy reference fee units (`sfReferenceFeeUnits`, typically `10`).
    pub reference_fee_units: u32,
}

impl Default for FeeSettings {
    fn default() -> Self {
        Self {
            base_drops: DEFAULT_BASE_FEE_DROPS,
            reserve_base_drops: DEFAULT_RESERVE_BASE_DROPS,
            reserve_increment_drops: DEFAULT_RESERVE_INCREMENT_DROPS,
            reference_fee_units: DEFAULT_REFERENCE_FEE_UNITS,
        }
    }
}

fn extract_non_negative_drops(
    sle: &STObject,
    field: &xrpl_codec::SField,
) -> Result<u64, TxEngineError> {
    let amt = sle
        .get_amount(field)
        .ok_or(TxEngineError::MissingField(field.name))?;
    match amt {
        STAmount::Xrp { drops, negative } if !negative => Ok(drops),
        _ => Err(TxEngineError::CorruptLedgerState(format!(
            "FeeSettings field {} must be non-negative XRP drops",
            field.name
        ))),
    }
}

impl FeeSettings {
    /// Parses `FeeSettings` from a `ltFEE_SETTINGS` SLE (`Ledger.cpp:608-665`).
    ///
    /// Supports both modern (`XRPFees`: `*Drops` `Amount` fields) and legacy
    /// (`BaseFee`/`ReserveBase`/`ReserveIncrement` integer fields), rejecting mixed schemas.
    pub fn from_sle(sle: &STObject) -> Result<Self, TxEngineError> {
        let has_new = sle.contains(&sf::BASE_FEE_DROPS)
            || sle.contains(&sf::RESERVE_BASE_DROPS)
            || sle.contains(&sf::RESERVE_INCREMENT_DROPS);
        let has_old = sle.contains(&sf::BASE_FEE)
            || sle.contains(&sf::RESERVE_BASE)
            || sle.contains(&sf::RESERVE_INCREMENT)
            || sle.contains(&sf::REFERENCE_FEE_UNITS);

        if has_new && has_old {
            return Err(TxEngineError::CorruptLedgerState(
                "FeeSettings SLE mixes modern *Drops fields and legacy fee fields".to_string(),
            ));
        }

        if has_new {
            let base_drops = extract_non_negative_drops(sle, &sf::BASE_FEE_DROPS)?;
            let reserve_base_drops = extract_non_negative_drops(sle, &sf::RESERVE_BASE_DROPS)?;
            let reserve_increment_drops =
                extract_non_negative_drops(sle, &sf::RESERVE_INCREMENT_DROPS)?;
            Ok(Self {
                base_drops,
                reserve_base_drops,
                reserve_increment_drops,
                reference_fee_units: DEFAULT_REFERENCE_FEE_UNITS,
            })
        } else if has_old {
            let base_drops = sle
                .get_u64(&sf::BASE_FEE)
                .ok_or(TxEngineError::MissingField("BaseFee"))?;
            let reserve_base_drops = u64::from(
                sle.get_u32(&sf::RESERVE_BASE)
                    .ok_or(TxEngineError::MissingField("ReserveBase"))?,
            );
            let reserve_increment_drops = u64::from(
                sle.get_u32(&sf::RESERVE_INCREMENT)
                    .ok_or(TxEngineError::MissingField("ReserveIncrement"))?,
            );
            let reference_fee_units = sle
                .get_u32(&sf::REFERENCE_FEE_UNITS)
                .unwrap_or(DEFAULT_REFERENCE_FEE_UNITS);
            Ok(Self {
                base_drops,
                reserve_base_drops,
                reserve_increment_drops,
                reference_fee_units,
            })
        } else {
            Ok(Self::default())
        }
    }

    /// Serializes this `FeeSettings` into a canonical `ltFEE_SETTINGS` SLE.
    pub fn to_sle(&self, modern_xrp_fees: bool) -> Result<STObject, TxEngineError> {
        let mut sle = STObject::new();
        sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::FeeSettings.as_u16())?;
        sle.set_u32(sf::FLAGS, 0)?;
        if modern_xrp_fees {
            sle.set_amount(sf::BASE_FEE_DROPS, STAmount::xrp(self.base_drops)?)?;
            sle.set_amount(
                sf::RESERVE_BASE_DROPS,
                STAmount::xrp(self.reserve_base_drops)?,
            )?;
            sle.set_amount(
                sf::RESERVE_INCREMENT_DROPS,
                STAmount::xrp(self.reserve_increment_drops)?,
            )?;
        } else {
            sle.set_u64(sf::BASE_FEE, self.base_drops)?;
            sle.set_u32(sf::REFERENCE_FEE_UNITS, self.reference_fee_units)?;
            sle.set_u32(
                sf::RESERVE_BASE,
                u32::try_from(self.reserve_base_drops).unwrap_or(u32::MAX),
            )?;
            sle.set_u32(
                sf::RESERVE_INCREMENT,
                u32::try_from(self.reserve_increment_drops).unwrap_or(u32::MAX),
            )?;
        }
        Ok(sle)
    }

    /// Computes total reserve in drops for `owner_count` objects and `account_count` accounts
    /// (`account_count == 0` when `owner_count == 0` in `rippled::Fees::accountReserve`? Note:
    /// `rippled::Fees::accountReserve(ownerCount)` returns `0` when `ownerCount == 0` ONLY in
    /// `Fees::accountReserve`, wait — NO! `Fees::accountReserve(0)` is `reserve` = `reserve_base_drops`!
    /// When `account_count == 0` in `AccountRootHelpers::accountReserve`, it's `owner_count * inc`).
    ///
    /// Specifically: `reserve_base_drops * account_count + reserve_increment_drops * owner_count`,
    /// using saturating arithmetic.
    #[must_use]
    pub const fn account_reserve(&self, owner_count: u32, account_count: u32) -> u64 {
        let base = self.reserve_base_drops.saturating_mul(account_count as u64);
        let inc = self
            .reserve_increment_drops
            .saturating_mul(owner_count as u64);
        base.saturating_add(inc)
    }
}

/// Computes liquid XRP drops above `reserve_drops` (`max(0, balance_drops - reserve_drops)`).
#[must_use]
pub const fn xrp_liquid(balance_drops: u64, reserve_drops: u64) -> u64 {
    balance_drops.saturating_sub(reserve_drops)
}

/// Server load fee tracker (`rippled::LoadFeeTrack`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadFeeTrack {
    local_txn_load_fee: u32,
    remote_txn_load_fee: u32,
    cluster_txn_load_fee: u32,
}

impl Default for LoadFeeTrack {
    fn default() -> Self {
        Self::new()
    }
}

impl LoadFeeTrack {
    /// Creates a `LoadFeeTrack` at normal load (`256`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            local_txn_load_fee: LFT_NORMAL_FEE,
            remote_txn_load_fee: LFT_NORMAL_FEE,
            cluster_txn_load_fee: LFT_NORMAL_FEE,
        }
    }

    /// Returns the local load factor (`>= 256`).
    #[must_use]
    pub const fn local_fee(&self) -> u32 {
        self.local_txn_load_fee
    }

    /// Returns the remote load factor (`>= 256`).
    #[must_use]
    pub const fn remote_fee(&self) -> u32 {
        self.remote_txn_load_fee
    }

    /// Returns the cluster load factor (`>= 256`).
    #[must_use]
    pub const fn cluster_fee(&self) -> u32 {
        self.cluster_txn_load_fee
    }

    /// Sets the remote load factor (clamped to `[LFT_NORMAL_FEE, LFT_FEE_MAX]`).
    pub fn set_remote_fee(&mut self, fee: u32) {
        self.remote_txn_load_fee = fee.clamp(LFT_NORMAL_FEE, LFT_FEE_MAX);
    }

    /// Sets the cluster load factor (clamped to `[LFT_NORMAL_FEE, LFT_FEE_MAX]`).
    pub fn set_cluster_fee(&mut self, fee: u32) {
        self.cluster_txn_load_fee = fee.clamp(LFT_NORMAL_FEE, LFT_FEE_MAX);
    }

    /// Raises the local load fee by `1/4` (`kLftFeeIncFraction = 4`), matching `LoadFeeTrack.cpp`.
    /// Returns `true` if the fee changed.
    pub fn raise_local_fee(&mut self) -> bool {
        if self.local_txn_load_fee >= LFT_FEE_MAX {
            return false;
        }
        let inc = (self.local_txn_load_fee / 4).max(1);
        let next = self.local_txn_load_fee.saturating_add(inc).min(LFT_FEE_MAX);
        let changed = next != self.local_txn_load_fee;
        self.local_txn_load_fee = next;
        changed
    }

    /// Lowers the local load fee by `1/4` (`kLftFeeDecFraction = 4`), floored at `LFT_NORMAL_FEE`.
    /// Returns `true` if the fee changed.
    pub fn lower_local_fee(&mut self) -> bool {
        if self.local_txn_load_fee <= LFT_NORMAL_FEE {
            return false;
        }
        let dec = (self.local_txn_load_fee / 4).max(1);
        let next = self
            .local_txn_load_fee
            .saturating_sub(dec)
            .max(LFT_NORMAL_FEE);
        let changed = next != self.local_txn_load_fee;
        self.local_txn_load_fee = next;
        changed
    }

    /// Returns the effective load multiplier (`LoadFeeTrack::getLoadFactor`).
    #[must_use]
    pub const fn load_factor(&self) -> u32 {
        if self.local_txn_load_fee >= self.remote_txn_load_fee {
            self.local_txn_load_fee
        } else {
            self.remote_txn_load_fee
        }
    }

    /// Scales a base fee in drops by the current load factor (`LoadFeeTrack::scaleFeeLoad`).
    ///
    /// If `unlimited` is `true` and `fee_factor > remote_or_cluster` while `< 4 * remote_or_cluster`,
    /// local escalation is bypassed up to `4x` remote/cluster load.
    #[must_use]
    pub fn scale_fee_load(&self, base_fee_drops: u64, unlimited: bool) -> u64 {
        if base_fee_drops == 0 {
            return 0;
        }
        let mut fee_factor = u128::from(self.load_factor());
        let rem_fee = u128::from(self.remote_txn_load_fee.max(self.cluster_txn_load_fee));
        if unlimited && fee_factor > rem_fee && fee_factor < 4 * rem_fee {
            fee_factor = rem_fee;
        }
        let scaled = (u128::from(base_fee_drops) * fee_factor) / u128::from(LOAD_BASE);
        u64::try_from(scaled).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fee_settings_modern_legacy_and_mixed() {
        let modern = FeeSettings {
            base_drops: 15,
            reserve_base_drops: 1_000_000,
            reserve_increment_drops: 200_000,
            reference_fee_units: 10,
        };
        let sle_mod = modern.to_sle(true).unwrap();
        assert_eq!(FeeSettings::from_sle(&sle_mod).unwrap(), modern);

        let sle_leg = modern.to_sle(false).unwrap();
        assert_eq!(FeeSettings::from_sle(&sle_leg).unwrap(), modern);

        let mut mixed = sle_mod.clone();
        mixed.set_u64(sf::BASE_FEE, 10).unwrap();
        assert!(FeeSettings::from_sle(&mixed).is_err());

        assert_eq!(modern.account_reserve(3, 1), 1_600_000);
        let huge = FeeSettings {
            base_drops: 10,
            reserve_base_drops: u64::MAX / 2,
            reserve_increment_drops: u64::MAX / 2,
            reference_fee_units: 10,
        };
        assert_eq!(huge.account_reserve(2, 2), u64::MAX);
        assert_eq!(xrp_liquid(2_000_000, 1_600_000), 400_000);
        assert_eq!(xrp_liquid(1_000_000, 1_600_000), 0);
    }

    #[test]
    fn load_fee_track_scaling() {
        let mut track = LoadFeeTrack::new();
        assert_eq!(track.scale_fee_load(10, false), 10);
        assert!(!track.lower_local_fee());

        assert!(track.raise_local_fee()); // 256 -> 320
        assert_eq!(track.local_fee(), 320);
        assert_eq!(track.scale_fee_load(10, false), (10 * 320) / 256); // 12
        assert_eq!(track.scale_fee_load(10, true), 10); // unlimited < 4*256

        assert!(track.lower_local_fee()); // 320 - 80 = 240 -> clamped to 256
        assert_eq!(track.local_fee(), LFT_NORMAL_FEE);
    }
}
