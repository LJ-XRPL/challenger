//! SingleAssetVault transactors, matching `rippled`'s `tx/transactors/vault/*.cpp` and the
//! `VaultHelpers.cpp`, `MPTokenHelpers.cpp`, `RippleStateHelpers.cpp`, `TokenHelpers.cpp` and
//! `AccountRootHelpers.cpp` helpers they call.
//!
//! Reserve sponsorship (`featureSponsor`) is not modelled, as elsewhere in this engine.

use xrpl_codec::{
    sf, Hash192, Issue, LedgerEntryType, RoundingMode, SField, STAmount, STNumber, STObject,
};
use xrpl_crypto::{AccountId, Hash256};

use crate::amendments::{feature_ids, Rules};
use crate::directory::{adjust_owner_count, owner_dir_add, owner_dir_remove};
use crate::error::TxEngineError;
use crate::flags::{
    lsf_credential, LSF_ALLOW_TRUST_LINE_CLAWBACK, LSF_MPT_AUTHORIZED, LSF_MPT_CAN_CLAWBACK,
    LSF_MPT_CAN_ESCROW, LSF_MPT_CAN_TRADE, LSF_MPT_CAN_TRANSFER, LSF_MPT_LOCKED,
    LSF_MPT_REQUIRE_AUTH, LSF_NO_FREEZE, TF_UNIVERSAL,
};
use crate::helpers::{
    account_holds_mpt, account_reserve_apply, can_mpt_transfer, credentials_check_fields,
    credentials_valid, direct_send_no_fee, has_expired, is_frozen, is_mpt_authorized,
    is_mpt_frozen, is_pseudo_account, mpt_transfer_rate, transfer_rate, xrp_liquid, FreezeHandling,
    SpendableHandling,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::amm_math::{pseudo_account_address, Number};
use crate::tx::lending::{can_add_holding, create_pseudo_account};
use crate::tx::lending_assets as rails;
use crate::tx::lending_assets::{
    add_empty_holding_unsponsored as add_empty_holding, mptoken_holder_create, remove_empty_holding,
};
use crate::tx::mptoken::K_MAX_MP_TOKEN_METADATA_LENGTH;
use crate::view::{ApplyView, ReadView};

/// Return on the first failing ledger check, preserving its TER.
macro_rules! vault_check {
    ($check:expr) => {
        let ter = $check?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    };
}

/// Unwrap the result of guarded vault arithmetic (which has its own TERs).
macro_rules! vault_math {
    ($result:expr) => {
        match $result {
            Ok(value) => value,
            Err(ter) => return Ok(ter),
        }
    };
}

fn burn_vault_shares(
    view: &mut dyn ApplyView,
    vault: &STObject,
    holder: &AccountId,
    pseudo: &AccountId,
    shares: &STAmount,
) -> Result<TER, TxEngineError> {
    vault_check!(rails::account_send(view, holder, pseudo, shares, true));
    // Keep the owner's slot. Other slots release their stored sponsor when emptied.
    if Some(*holder) == vault.get_account(&sf::OWNER) {
        return Ok(TER::TesSuccess);
    }
    match rails::remove_empty_holding(view, holder, &shares.issue())? {
        TER::TecHasObligations => Ok(TER::TesSuccess),
        ter => Ok(ter),
    }
}

mod clawback;
mod deposit_withdraw;
mod manage;

pub use clawback::VaultClawback;
pub use deposit_withdraw::{VaultDeposit, VaultWithdraw};
pub use manage::{VaultCreate, VaultDelete, VaultSet};

/// `tfVaultPrivate` (`TxFlags.h`), equal to `lsfVaultPrivate`.
pub const TF_VAULT_PRIVATE: u32 = 0x0001_0000;
/// `tfVaultShareNonTransferable` (`TxFlags.h`).
pub const TF_VAULT_SHARE_NON_TRANSFERABLE: u32 = 0x0002_0000;
/// `tfVaultCreateMask`.
pub const TF_VAULT_CREATE_MASK: u32 =
    !(TF_UNIVERSAL | TF_VAULT_PRIVATE | TF_VAULT_SHARE_NON_TRANSFERABLE);
/// `lsfVaultPrivate` (`LedgerFormats.h`).
pub const LSF_VAULT_PRIVATE: u32 = 0x0001_0000;
/// `kMaxDataPayloadLength` (`Protocol.h`).
pub const K_MAX_DATA_PAYLOAD_LENGTH: usize = 256;
/// `kVaultStrategyFirstComeFirstServe` (`Protocol.h`).
pub const K_VAULT_STRATEGY_FIRST_COME_FIRST_SERVE: u8 = 1;
/// `kVaultDefaultIouScale` (`Protocol.h`).
pub const K_VAULT_DEFAULT_IOU_SCALE: u8 = 6;
/// `kLegacyVaultMaximumIouScale` (`Protocol.h`).
pub const K_LEGACY_VAULT_MAXIMUM_IOU_SCALE: u8 = 18;
/// `kFixedPrecisionVaultMaximumIouScale` (`Protocol.h`).
pub const K_FIXED_PRECISION_VAULT_MAXIMUM_IOU_SCALE: u8 = 10;
/// `kMinInvestmentPeriod` (180 s, `Protocol.h`).
pub const K_MIN_INVESTMENT_PERIOD: u32 = 180;
/// `kMaxInvestmentPeriod` (30 Gregorian years in seconds, `Protocol.h`).
pub const K_MAX_INVESTMENT_PERIOD: u32 = 946_708_560;

/// Every `kSmdNeedsAsset` `STNumber` field on `ltVAULT` (`sfields.macro`).
const VAULT_NUMBER_FIELDS: [SField; 6] = [
    sf::ASSETS_AVAILABLE,
    sf::ASSETS_MAXIMUM,
    sf::ASSETS_TOTAL,
    sf::LOSS_UNREALIZED,
    sf::YIELD_UNREALIZED,
    sf::ASSETS_DEPLOYED,
];

/// Vault ledger-entry schema version (`VaultVersion`, persisted as `sfLEVersion`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VaultVersion {
    /// Created before `featureLendingProtocolV1_1`.
    Legacy = 0,
    /// Cash-basis accounting (`featureLendingProtocolV1_1`).
    CashBasis = 1,
    /// Fixed base grid (`featureLendingProtocolV1_2` + `fixCleanup3_4_0`).
    FixedPrecision = 2,
}

/// Vault kind (`VaultKind`, persisted as `sfVaultKind`; absent means open-ended).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultKind {
    /// Default kind.
    OpenEnded = 0,
    /// Subscription / investment / redemption phases.
    ClosedEnded = 1,
}

/// `getVaultDefaultVersion`.
#[must_use]
pub fn default_vault_version(rules: &Rules) -> VaultVersion {
    if rules.enabled(&feature_ids::LENDING_PROTOCOL_V1_1)
        && rules.enabled(&feature_ids::LENDING_PROTOCOL_V1_2)
        && rules.enabled(&feature_ids::FIX_CLEANUP3_4_0)
    {
        VaultVersion::FixedPrecision
    } else if rules.enabled(&feature_ids::LENDING_PROTOCOL_V1_1) {
        VaultVersion::CashBasis
    } else {
        VaultVersion::Legacy
    }
}

/// `getVaultKind(STTx)`: anything but `ClosedEnded` resolves to `OpenEnded`.
fn tx_vault_kind(tx: &STObject) -> VaultKind {
    if tx.get_u8(&sf::VAULT_KIND) == Some(VaultKind::ClosedEnded as u8) {
        VaultKind::ClosedEnded
    } else {
        VaultKind::OpenEnded
    }
}

/// `isValidVaultKind`.
fn is_valid_vault_kind(tx: &STObject) -> bool {
    match tx.get_u8(&sf::VAULT_KIND) {
        None => true,
        Some(k) => k == VaultKind::OpenEnded as u8 || k == VaultKind::ClosedEnded as u8,
    }
}

/// `isValidClosedEndedGap`: `min <= red - sub < max`, computed in `i64`.
fn is_valid_closed_ended_gap(sub: u32, red: u32) -> bool {
    let s = i64::from(sub);
    let r = i64::from(red);
    r >= s + i64::from(K_MIN_INVESTMENT_PERIOD) && r < s + i64::from(K_MAX_INVESTMENT_PERIOD)
}

/// `Transactor::validDataLength`.
fn valid_data_length(slice: Option<&[u8]>, max: usize) -> bool {
    slice.is_none_or(|s| !s.is_empty() && s.len() <= max)
}

/// `STTx::getSeqProxy().value()`: `Sequence` unless it is zero, then `TicketSequence`.
fn seq_proxy_value(tx: &STObject) -> u32 {
    let seq = tx.get_u32(&sf::SEQUENCE).unwrap_or(0);
    if seq != 0 {
        return seq;
    }
    tx.get_u32(&sf::TICKET_SEQUENCE).unwrap_or(0)
}

/// Parses a wire `STNumber` into a normalized [`Number`] (`STNumber(SerialIter)`).
fn number_from_st(raw: STNumber) -> Result<Number, TxEngineError> {
    Number::new(raw.mantissa, raw.exponent)
}

/// External `(mantissa, exponent)` view of a [`Number`] (`STNumber::add`).
fn st_number(n: Number) -> STNumber {
    STNumber::new(n.mantissa(), n.exponent())
}

/// `isRepresentable(asset, value)`: `STAmount{asset, value}` does not overflow.
fn is_representable(asset: Issue, value: Number) -> bool {
    value.to_stamount(asset, RoundingMode::ToNearest).is_ok()
}

/// `roundToAsset(asset, value)` with the ambient `ToNearest` mode.
fn round_to_asset(asset: Issue, value: Number) -> Result<Number, TxEngineError> {
    Ok(Number::from_amount(
        &value.to_stamount(asset, RoundingMode::ToNearest)?,
    ))
}

/// `isOnVaultBaseGrid`: representable, exact at the asset's precision, and unchanged by
/// `roundToAsset(asset, value, baseScale, TowardsZero)`.
fn is_on_vault_base_grid(asset: Issue, value: Number, base_scale: i32) -> bool {
    let Ok(amt) = value.to_stamount(asset, RoundingMode::ToNearest) else {
        return false;
    };
    if Number::from_amount(&amt) != value {
        return false;
    }
    if amt.is_integral() {
        return true;
    }
    match amt.round_to_scale(base_scale, RoundingMode::TowardsZero) {
        Ok(rounded) => Number::from_amount(&rounded) == value,
        Err(_) => false,
    }
}

/// `vaultBaseScale(asset, scale)`: `0` for integral assets, `-scale` otherwise.
fn vault_base_scale(asset: &Issue, scale: u8) -> i32 {
    match asset {
        Issue::Iou { .. } => -i32::from(scale),
        Issue::Xrp | Issue::Mpt { .. } => 0,
    }
}

/// A present `STNumber` field as a [`Number`]; absent (`soeDEFAULT`) reads as zero.
fn vault_number(vault: &STObject, field: &SField) -> Result<Number, TxEngineError> {
    match vault.get_number(field) {
        Some(raw) => number_from_st(raw),
        None => Ok(Number::ZERO),
    }
}

/// `sfAsset` of a vault SLE.
fn vault_asset(vault: &STObject) -> Result<Issue, TxEngineError> {
    vault
        .get_issue(&sf::ASSET)
        .ok_or(TxEngineError::MissingField("Asset"))
}

/// `getVaultVersion` / `decodeVaultVersion`: absent or unknown `sfLEVersion` is Legacy.
fn vault_version(vault: &STObject) -> VaultVersion {
    match vault.get_u8(&sf::LE_VERSION) {
        Some(1) => VaultVersion::CashBasis,
        Some(2) => VaultVersion::FixedPrecision,
        _ => VaultVersion::Legacy,
    }
}

/// `getAssetsTotal`, held at `rippled`'s Large mantissa precision (`[10^18, 10^19)`).
///
/// The engine's [`Number`] caps mantissas at `i64::MAX`, so a FixedPrecision sum
/// `AssetsAvailable + AssetsDeployed` whose 19-digit mantissa exceeds that would lose a digit
/// that `rippled` keeps. Comparisons against the total therefore use this exact form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WideTotal {
    /// Zero, or a mantissa in `[10^18, 10^19)`.
    m: u128,
    e: i32,
}

impl WideTotal {
    const MIN_M: u128 = 1_000_000_000_000_000_000;
    const MAX_M: u128 = 10_000_000_000_000_000_000;

    /// Normalizes a non-negative `m * 10^e`, truncating (= `Downward` for non-negatives).
    fn normalize(mut m: u128, mut e: i32) -> Self {
        if m == 0 {
            return Self { m: 0, e: 0 };
        }
        while m >= Self::MAX_M {
            m /= 10;
            e += 1;
        }
        while m < Self::MIN_M {
            m *= 10;
            e -= 1;
        }
        Self { m, e }
    }

    /// A stored, non-negative vault `STNumber` (absent reads as zero).
    fn from_field(vault: &STObject, field: &SField) -> Result<Self, TxEngineError> {
        Ok(match vault.get_number(field) {
            None => Self { m: 0, e: 0 },
            Some(raw) => Self::from_st(raw)?,
        })
    }

    fn from_st(raw: STNumber) -> Result<Self, TxEngineError> {
        if raw.mantissa < 0 {
            return Err(TxEngineError::CorruptLedgerState(
                "negative vault asset total".into(),
            ));
        }
        Ok(Self::normalize(raw.mantissa as u128, raw.exponent))
    }

    /// `a + b` rounded `Downward` to 19 digits (correctly rounded, as `Number::operator+`).
    fn add_downward(a: Self, b: Self) -> Self {
        if a.m == 0 {
            return b;
        }
        if b.m == 0 {
            return a;
        }
        let (hi, lo) = if a.e >= b.e { (a, b) } else { (b, a) };
        let d = i64::from(hi.e) - i64::from(lo.e);
        // `lo` is below one unit in the last place of `hi`: truncation leaves `hi`.
        if d >= 20 {
            return hi;
        }
        Self::normalize(hi.m * 10u128.pow(d as u32) + lo.m, lo.e)
    }

    fn is_zero(self) -> bool {
        self.m == 0
    }

    fn lt(self, other: Self) -> bool {
        match (self.m == 0, other.m == 0) {
            (true, o) => !o,
            (false, true) => false,
            (false, false) => (self.e, self.m) < (other.e, other.m),
        }
    }
}

/// `getAssetsTotal`: `sfAssetsTotal`, or `AssetsAvailable + AssetsDeployed` rounded downward on
/// FixedPrecision vaults.
fn assets_total(vault: &STObject) -> Result<WideTotal, TxEngineError> {
    if vault_version(vault) != VaultVersion::FixedPrecision {
        return WideTotal::from_field(vault, &sf::ASSETS_TOTAL);
    }
    Ok(WideTotal::add_downward(
        WideTotal::from_field(vault, &sf::ASSETS_AVAILABLE)?,
        WideTotal::from_field(vault, &sf::ASSETS_DEPLOYED)?,
    ))
}

/// `checkAssetsMaximum(vault, amount)`.
fn check_assets_maximum(vault: &STObject, amount: Number) -> Result<TER, TxEngineError> {
    let asset = vault_asset(vault)?;
    Ok(
        if is_on_vault_base_grid(asset, amount, rails::vault_base_scale(vault)?) {
            TER::TesSuccess
        } else {
            TER::TecPrecisionLoss
        },
    )
}

/// `associateAsset(vault, asset)`: rounds every present Number field to `asset`, dropping it
/// when the rounded value is the `soeDEFAULT` zero. A value out of range for `asset` throws in
/// `rippled`, which `Transactor::operator()` turns into `tefEXCEPTION`.
fn associate_vault_asset(vault: &mut STObject, asset: Issue) -> Result<TER, TxEngineError> {
    for field in VAULT_NUMBER_FIELDS {
        let Some(raw) = vault.get_number(&field) else {
            continue;
        };
        let value = number_from_st(raw)?;
        if !is_representable(asset, value) {
            return Ok(TER::TefException);
        }
        let rounded = round_to_asset(asset, value)?;
        if rounded.is_zero() {
            vault.remove(&field);
        } else {
            vault.set_number(field, st_number(rounded))?;
        }
    }
    Ok(TER::TesSuccess)
}

/// `Asset::getIssuer()` for non-XRP assets.
fn asset_issuer(asset: &Issue) -> Option<AccountId> {
    match asset {
        Issue::Xrp => None,
        Issue::Iou { issuer, .. } => Some(*issuer),
        Issue::Mpt { mpt_id } => {
            let mut raw = [0u8; 20];
            raw.copy_from_slice(&mpt_id[4..24]);
            Some(AccountId(raw))
        }
    }
}

/// `ReadView::read`, treating a type mismatch as absent (as `rippled` does).
fn read_entry(view: &dyn ReadView, keylet: &Keylet) -> Result<Option<STObject>, TxEngineError> {
    match view.read(keylet) {
        Err(TxEngineError::LedgerEntryTypeMismatch { .. }) => Ok(None),
        other => other,
    }
}

/// `isPseudoAccount(view, accountID)`.
fn is_pseudo_account_id(view: &dyn ReadView, id: &AccountId) -> Result<bool, TxEngineError> {
    Ok(read_entry(view, &Keylet::account(id))?.is_some_and(|sle| is_pseudo_account(&sle)))
}

/// `isFrozen(view, account, asset)` for an asset whose issuer is not a vault pseudo-account
/// (callers reject those first, so the vault-share recursion in `isVaultPseudoAccountFrozen`
/// never applies).
fn is_asset_frozen(
    view: &dyn ReadView,
    account: &AccountId,
    asset: &Issue,
) -> Result<bool, TxEngineError> {
    match asset {
        Issue::Xrp => Ok(false),
        Issue::Iou { currency, issuer } => is_frozen(view, account, currency, issuer),
        Issue::Mpt { mpt_id } => is_mpt_frozen(view, account, mpt_id),
    }
}

/// `authorizeMPToken` issuer path without `tfMPTUnauthorize`: sets `lsfMPTAuthorized` on
/// `holder`'s `MPToken`.
fn mptoken_issuer_authorize(
    view: &mut dyn ApplyView,
    mpt_id: &[u8; 24],
    issuer: &AccountId,
    holder: &AccountId,
) -> Result<TER, TxEngineError> {
    if view.peek(&Keylet::account(issuer))?.is_none() {
        return Ok(TER::TecInternal);
    }
    let iss_k = Keylet::mptoken_issuance(mpt_id);
    let Some(iss) = read_entry(view, &iss_k)? else {
        return Ok(TER::TecInternal);
    };
    if iss.get_account(&sf::ISSUER) != Some(*issuer) {
        return Ok(TER::TecInternal);
    }
    let tok_k = Keylet::mptoken(&iss_k.key, holder);
    let Some(mut tok) = view.peek(&tok_k)? else {
        return Ok(TER::TecInternal);
    };
    let flags_in = tok.flags();
    let flags_out = flags_in | LSF_MPT_AUTHORIZED;
    if flags_in != flags_out {
        tok.set_u32(sf::FLAGS, flags_out)?;
    }
    view.update(tok_k.key, tok)?;
    Ok(TER::TesSuccess)
}

/// `keylet::vault(vaultID)`.
fn vault_keylet(id: Hash256) -> Keylet {
    Keylet::new(id, LedgerEntryType::Vault)
}

/// `keylet::permissionedDomain(domainID)`.
fn domain_keylet(id: Hash256) -> Keylet {
    Keylet::new(id, LedgerEntryType::PermissionedDomain)
}

fn amount_positive(amount: &STAmount) -> bool {
    !amount.is_zero() && !amount.is_negative()
}

fn vault_ratio(
    total: Number,
    portion: &STAmount,
    supply: Number,
    rounding: RoundingMode,
) -> Result<Number, TER> {
    total
        .mul_round(Number::from_amount(portion), rounding)
        .and_then(|n| n.div_round(supply, rounding))
        .map_err(|_| TER::TecPathDry)
}

const PARITY_RATE: u64 = 1_000_000_000;
const NEAREST: RoundingMode = RoundingMode::ToNearest;

struct VaultRedemption {
    asset: Issue,
    share_id: [u8; 24],
    outstanding: u64,
    asset_total: Number,
}

impl VaultRedemption {
    fn new(
        vault: &STObject,
        asset: Issue,
        share_id: [u8; 24],
        issuance: &STObject,
        waive_loss: bool,
    ) -> Result<Self, TER> {
        let total = assets_total(vault).map_err(|_| TER::TecPathDry)?;
        // getAssetsTotal uses Downward, including the signed-mantissa drop in Number.cpp.
        let total = Number::from_i128_with_exp(total.m as i128, total.e, RoundingMode::Downward)
            .map_err(|_| TER::TecPathDry)?;
        let asset_total = if waive_loss {
            total
        } else {
            let loss = vault_number(vault, &sf::LOSS_UNREALIZED).map_err(|_| TER::TecPathDry)?;
            total
                .sub_round(loss, NEAREST)
                .map_err(|_| TER::TecPathDry)?
        };
        Ok(Self {
            asset,
            share_id,
            outstanding: issuance.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0),
            asset_total,
        })
    }

    fn assets_to_shares(&self, assets: &STAmount, truncate: bool) -> Result<STAmount, TER> {
        if assets.is_negative() || assets.issue() != self.asset {
            return Err(TER::TecInternal);
        }
        let shares = if self.asset_total.is_zero() {
            Number::ZERO
        } else {
            vault_ratio(
                Number::from_u64(self.outstanding),
                assets,
                self.asset_total,
                NEAREST,
            )?
        };
        let rounding = if truncate {
            RoundingMode::TowardsZero
        } else {
            NEAREST
        };
        shares
            .to_stamount(
                Issue::Mpt {
                    mpt_id: self.share_id,
                },
                rounding,
            )
            .map_err(|_| TER::TecPathDry)
    }

    fn shares_to_assets(&self, shares: &STAmount) -> Result<STAmount, TER> {
        let amount = if self.asset_total.is_zero() {
            Number::ZERO
        } else {
            vault_ratio(
                self.asset_total,
                shares,
                Number::from_u64(self.outstanding),
                NEAREST,
            )?
        };
        amount
            .to_stamount(self.asset, NEAREST)
            .map_err(|_| TER::TecPathDry)
    }
}

fn vault_share_id(vault: &STObject) -> Result<[u8; 24], TxEngineError> {
    Ok(vault
        .get_h192(&sf::SHARE_MPT_ID)
        .ok_or(TxEngineError::MissingField("ShareMPTID"))?
        .0)
}

fn vault_pseudo(vault: &STObject) -> Result<AccountId, TxEngineError> {
    vault
        .get_account(&sf::ACCOUNT)
        .ok_or(TxEngineError::MissingField("Account"))
}

/// `isSoleShareholder`: compare the ledger fields, not a spendable-balance query.
fn is_sole_shareholder(
    view: &dyn ReadView,
    holder: &AccountId,
    issuance_key: &Keylet,
    issuance: &STObject,
) -> Result<bool, TxEngineError> {
    let outstanding = issuance.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
    Ok(outstanding != 0
        && view
            .read(&Keylet::mptoken(&issuance_key.key, holder))?
            .and_then(|token| token.get_u64(&sf::MPT_AMOUNT))
            == Some(outstanding))
}

fn withdrawal_rate(
    view: &dyn ReadView,
    account: &AccountId,
    dst: &AccountId,
    asset: &Issue,
) -> Result<u64, TxEngineError> {
    if !view.rules().enabled(&feature_ids::FIX_CLEANUP3_5_0)
        || account == dst
        || asset_issuer(asset).is_some_and(|issuer| issuer == *account || issuer == *dst)
    {
        return Ok(PARITY_RATE);
    }
    match asset {
        Issue::Xrp => Ok(PARITY_RATE),
        Issue::Iou { issuer, .. } => Ok(u64::from(transfer_rate(view, issuer)?)),
        Issue::Mpt { mpt_id } => mpt_transfer_rate(view, mpt_id),
    }
}

fn withdrawal_fee(amount: &STAmount, rate: u64, add: bool) -> Result<STAmount, TER> {
    if rate == PARITY_RATE || amount.is_zero() {
        return Ok(*amount);
    }
    let (num, den) = if add {
        (rate, PARITY_RATE)
    } else {
        (PARITY_RATE, rate)
    };
    let den = u128::from(den);
    let numerator = u128::from(amount.mantissa()) * u128::from(num);
    let mut quotient = numerator / den;
    let mut remainder = numerator % den;
    match amount.issue() {
        Issue::Mpt { mpt_id } => {
            let result = quotient + u128::from(add && remainder != 0);
            STAmount::mpt(
                u64::try_from(result).map_err(|_| TER::TecPathDry)?,
                false,
                mpt_id,
            )
            .map_err(|_| TER::TecPathDry)
        }
        issue @ Issue::Iou { currency, issuer } => {
            // IOUAmount::mulRatio keeps up to 18 decimal digits before normalizing,
            // then moves one canonical ULP up for a positive discarded remainder.
            let mut exponent = i32::from(amount.exponent());
            if remainder != 0 {
                let mut scale = 1;
                while quotient * scale <= 100_000_000_000_000_000 {
                    scale *= 10;
                    exponent -= 1;
                }
                quotient = quotient * scale + (remainder * scale) / den;
                remainder = (remainder * scale) % den;
            }
            while quotient > 1_000_000_000_000_000_000 {
                if quotient % 10 != 0 {
                    remainder = 1;
                }
                quotient /= 10;
                exponent += 1;
            }
            let rounded = Number::new(quotient as i64, exponent)
                .and_then(|n| n.to_stamount(issue, NEAREST))
                .map_err(|_| TER::TecPathDry)?;
            if !add || remainder == 0 {
                return Ok(rounded);
            }
            let (m, e) = if rounded.is_zero() {
                (
                    xrpl_codec::amount::MIN_IOU_MANTISSA,
                    i32::from(xrpl_codec::amount::MIN_IOU_EXP),
                )
            } else {
                (rounded.mantissa() + 1, i32::from(rounded.exponent()))
            };
            STAmount::iou_from_u64(m, e, false, currency, issuer).map_err(|_| TER::TecPathDry)
        }
        Issue::Xrp => Err(TER::TefInternal),
    }
}

fn outflow_balance(vault: &STObject, debit: &STAmount) -> Result<(Number, Number), TER> {
    let field = if vault_version(vault) == VaultVersion::FixedPrecision {
        sf::ASSETS_AVAILABLE
    } else {
        sf::ASSETS_TOTAL
    };
    let before = vault_number(vault, &field).map_err(|_| TER::TecPathDry)?;
    let after = before
        .sub_round(Number::from_amount(debit), NEAREST)
        .map_err(|_| TER::TecPathDry)?;
    Ok((before, after))
}

fn check_vault_debit_dust(vault: &STObject, debit: &STAmount) -> Result<(), TER> {
    if debit.is_zero() || debit.is_integral() {
        return Ok(());
    }
    let (before, after) = outflow_balance(vault, debit)?;
    let round = |n: Number| round_to_asset(debit.issue(), n).map_err(|_| TER::TecPathDry);
    if round(after)? == round(before)? {
        Err(TER::TecPrecisionLoss)
    } else {
        Ok(())
    }
}

fn clamp_vault_outflow(vault: &STObject, debit: &STAmount) -> Result<STAmount, TER> {
    if debit.is_integral() {
        return Ok(*debit);
    }
    let (_, after) = outflow_balance(vault, debit)?;
    let asset = debit.issue();
    let clamped = (|| -> Result<_, TxEngineError> {
        // FixedPrecision uses the posterior cash grid, not the cached total grid.
        Ok(if vault_version(vault) == VaultVersion::FixedPrecision {
            let scale = rails::live_scale(after, asset, rails::fixed_base_scale(vault)?)?;
            debit
                .neg()
                .round_to_scale(scale, RoundingMode::TowardsZero)?
                .neg()
        } else {
            debit.round_to_scale(
                rails::scale_of(after, asset, NEAREST)?,
                RoundingMode::Downward,
            )?
        })
    })()
    .map_err(|_| TER::TecPathDry)?;
    if clamped.is_zero() {
        Err(TER::TecPrecisionLoss)
    } else {
        Ok(clamped)
    }
}

fn debit_vault_cash(
    vault: &mut STObject,
    debit: &STAmount,
    clear: bool,
) -> Result<TER, TxEngineError> {
    if vault_version(vault) == VaultVersion::FixedPrecision {
        return rails::adjust_vault_balances(
            vault,
            &rails::VaultBalanceChange {
                cash: Some(debit.neg()),
                ..Default::default()
            },
        );
    }
    for field in [sf::ASSETS_TOTAL, sf::ASSETS_AVAILABLE] {
        let value = if clear {
            Number::ZERO
        } else {
            match vault_number(vault, &field)?.sub_round(Number::from_amount(debit), NEAREST) {
                Ok(v) => v,
                Err(_) => return Ok(TER::TecPathDry),
            }
        };
        rails::set_number_field(vault, field, value)?;
    }
    Ok(TER::TesSuccess)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flags::ApplyFlags;
    use xrpl_codec::TransactionType;

    fn rules(vault_on: bool) -> Rules {
        let mut r = Rules::mainnet_defaults();
        if vault_on {
            r.enable(feature_ids::SINGLE_ASSET_VAULT);
        } else {
            r.disable(&feature_ids::SINGLE_ASSET_VAULT);
        }
        r
    }

    fn tx_for(tt: TransactionType) -> STObject {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, tt.as_u16()).unwrap();
        tx.set_account(sf::ACCOUNT, AccountId([7u8; 20])).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        match tt {
            TransactionType::VaultCreate => tx.set_issue(sf::ASSET, Issue::Xrp).unwrap(),
            _ => tx.set_h256(sf::VAULT_ID, Hash256([9u8; 32])).unwrap(),
        }
        if tt == TransactionType::VaultSet {
            tx.set_vl(sf::DATA, vec![1]).unwrap();
        }
        tx
    }

    fn extra_features(t: &dyn Transactor, tt: TransactionType, vault_on: bool) -> TER {
        let tx = tx_for(tt);
        let r = rules(vault_on);
        let ctx = PreflightContext {
            tx: &tx,
            tx_id: Hash256([0u8; 32]),
            rules: &r,
            flags: ApplyFlags::NONE,
            network_id: None,
            parent_batch_id: None,
        };
        t.check_extra_features(&ctx)
    }

    /// Fails if the SingleAssetVault gate is removed from any wired `check_extra_features`.
    #[test]
    fn check_extra_features_gates_on_single_asset_vault() {
        let wired: [(&dyn Transactor, TransactionType); 4] = [
            (&VaultCreate, TransactionType::VaultCreate),
            (&VaultSet, TransactionType::VaultSet),
            (&VaultDelete, TransactionType::VaultDelete),
            (&VaultDeposit, TransactionType::VaultDeposit),
        ];
        for (t, tt) in wired {
            assert_eq!(extra_features(t, tt, false), TER::TemDisabled, "{tt:?} off");
            assert_eq!(extra_features(t, tt, true), TER::TesSuccess, "{tt:?} on");
        }
    }

    #[test]
    fn vault_create_also_requires_mptokens_v1() {
        let tx = tx_for(TransactionType::VaultCreate);
        let mut r = rules(true);
        r.disable(&feature_ids::MP_TOKENS_V1);
        let ctx = PreflightContext {
            tx: &tx,
            tx_id: Hash256([0u8; 32]),
            rules: &r,
            flags: ApplyFlags::NONE,
            network_id: None,
            parent_batch_id: None,
        };
        assert_eq!(VaultCreate.check_extra_features(&ctx), TER::TemDisabled);
    }

    #[test]
    fn fixed_precision_redemption_preserves_downward_total_rounding() {
        let mut vault = STObject::new();
        vault.set_u8(sf::LE_VERSION, 2).unwrap();
        vault
            .set_number(
                sf::ASSETS_AVAILABLE,
                STNumber::new(9_900_000_000_000_123, -7),
            )
            .unwrap();
        vault
            .set_number(sf::ASSETS_DEPLOYED, STNumber::new(456, -10))
            .unwrap();
        let redemption = VaultRedemption::new(&vault, Issue::Xrp, [0; 24], &STObject::new(), true)
            .expect("rippled's downward-normalized total fits");
        // Number.cpp's doNormalize drops the low digit when the magnitude exceeds kMaxRep.
        assert_eq!(
            redemption.asset_total,
            Number::new(990_000_000_000_012_345, -9).unwrap()
        );
    }

    fn wide(m: i64, e: i32) -> WideTotal {
        WideTotal::from_st(STNumber::new(m, e)).unwrap()
    }

    #[test]
    fn wide_total_keeps_the_nineteenth_digit() {
        // 9.3e20 + 4e2 = 930000000000000000400: rippled's 19-digit Downward sum is
        // 9300000000000000004e2, whose mantissa exceeds i64::MAX.
        let sum = WideTotal::add_downward(wide(9_300_000_000_000_000, 5), wide(4, 2));
        assert_eq!(sum.m, 9_300_000_000_000_000_004);
        assert_eq!(sum.e, 2);
        // A 16-digit cap equal to the 18-digit truncation is still below the total.
        assert!(wide(9_300_000_000_000_000, 5).lt(sum));
        // Far-apart terms: the small one truncates away.
        let far = WideTotal::add_downward(wide(1, 40), wide(7, 0));
        assert_eq!(far, wide(1, 40));
        assert!(wide(0, 0).is_zero());
        assert!(wide(0, 0).lt(wide(1, -5)));
        assert!(!wide(1, -5).lt(wide(0, 0)));
    }

    #[test]
    fn base_grid_matches_round_to_scale_towards_zero() {
        let usd = Issue::Iou {
            currency: xrpl_codec::Currency::from_iso("USD").unwrap(),
            issuer: AccountId([3u8; 20]),
        };
        let n = |m: i64, e: i32| Number::new(m, e).unwrap();
        // Scale 6 => base scale -6.
        assert!(is_on_vault_base_grid(usd, n(1_234_567, -6), -6));
        assert!(!is_on_vault_base_grid(usd, n(12_345_678, -7), -6));
        // More than 16 significant digits is not representable exactly.
        assert!(!is_on_vault_base_grid(usd, n(12_345_678_901_234_567, 0), 0));
        // Integral assets only need exact representability.
        assert!(is_on_vault_base_grid(Issue::Xrp, n(5, 0), 0));
        assert!(!is_on_vault_base_grid(Issue::Xrp, n(5, -1), 0));
    }

    #[test]
    fn vault_preflights_reject_xrp_exceeding_legal_net() {
        use crate::transactor::run_preflight;

        let oversized = STAmount::Xrp {
            drops: 100_000_000_000_000_001,
            negative: false,
        };
        let mut r_with_fix = rules(true);
        r_with_fix.enable(feature_ids::FIX_CLEANUP3_2_0);
        let mut r_without_fix = rules(true);
        r_without_fix.disable(&feature_ids::FIX_CLEANUP3_2_0);
        let vault_id = Hash256([0x11u8; 32]);

        let pf = |tx: &STObject, t: &dyn Transactor, r: &Rules| {
            run_preflight(
                t,
                &PreflightContext {
                    tx,
                    tx_id: Hash256([0x99u8; 32]),
                    rules: r,
                    flags: ApplyFlags::PREVERIFIED_SIG,
                    network_id: None,
                    parent_batch_id: None,
                },
            )
        };

        let mut dep = tx_for(TransactionType::VaultDeposit);
        dep.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        dep.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        dep.set_h256(sf::VAULT_ID, vault_id).unwrap();
        dep.set_amount(sf::AMOUNT, oversized).unwrap();
        assert_eq!(pf(&dep, &VaultDeposit, &r_with_fix), TER::TemBadAmount);
        assert_eq!(pf(&dep, &VaultDeposit, &r_without_fix), TER::TesSuccess);

        let mut wd = tx_for(TransactionType::VaultWithdraw);
        wd.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        wd.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        wd.set_h256(sf::VAULT_ID, vault_id).unwrap();
        wd.set_amount(sf::AMOUNT, oversized).unwrap();
        assert_eq!(pf(&wd, &VaultWithdraw, &r_with_fix), TER::TemBadAmount);
        assert_eq!(pf(&wd, &VaultWithdraw, &r_without_fix), TER::TesSuccess);

        let mut cb = tx_for(TransactionType::VaultClawback);
        cb.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        cb.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        cb.set_h256(sf::VAULT_ID, vault_id).unwrap();
        cb.set_account(sf::HOLDER, AccountId([2u8; 20])).unwrap();
        cb.set_amount(sf::AMOUNT, oversized).unwrap();
        assert_eq!(pf(&cb, &VaultClawback, &r_with_fix), TER::TemBadAmount);
    }
}
