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
    lsf_credential, LSF_DEFAULT_RIPPLE, LSF_DEPOSIT_AUTH, LSF_DISABLE_MASTER, LSF_HIGH_RESERVE,
    LSF_LOW_RESERVE, LSF_MPT_AUTHORIZED, LSF_MPT_CAN_ESCROW, LSF_MPT_CAN_TRADE,
    LSF_MPT_CAN_TRANSFER, LSF_MPT_LOCKED, LSF_MPT_REQUIRE_AUTH, TF_UNIVERSAL,
};
use crate::helpers::{
    can_mpt_transfer, direct_send_no_fee, has_expired, is_frozen, is_global_frozen,
    is_mpt_authorized, is_mpt_frozen, is_pseudo_account, trust_create, trust_delete, xrp_liquid,
    TrustCreateParams,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::amm_math::{pseudo_account_address, Number};
use crate::tx::mptoken::K_MAX_MP_TOKEN_METADATA_LENGTH;
use crate::view::{ApplyView, ReadView};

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
fn get_assets_total(vault: &STObject) -> Result<WideTotal, TxEngineError> {
    if vault_version(vault) != VaultVersion::FixedPrecision {
        return WideTotal::from_field(vault, &sf::ASSETS_TOTAL);
    }
    Ok(WideTotal::add_downward(
        WideTotal::from_field(vault, &sf::ASSETS_AVAILABLE)?,
        WideTotal::from_field(vault, &sf::ASSETS_DEPLOYED)?,
    ))
}

/// `fixedBaseScale(vault)`.
fn fixed_base_scale(vault: &STObject) -> Result<i32, TxEngineError> {
    let asset = vault_asset(vault)?;
    Ok(vault_base_scale(
        &asset,
        vault.get_u8(&sf::SCALE).unwrap_or(0),
    ))
}

/// `getVaultBaseScale(vault)`. Legacy and CashBasis vaults use the live scale of
/// `AssetsTotal` (`scale(assetsTotal, asset)` = `STAmount{asset, n}.exponent()`).
fn get_vault_base_scale(vault: &STObject) -> Result<i32, TxEngineError> {
    match vault_version(vault) {
        VaultVersion::FixedPrecision => fixed_base_scale(vault),
        VaultVersion::Legacy | VaultVersion::CashBasis => {
            let asset = vault_asset(vault)?;
            // Not FixedPrecision: getAssetsTotal is the stored sfAssetsTotal.
            let total = vault_number(vault, &sf::ASSETS_TOTAL)?;
            Ok(i32::from(
                total
                    .to_stamount(asset, RoundingMode::ToNearest)?
                    .exponent(),
            ))
        }
    }
}

/// `checkAssetsMaximum(vault, amount)`.
fn check_assets_maximum(vault: &STObject, amount: Number) -> Result<TER, TxEngineError> {
    let asset = vault_asset(vault)?;
    Ok(
        if is_on_vault_base_grid(asset, amount, get_vault_base_scale(vault)?) {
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

/// `canAddHolding(view, asset)`.
fn can_add_holding(view: &dyn ReadView, asset: &Issue) -> Result<TER, TxEngineError> {
    match asset {
        Issue::Xrp => Ok(TER::TesSuccess),
        Issue::Iou { issuer, .. } => {
            let Some(sle) = read_entry(view, &Keylet::account(issuer))? else {
                return Ok(TER::TerNoAccount);
            };
            if !sle.is_flag(LSF_DEFAULT_RIPPLE) {
                return Ok(TER::TerNoRipple);
            }
            Ok(TER::TesSuccess)
        }
        Issue::Mpt { mpt_id } => {
            let Some(iss) = read_entry(view, &Keylet::mptoken_issuance(mpt_id))? else {
                return Ok(TER::TecObjectNotFound);
            };
            if !iss.is_flag(LSF_MPT_CAN_TRANSFER) {
                return Ok(TER::TecNoAuth);
            }
            Ok(TER::TesSuccess)
        }
    }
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

/// `checkReserve` without a sponsor: `priorBalance < accountReserve(ownerCount + delta)`.
fn reserve_short(view: &dyn ApplyView, sle: &STObject, prior_balance: u64, delta: u32) -> bool {
    let owner_count = sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0);
    prior_balance
        < view
            .fees()
            .account_reserve(owner_count.saturating_add(delta), 1)
}

/// `createPseudoAccount(view, pseudoOwnerKey, sfVaultID)`.
fn create_vault_pseudo_account(
    view: &mut dyn ApplyView,
    vault_key: Hash256,
) -> Result<Result<AccountId, TER>, TxEngineError> {
    let Some(pseudo) = pseudo_account_address(view, &vault_key)? else {
        return Ok(Err(TER::TecDuplicate));
    };
    let mut sle = STObject::new();
    sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())?;
    sle.set_account(sf::ACCOUNT, pseudo)?;
    sle.set_amount(sf::BALANCE, xrpl_codec::STAmount::zero_xrp())?;
    let seqno = if view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT)
        || view.rules().enabled(&feature_ids::LENDING_PROTOCOL)
    {
        0
    } else {
        view.seq()
    };
    sle.set_u32(sf::SEQUENCE, seqno)?;
    sle.set_u32(
        sf::FLAGS,
        LSF_DISABLE_MASTER | LSF_DEFAULT_RIPPLE | LSF_DEPOSIT_AUTH,
    )?;
    sle.set_u32(sf::OWNER_COUNT, 0)?;
    sle.set_h256(sf::VAULT_ID, vault_key)?;
    view.insert(Keylet::account(&pseudo).key, sle)?;
    Ok(Ok(pseudo))
}

/// `authorizeMPToken` holder path without `tfMPTUnauthorize`: creates `account`'s `MPToken`.
fn mptoken_holder_create(
    view: &mut dyn ApplyView,
    prior_balance: u64,
    mpt_id: &[u8; 24],
    account: &AccountId,
) -> Result<TER, TxEngineError> {
    let Some(sle_acct) = view.peek(&Keylet::account(account))? else {
        return Ok(TER::TecInternal);
    };
    // Free tier: the reserve is only enforced from the third owned object.
    if sle_acct.get_u32(&sf::OWNER_COUNT).unwrap_or(0) >= 2
        && reserve_short(view, &sle_acct, prior_balance, 1)
    {
        return Ok(TER::TecInsufficientReserve);
    }
    let iss_k = Keylet::mptoken_issuance(mpt_id);
    let issuer_is_account = match read_entry(view, &iss_k)? {
        Some(iss) => iss.get_account(&sf::ISSUER) == Some(*account),
        None => true,
    };
    if issuer_is_account && view.rules().enabled(&feature_ids::LENDING_PROTOCOL) {
        return Ok(TER::TecInternal);
    }
    let tok_k = Keylet::mptoken(&iss_k.key, account);
    let Some(page) = owner_dir_add(view, account, tok_k.key)? else {
        return Ok(TER::TecDirFull);
    };
    let mut tok = STObject::new();
    tok.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())?;
    tok.set_account(sf::ACCOUNT, *account)?;
    tok.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(*mpt_id))?;
    tok.set_u32(sf::FLAGS, 0)?;
    tok.set_u64(sf::OWNER_NODE, page)?;
    view.insert(tok_k.key, tok)?;
    let _ = adjust_owner_count(view, account, 1)?;
    Ok(TER::TesSuccess)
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

/// `addEmptyHolding(ctx, accountID, priorBalance, asset)`.
fn add_empty_holding(
    view: &mut dyn ApplyView,
    account: &AccountId,
    prior_balance: u64,
    asset: &Issue,
) -> Result<TER, TxEngineError> {
    match asset {
        Issue::Xrp => Ok(TER::TesSuccess),
        Issue::Iou { currency, issuer } => {
            if account == issuer {
                return Ok(TER::TesSuccess);
            }
            let index = Keylet::ripple_state(issuer, account, currency);
            let fix340 = view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0);
            if fix340 && view.exists(&index)? {
                return Ok(TER::TecDuplicate);
            }
            if is_global_frozen(view, issuer)? {
                return Ok(TER::TecFrozen);
            }
            let sle_src = view.peek(&Keylet::account(issuer))?;
            let sle_dst = view.peek(&Keylet::account(account))?;
            let (Some(sle_src), Some(sle_dst)) = (sle_src, sle_dst) else {
                return Ok(TER::TefInternal);
            };
            if !sle_src.is_flag(LSF_DEFAULT_RIPPLE) {
                return Ok(if fix340 {
                    TER::TerNoRipple
                } else {
                    TER::TecInternal
                });
            }
            if !fix340 && view.exists(&index)? {
                return Ok(TER::TecDuplicate);
            }
            if reserve_short(view, &sle_dst, prior_balance, 1) {
                return Ok(TER::TecNoLineInsufReserve);
            }
            trust_create(
                view,
                &TrustCreateParams {
                    src: *issuer,
                    dst: *account,
                    currency: *currency,
                    balance: xrpl_codec::STAmount::zero_iou(*currency, AccountId::NO_ACCOUNT)?,
                    limit: xrpl_codec::STAmount::zero_iou(*currency, *account)?,
                    auth: false,
                    no_ripple: true,
                    freeze: false,
                    deep_freeze: false,
                    quality_in: 0,
                    quality_out: 0,
                },
            )
        }
        Issue::Mpt { mpt_id } => {
            let iss_k = Keylet::mptoken_issuance(mpt_id);
            let Some(iss) = view.peek(&iss_k)? else {
                return Ok(TER::TefInternal);
            };
            if iss.is_flag(LSF_MPT_LOCKED) {
                return Ok(TER::TefInternal);
            }
            if view.peek(&Keylet::mptoken(&iss_k.key, account))?.is_some() {
                return Ok(TER::TecDuplicate);
            }
            if asset_issuer(asset) == Some(*account) {
                return Ok(TER::TesSuccess);
            }
            mptoken_holder_create(view, prior_balance, mpt_id, account)
        }
    }
}

/// Arguments for the vault share issuance (`MPTokenIssuanceCreate::create`).
struct ShareIssuance<'a> {
    pseudo: AccountId,
    flags: u32,
    scale: u8,
    metadata: Option<&'a [u8]>,
    domain: Option<Hash256>,
    reference_holding: Option<Hash256>,
}

/// `MPTokenIssuanceCreate::create` with `priorBalance = nullopt` and `sequence = 1`.
fn create_share_issuance(
    view: &mut dyn ApplyView,
    args: &ShareIssuance<'_>,
) -> Result<Result<[u8; 24], TER>, TxEngineError> {
    if view.peek(&Keylet::account(&args.pseudo))?.is_none() {
        return Ok(Err(TER::TecInternal));
    }
    let mpt_id = Keylet::make_mpt_id(1, &args.pseudo);
    let iss_k = Keylet::mptoken_issuance(&mpt_id);
    let Some(page) = owner_dir_add(view, &args.pseudo, iss_k.key)? else {
        return Ok(Err(TER::TecDirFull));
    };
    let mut sle = STObject::new();
    sle.set_u16(
        sf::LEDGER_ENTRY_TYPE,
        LedgerEntryType::MPTokenIssuance.as_u16(),
    )?;
    sle.set_u32(sf::FLAGS, args.flags & !TF_UNIVERSAL)?;
    sle.set_account(sf::ISSUER, args.pseudo)?;
    sle.set_u64(sf::OUTSTANDING_AMOUNT, 0)?;
    sle.set_u64(sf::OWNER_NODE, page)?;
    sle.set_u32(sf::SEQUENCE, 1)?;
    // sfAssetScale is soeDEFAULT: a zero scale leaves it absent.
    if args.scale != 0 {
        sle.set_u8(sf::ASSET_SCALE, args.scale)?;
    }
    if let Some(meta) = args.metadata {
        sle.set_vl(sf::MPTOKEN_METADATA, meta.to_vec())?;
    }
    if let Some(domain) = args.domain {
        sle.set_h256(sf::DOMAIN_ID, domain)?;
    }
    if let Some(holding) = args.reference_holding {
        let Some(h) = view.read(&Keylet::unchecked(holding))? else {
            return Ok(Err(TER::TecInternal));
        };
        let ty = h
            .get_u16(&sf::LEDGER_ENTRY_TYPE)
            .and_then(LedgerEntryType::from_u16);
        if !matches!(
            ty,
            Some(LedgerEntryType::MPToken | LedgerEntryType::RippleState)
        ) {
            return Ok(Err(TER::TecInternal));
        }
        sle.set_h256(sf::REFERENCE_HOLDING, holding)?;
    }
    view.insert(iss_k.key, sle)?;
    let _ = adjust_owner_count(view, &args.pseudo, 1)?;
    Ok(Ok(mpt_id))
}

// ---------------------------------------------------------------------------
// VaultCreate (65)
// ---------------------------------------------------------------------------

/// `VaultCreate` (`ttVAULT_CREATE = 65`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct VaultCreate;

impl Transactor for VaultCreate {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::SINGLE_ASSET_VAULT)
            || !ctx.rules.enabled(&feature_ids::MP_TOKENS_V1)
        {
            return TER::TemDisabled;
        }
        if ctx.tx.contains(&sf::DOMAIN_ID) && !ctx.rules.enabled(&feature_ids::PERMISSIONED_DOMAINS)
        {
            return TER::TemDisabled;
        }
        if !ctx.rules.enabled(&feature_ids::LENDING_PROTOCOL_V1_1)
            && (ctx.tx.contains(&sf::VAULT_KIND)
                || ctx.tx.contains(&sf::SUBSCRIPTION_DATE)
                || ctx.tx.contains(&sf::REDEMPTION_DATE))
        {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_VAULT_CREATE_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(asset) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };

        if !valid_data_length(ctx.tx.get_vl(&sf::DATA), K_MAX_DATA_PAYLOAD_LENGTH) {
            return TER::TemMalformed;
        }

        if let Some(policy) = ctx.tx.get_u8(&sf::WITHDRAWAL_POLICY) {
            if policy != K_VAULT_STRATEGY_FIRST_COME_FIRST_SERVE {
                return TER::TemMalformed;
            }
        }

        if let Some(domain) = ctx.tx.get_h256(&sf::DOMAIN_ID) {
            if domain.is_zero() || !ctx.tx.is_flag(TF_VAULT_PRIVATE) {
                return TER::TemMalformed;
            }
        }

        if let Some(raw) = ctx.tx.get_number(&sf::ASSETS_MAXIMUM) {
            let Ok(max) = number_from_st(raw) else {
                return TER::TemMalformed;
            };
            if max.is_negative() {
                return TER::TemMalformed;
            }
            if ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_5_0) && !is_representable(asset, max) {
                return TER::TemMalformed;
            }
        }

        if let Some(meta) = ctx.tx.get_vl(&sf::MPTOKEN_METADATA) {
            if meta.is_empty() || meta.len() > K_MAX_MP_TOKEN_METADATA_LENGTH {
                return TER::TemMalformed;
            }
        }

        if let Some(scale) = ctx.tx.get_u8(&sf::SCALE) {
            if !matches!(asset, Issue::Iou { .. }) {
                return TER::TemMalformed;
            }
            let maximum = if default_vault_version(ctx.rules) == VaultVersion::FixedPrecision {
                K_FIXED_PRECISION_VAULT_MAXIMUM_IOU_SCALE
            } else {
                K_LEGACY_VAULT_MAXIMUM_IOU_SCALE
            };
            if scale > maximum {
                return TER::TemMalformed;
            }
        }

        if !is_valid_vault_kind(ctx.tx) {
            return TER::TemMalformed;
        }
        let sub = ctx.tx.get_u32(&sf::SUBSCRIPTION_DATE);
        let red = ctx.tx.get_u32(&sf::REDEMPTION_DATE);
        if tx_vault_kind(ctx.tx) == VaultKind::ClosedEnded {
            let (Some(sub), Some(red)) = (sub, red) else {
                return TER::TemMalformed;
            };
            if !is_valid_closed_ended_gap(sub, red) {
                return TER::TemMalformed;
            }
        } else if sub.is_some() || red.is_some() {
            return TER::TemMalformed;
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(asset) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };

        match can_add_holding(ctx.view, &asset) {
            Ok(TER::TesSuccess) => {}
            Ok(ter) => return ter,
            Err(_) => return TER::TefInternal,
        }

        // A vault may not hold assets issued by a pseudo-account (vault shares, LP tokens).
        if let Some(issuer) = asset_issuer(&asset) {
            match is_pseudo_account_id(ctx.view, &issuer) {
                Ok(false) => {}
                Ok(true) => return TER::TecWrongAsset,
                Err(_) => return TER::TefInternal,
            }
        }

        match is_asset_frozen(ctx.view, &account, &asset) {
            Ok(false) => {}
            Ok(true) => {
                return if matches!(asset, Issue::Mpt { .. }) {
                    TER::TecLocked
                } else {
                    TER::TecFrozen
                };
            }
            Err(_) => return TER::TefInternal,
        }

        if let Some(domain) = ctx.tx.get_h256(&sf::DOMAIN_ID) {
            match read_entry(
                ctx.view,
                &Keylet::new(domain, LedgerEntryType::PermissionedDomain),
            ) {
                Ok(Some(_)) => {}
                Ok(None) => return TER::TecObjectNotFound,
                Err(_) => return TER::TefInternal,
            }
        }

        let vault_key = Keylet::vault(&account, seq_proxy_value(ctx.tx)).key;
        match pseudo_account_address(ctx.view, &vault_key) {
            Ok(Some(_)) => {}
            Ok(None) => return TER::TerAddressCollision,
            Err(_) => return TER::TefInternal,
        }

        if has_expired(ctx.view, ctx.tx.get_u32(&sf::SUBSCRIPTION_DATE))
            || has_expired(ctx.view, ctx.tx.get_u32(&sf::REDEMPTION_DATE))
        {
            return TER::TecExpired;
        }

        if let Some(raw) = ctx.tx.get_number(&sf::ASSETS_MAXIMUM) {
            if default_vault_version(ctx.view.rules()) == VaultVersion::FixedPrecision {
                let Ok(max) = number_from_st(raw) else {
                    return TER::TemMalformed;
                };
                let base = vault_base_scale(
                    &asset,
                    ctx.tx
                        .get_u8(&sf::SCALE)
                        .unwrap_or(K_VAULT_DEFAULT_IOU_SCALE),
                );
                if !is_on_vault_base_grid(asset, max, base) {
                    return TER::TecPrecisionLoss;
                }
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let tx = ctx.tx;
        let account = tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let asset = tx
            .get_issue(&sf::ASSET)
            .ok_or(TxEngineError::MissingField("Asset"))?;
        let sequence = seq_proxy_value(tx);
        let rules = ctx.view.rules().clone();

        if ctx.view.peek(&Keylet::account(&account))?.is_none() {
            return Ok(TER::TefInternal);
        }

        // dirLink the vault into the owner's directory.
        let vault_k = Keylet::vault(&account, sequence);
        let Some(owner_node) = owner_dir_add(ctx.view, &account, vault_k.key)? else {
            return Ok(TER::TecDirFull);
        };

        // The vault and its pseudo-account: OwnerCount += 2.
        let _ = adjust_owner_count(ctx.view, &account, 2)?;
        let Some(owner) = ctx.view.peek(&Keylet::account(&account))? else {
            return Ok(TER::TefInternal);
        };
        // `accountReserve(view, owner)` without featureSponsor: no pseudo exemption or hook.
        if reserve_short(ctx.view, &owner, ctx.pre_fee_balance, 0) {
            return Ok(TER::TecInsufficientReserve);
        }

        let pseudo = match create_vault_pseudo_account(ctx.view, vault_k.key)? {
            Ok(id) => id,
            Err(ter) => return Ok(ter),
        };

        let ter = add_empty_holding(ctx.view, &pseudo, ctx.pre_fee_balance, &asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }

        let scale = match asset {
            Issue::Iou { .. } => tx.get_u8(&sf::SCALE).unwrap_or(K_VAULT_DEFAULT_IOU_SCALE),
            Issue::Xrp | Issue::Mpt { .. } => 0,
        };

        let mut mpt_flags = 0u32;
        if !tx.is_flag(TF_VAULT_SHARE_NON_TRANSFERABLE) {
            mpt_flags |= LSF_MPT_CAN_ESCROW | LSF_MPT_CAN_TRADE | LSF_MPT_CAN_TRANSFER;
        }
        if tx.is_flag(TF_VAULT_PRIVATE) {
            mpt_flags |= LSF_MPT_REQUIRE_AUTH;
        }

        // Post-fixCleanup3_2_0 the share points at the pseudo-account's holding.
        let reference_holding = if rules.enabled(&feature_ids::FIX_CLEANUP3_2_0) {
            match asset {
                Issue::Xrp => None,
                Issue::Mpt { mpt_id } => {
                    Some(Keylet::mptoken(&Keylet::mptoken_issuance(&mpt_id).key, &pseudo).key)
                }
                Issue::Iou { currency, issuer } => {
                    Some(Keylet::ripple_state(&pseudo, &issuer, &currency).key)
                }
            }
        } else {
            None
        };

        let share_id = match create_share_issuance(
            ctx.view,
            &ShareIssuance {
                pseudo,
                flags: mpt_flags,
                scale,
                metadata: tx.get_vl(&sf::MPTOKEN_METADATA),
                domain: tx.get_h256(&sf::DOMAIN_ID),
                reference_holding,
            },
        )? {
            Ok(id) => id,
            Err(ter) => return Ok(ter),
        };

        let mut vault = STObject::new();
        vault.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Vault.as_u16())?;
        vault.set_issue(sf::ASSET, asset)?;
        vault.set_u32(sf::FLAGS, tx.flags() & TF_VAULT_PRIVATE)?;
        vault.set_u32(sf::SEQUENCE, sequence)?;
        vault.set_u64(sf::OWNER_NODE, owner_node)?;
        vault.set_account(sf::OWNER, account)?;
        vault.set_account(sf::ACCOUNT, pseudo)?;
        // AssetsTotal / AssetsAvailable / LossUnrealized start at the soeDEFAULT zero (absent).
        if let Some(raw) = tx.get_number(&sf::ASSETS_MAXIMUM) {
            let max = number_from_st(raw)?;
            if !max.is_zero() {
                vault.set_number(sf::ASSETS_MAXIMUM, st_number(max))?;
            }
        }
        vault.set_h192(sf::SHARE_MPT_ID, Hash192(share_id))?;
        if let Some(data) = tx.get_vl(&sf::DATA) {
            vault.set_vl(sf::DATA, data.to_vec())?;
        }
        vault.set_u8(
            sf::WITHDRAWAL_POLICY,
            tx.get_u8(&sf::WITHDRAWAL_POLICY)
                .unwrap_or(K_VAULT_STRATEGY_FIRST_COME_FIRST_SERVE),
        )?;
        if scale != 0 {
            vault.set_u8(sf::SCALE, scale)?;
        }
        let version = default_vault_version(&rules);
        // YieldUnrealized / AssetsDeployed on FixedPrecision start at zero (absent).
        if version != VaultVersion::Legacy {
            vault.set_u8(sf::LE_VERSION, version as u8)?;
            let kind = tx_vault_kind(tx);
            if kind == VaultKind::ClosedEnded {
                vault.set_u8(sf::VAULT_KIND, kind as u8)?;
                if let Some(sub) = tx.get_u32(&sf::SUBSCRIPTION_DATE) {
                    vault.set_u32(sf::SUBSCRIPTION_DATE, sub)?;
                }
                if let Some(red) = tx.get_u32(&sf::REDEMPTION_DATE) {
                    vault.set_u32(sf::REDEMPTION_DATE, red)?;
                }
            }
        }
        // `associateAsset` runs last in rippled on the shared SLE; nothing in between reads
        // the vault, so rounding before the insert yields the same entry.
        let ter = associate_vault_asset(&mut vault, asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        ctx.view.insert(vault_k.key, vault)?;

        // The owner always holds a share MPToken.
        let ter = mptoken_holder_create(ctx.view, ctx.pre_fee_balance, &share_id, &account)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }

        // A private vault authorizes its owner.
        if tx.is_flag(TF_VAULT_PRIVATE) {
            let ter = mptoken_issuer_authorize(ctx.view, &share_id, &pseudo, &account)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        }

        Ok(TER::TesSuccess)
    }
}

/// `keylet::vault(vaultID)`.
fn vault_keylet(id: Hash256) -> Keylet {
    Keylet::new(id, LedgerEntryType::Vault)
}

/// `keylet::permissionedDomain(domainID)`.
fn domain_keylet(id: Hash256) -> Keylet {
    Keylet::new(id, LedgerEntryType::PermissionedDomain)
}

// ---------------------------------------------------------------------------
// VaultDeposit (68)
// ---------------------------------------------------------------------------

/// `VaultDeposit` (`ttVAULT_DEPOSIT = 68`).
///
/// Share conversion uses [`Number`] where the asset total fits rippled's mantissa, and integer
/// division where an integral total needs [`WideTotal`]. An overflow returns `tecPATH_DRY`, the
/// same code rippled's `Number` throw becomes.
#[derive(Debug, Clone, Copy, Default)]
pub struct VaultDeposit;

fn amount_positive(amount: &STAmount) -> bool {
    !amount.is_zero() && !amount.is_negative()
}

fn vault_phase_blocks_deposit(view: &dyn ReadView, vault: &STObject) -> bool {
    if vault.get_u8(&sf::VAULT_KIND) != Some(VaultKind::ClosedEnded as u8) {
        return false;
    }
    let now = view.parent_close_time();
    let sub = vault.get_u32(&sf::SUBSCRIPTION_DATE).unwrap_or(0);
    // Subscription includes `now == SubscriptionDate`. Investment starts strictly after.
    if now <= sub {
        return false;
    }
    true
}

fn domain_allows(
    view: &dyn ReadView,
    issuance: &STObject,
    subject: &AccountId,
) -> Result<TER, TxEngineError> {
    let Some(domain_id) = issuance.get_h256(&sf::DOMAIN_ID) else {
        return Ok(TER::TecNoAuth);
    };
    if domain_id.is_zero() {
        return Ok(TER::TecNoAuth);
    }
    let Some(domain) = read_entry(view, &domain_keylet(domain_id))? else {
        return Ok(TER::TecObjectNotFound);
    };
    let Some(accepted) = domain.get_array(&sf::ACCEPTED_CREDENTIALS) else {
        return Ok(TER::TecNoAuth);
    };
    let mut found_expired = false;
    for (_, cred) in accepted.iter() {
        let Some(issuer) = cred.get_account(&sf::ISSUER) else {
            continue;
        };
        let Some(kind) = cred.get_vl(&sf::CREDENTIAL_TYPE) else {
            continue;
        };
        let Some(sle) = read_entry(view, &Keylet::credential(subject, &issuer, kind))? else {
            continue;
        };
        if has_expired(view, sle.get_u32(&sf::EXPIRATION)) {
            found_expired = true;
            continue;
        }
        if sle.is_flag(lsf_credential::LSF_ACCEPTED) {
            return Ok(TER::TesSuccess);
        }
    }
    Ok(if found_expired {
        TER::TecExpired
    } else {
        TER::TecNoAuth
    })
}

fn depositor_can_cover(
    view: &dyn ReadView,
    account: &AccountId,
    amount: &STAmount,
) -> Result<bool, TxEngineError> {
    Ok(match amount.issue() {
        Issue::Xrp => xrp_liquid(view, account, 0)? >= amount.mantissa(),
        Issue::Iou { currency, issuer } => {
            if *account == issuer {
                true
            } else {
                let Some(line) = view.read(&Keylet::ripple_state(account, &issuer, &currency))?
                else {
                    return Ok(false);
                };
                match line.get_amount(&sf::BALANCE) {
                    Some(bal) => {
                        !bal.is_negative()
                            && bal.mantissa() >= amount.mantissa()
                            && bal.exponent() >= amount.exponent()
                    }
                    None => false,
                }
            }
        }
        Issue::Mpt { mpt_id } => {
            let iss_k = Keylet::mptoken_issuance(&mpt_id);
            let Some(tok) = view.read(&Keylet::mptoken(&iss_k.key, account))? else {
                return Ok(false);
            };
            tok.get_u64(&sf::MPT_AMOUNT).unwrap_or(0) >= amount.mantissa()
        }
    })
}

fn wide_to_number(total: WideTotal) -> Result<Number, ()> {
    if total.m == 0 {
        return Ok(Number::ZERO);
    }
    let m = i64::try_from(total.m).map_err(|_| ())?;
    Number::new(m, total.e).map_err(|_| ())
}

fn shares_from_assets(
    vault: &STObject,
    issuance: &STObject,
    assets: &STAmount,
) -> Result<STAmount, TER> {
    let share_id = vault.get_h192(&sf::SHARE_MPT_ID).ok_or(TER::TecInternal)?.0;
    let scale = i32::from(vault.get_u8(&sf::SCALE).unwrap_or(0));
    let total = get_assets_total(vault).map_err(|_| TER::TecInternal)?;
    if total.is_zero() {
        let shares_n = Number::new(
            i64::try_from(assets.mantissa()).map_err(|_| TER::TecPathDry)?,
            i32::from(assets.exponent()) + scale,
        )
        .map_err(|_| TER::TecPathDry)?;
        return shares_to_mpt(share_id, shares_n);
    }
    if assets.exponent() == 0 && matches!(assets.issue(), Issue::Xrp | Issue::Mpt { .. }) {
        if let Some(shares) = integral_shares(&total, issuance, assets.mantissa()) {
            return STAmount::mpt(shares, false, share_id).map_err(|_| TER::TecPathDry);
        }
    }
    let share_total = Number::from_amount(
        &STAmount::mpt(
            issuance.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0),
            false,
            share_id,
        )
        .map_err(|_| TER::TecPathDry)?,
    );
    let asset_total = wide_to_number(total).map_err(|_| TER::TecPathDry)?;
    if asset_total.is_zero() {
        return Err(TER::TecPathDry);
    }
    let shares_n = share_total
        .mul_round(Number::from_amount(assets), RoundingMode::TowardsZero)
        .map_err(|_| TER::TecPathDry)?
        .div_round(asset_total, RoundingMode::TowardsZero)
        .map_err(|_| TER::TecPathDry)?;
    shares_to_mpt(share_id, shares_n)
}

fn integral_shares(total: &WideTotal, issuance: &STObject, assets: u64) -> Option<u64> {
    let denom = wide_as_u128(total)?;
    if denom == 0 {
        return None;
    }
    let outstanding = u128::from(issuance.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0));
    let shares = outstanding.checked_mul(u128::from(assets))? / denom;
    u64::try_from(shares).ok()
}

fn wide_as_u128(total: &WideTotal) -> Option<u128> {
    if total.m == 0 {
        return Some(0);
    }
    if total.e >= 0 {
        10u128.checked_pow(total.e as u32)?.checked_mul(total.m)
    } else {
        let div = 10u128.checked_pow((-total.e) as u32)?;
        Some(total.m / div)
    }
}

fn shares_to_mpt(share_id: [u8; 24], shares: Number) -> Result<STAmount, TER> {
    if shares.is_negative() || shares.is_zero() {
        return STAmount::mpt(0, false, share_id).map_err(|_| TER::TecInternal);
    }
    let exp = shares.exponent();
    let mag = shares.mantissa().unsigned_abs();
    let value = if exp == 0 {
        mag
    } else if exp > 0 {
        mag.checked_mul(10u64.checked_pow(exp as u32).ok_or(TER::TecPathDry)?)
            .ok_or(TER::TecPathDry)?
    } else {
        mag / 10u64.checked_pow((-exp) as u32).ok_or(TER::TecPathDry)?
    };
    STAmount::mpt(value, false, share_id).map_err(|_| TER::TecPathDry)
}

fn assets_from_shares(
    vault: &STObject,
    issuance: &STObject,
    shares: &STAmount,
) -> Result<STAmount, TER> {
    let asset = vault_asset(vault).map_err(|_| TER::TecInternal)?;
    let scale = i32::from(vault.get_u8(&sf::SCALE).unwrap_or(0));
    let total = get_assets_total(vault).map_err(|_| TER::TecInternal)?;
    if total.is_zero() {
        let n = Number::new(
            i64::try_from(shares.mantissa()).map_err(|_| TER::TecPathDry)?,
            i32::from(shares.exponent()) - scale,
        )
        .map_err(|_| TER::TecPathDry)?;
        return n
            .to_stamount(asset, RoundingMode::TowardsZero)
            .map_err(|_| TER::TecPathDry);
    }
    let share_id = vault.get_h192(&sf::SHARE_MPT_ID).ok_or(TER::TecInternal)?.0;
    let share_total = Number::from_amount(
        &STAmount::mpt(
            issuance.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0),
            false,
            share_id,
        )
        .map_err(|_| TER::TecPathDry)?,
    );
    if share_total.is_zero() {
        return Err(TER::TecPathDry);
    }
    let asset_total = wide_to_number(total).map_err(|_| TER::TecPathDry)?;
    let assets_n = asset_total
        .mul_round(Number::from_amount(shares), RoundingMode::TowardsZero)
        .map_err(|_| TER::TecPathDry)?
        .div_round(share_total, RoundingMode::TowardsZero)
        .map_err(|_| TER::TecPathDry)?;
    assets_n
        .to_stamount(asset, RoundingMode::TowardsZero)
        .map_err(|_| TER::TecPathDry)
}

fn credit_vault_cash(vault: &mut STObject, delta: &STAmount) -> Result<TER, TxEngineError> {
    if vault_version(vault) == VaultVersion::FixedPrecision {
        return Ok(TER::TecPathDry);
    }
    let add = Number::from_amount(delta);
    for field in [sf::ASSETS_TOTAL, sf::ASSETS_AVAILABLE] {
        let cur = vault_number(vault, &field)?;
        let sum = match cur.add_round(add, RoundingMode::Downward) {
            Ok(n) => n,
            Err(_) => return Ok(TER::TecPathDry),
        };
        vault.set_number(field, st_number(sum))?;
    }
    Ok(TER::TesSuccess)
}

impl VaultDeposit {
    fn preclaim_inner(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
        let vault_id = ctx
            .tx
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let Some(vault) = read_entry(ctx.view, &vault_keylet(vault_id))? else {
            return Ok(TER::TecNoEntry);
        };
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let amount = ctx
            .tx
            .get_amount(&sf::AMOUNT)
            .ok_or(TxEngineError::MissingField("Amount"))?;
        let asset = vault_asset(&vault)?;
        if amount.issue() != asset {
            return Ok(TER::TecWrongAsset);
        }
        let pseudo = vault
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        if let Issue::Mpt { mpt_id } = asset {
            let ter = can_mpt_transfer(ctx.view, &mpt_id, &account, &pseudo)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        }
        let share_id = vault
            .get_h192(&sf::SHARE_MPT_ID)
            .ok_or(TxEngineError::MissingField("ShareMPTID"))?
            .0;
        if (Issue::Mpt { mpt_id: share_id }) == amount.issue() {
            return Ok(TER::TefInternal);
        }
        let Some(issuance) = read_entry(ctx.view, &Keylet::mptoken_issuance(&share_id))? else {
            return Ok(TER::TefInternal);
        };
        if issuance.is_flag(LSF_MPT_LOCKED) {
            return Ok(TER::TefInternal);
        }
        if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_3_0) {
            if is_asset_frozen(ctx.view, &account, &asset)? {
                return Ok(if matches!(asset, Issue::Iou { .. }) {
                    TER::TecFrozen
                } else {
                    TER::TecLocked
                });
            }
            if is_mpt_frozen(ctx.view, &account, &share_id)? {
                return Ok(TER::TecLocked);
            }
        } else if is_asset_frozen(ctx.view, &account, &asset)? {
            return Ok(if matches!(asset, Issue::Iou { .. }) {
                TER::TecFrozen
            } else {
                TER::TecLocked
            });
        } else if is_mpt_frozen(ctx.view, &account, &share_id)? {
            return Ok(TER::TecLocked);
        }
        if vault.is_flag(LSF_VAULT_PRIVATE) && Some(account) != vault.get_account(&sf::OWNER) {
            let ter = domain_allows(ctx.view, &issuance, &account)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        }
        if let Issue::Mpt { mpt_id } = asset {
            let ter = is_mpt_authorized(ctx.view, &account, &mpt_id, false)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        }
        if ctx
            .view
            .rules()
            .enabled(&feature_ids::LENDING_PROTOCOL_V1_1)
            && vault_phase_blocks_deposit(ctx.view, &vault)
        {
            return Ok(TER::TecExpired);
        }
        if !depositor_can_cover(ctx.view, &account, &amount)? {
            return Ok(TER::TecInsufficientFunds);
        }
        Ok(TER::TesSuccess)
    }
}

impl Transactor for VaultDeposit {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::SINGLE_ASSET_VAULT)
            || !ctx.rules.enabled(&feature_ids::MP_TOKENS_V1)
        {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(id) = ctx.tx.get_h256(&sf::VAULT_ID) else {
            return TER::TemMalformed;
        };
        if id.is_zero() {
            return TER::TemMalformed;
        }
        match ctx.tx.get_amount(&sf::AMOUNT) {
            Some(amount) if amount_positive(&amount) => TER::TesSuccess,
            Some(_) => TER::TemBadAmount,
            None => TER::TemMalformed,
        }
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        match Self::preclaim_inner(ctx) {
            Ok(ter) => ter,
            Err(_) => TER::TefException,
        }
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let vault_id = ctx
            .tx
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let Some(mut vault) = ctx.view.peek(&vault_keylet(vault_id))? else {
            return Ok(TER::TefInternal);
        };
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let offered = ctx
            .tx
            .get_amount(&sf::AMOUNT)
            .ok_or(TxEngineError::MissingField("Amount"))?;
        if !amount_positive(&offered) {
            return Ok(TER::TecInternal);
        }
        let share_id = vault
            .get_h192(&sf::SHARE_MPT_ID)
            .ok_or(TxEngineError::MissingField("ShareMPTID"))?
            .0;
        let Some(issuance) = ctx.view.read(&Keylet::mptoken_issuance(&share_id))? else {
            return Ok(TER::TefInternal);
        };
        let pseudo = vault
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let owner = vault.get_account(&sf::OWNER);
        if vault.is_flag(LSF_VAULT_PRIVATE) && Some(account) != owner {
            let ter = mptoken_issuer_authorize(ctx.view, &share_id, &pseudo, &account)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        } else if ctx
            .view
            .read(&Keylet::mptoken(
                &Keylet::mptoken_issuance(&share_id).key,
                &account,
            ))?
            .is_none()
        {
            let ter = mptoken_holder_create(ctx.view, ctx.pre_fee_balance, &share_id, &account)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        }

        let shares = match shares_from_assets(&vault, &issuance, &offered) {
            Ok(shares) => shares,
            Err(ter) => return Ok(ter),
        };
        if shares.is_zero() {
            return Ok(TER::TecPrecisionLoss);
        }
        let deposited = match assets_from_shares(&vault, &issuance, &shares) {
            Ok(assets) => assets,
            Err(ter) => return Ok(ter),
        };
        if deposited.is_negative() || deposited > offered {
            return Ok(TER::TecInternal);
        }
        if deposited.is_zero() {
            return Ok(TER::TecPrecisionLoss);
        }

        let ter = credit_vault_cash(&mut vault, &deposited)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        let maximum = vault_number(&vault, &sf::ASSETS_MAXIMUM)?;
        if !maximum.is_zero() {
            let total = get_assets_total(&vault)?;
            let max_wide = WideTotal::from_st(st_number(maximum))?;
            if !total.lt(max_wide) && total != max_wide {
                return Ok(TER::TecLimitExceeded);
            }
        }
        ctx.view.update(vault_keylet(vault_id).key, vault.clone())?;

        let ter = direct_send_no_fee(ctx.view, &account, &pseudo, &deposited)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        let ter = direct_send_no_fee(ctx.view, &pseudo, &account, &shares)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        let asset = vault_asset(&vault)?;
        let ter = associate_vault_asset(&mut vault, asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        ctx.view.update(vault_keylet(vault_id).key, vault)?;
        Ok(TER::TesSuccess)
    }
}

// ---------------------------------------------------------------------------
// VaultSet (66)
// ---------------------------------------------------------------------------

/// `VaultSet` (`ttVAULT_SET = 66`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct VaultSet;

impl VaultSet {
    fn preclaim_inner(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
        let vault_id = ctx
            .tx
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let Some(vault) = read_entry(ctx.view, &vault_keylet(vault_id))? else {
            return Ok(TER::TecNoEntry);
        };

        if ctx.tx.get_account(&sf::ACCOUNT) != vault.get_account(&sf::OWNER) {
            return Ok(TER::TecNoPermission);
        }

        let asset = vault_asset(&vault)?;
        let assets_max = match ctx.tx.get_number(&sf::ASSETS_MAXIMUM) {
            Some(raw) => Some(number_from_st(raw)?),
            None => None,
        };
        if let Some(max) = assets_max {
            if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_5_0)
                && !is_representable(asset, max)
            {
                return Ok(TER::TecPrecisionLoss);
            }
        }

        let share_id = vault
            .get_h192(&sf::SHARE_MPT_ID)
            .ok_or(TxEngineError::MissingField("ShareMPTID"))?;
        let Some(issuance) = read_entry(ctx.view, &Keylet::mptoken_issuance(&share_id.0))? else {
            return Ok(TER::TefInternal);
        };

        if let Some(domain) = ctx.tx.get_h256(&sf::DOMAIN_ID) {
            if !vault.is_flag(LSF_VAULT_PRIVATE) {
                return Ok(TER::TecNoPermission);
            }
            if !domain.is_zero() && read_entry(ctx.view, &domain_keylet(domain))?.is_none() {
                return Ok(TER::TecObjectNotFound);
            }
            if !issuance.is_flag(LSF_MPT_REQUIRE_AUTH) {
                return Ok(TER::TefInternal);
            }
        }

        if let Some(max) = assets_max {
            if ctx
                .view
                .rules()
                .enabled(&feature_ids::LENDING_PROTOCOL_V1_2)
            {
                let ter = check_assets_maximum(&vault, max)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }
        }

        Ok(TER::TesSuccess)
    }
}

impl Transactor for VaultSet {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::SINGLE_ASSET_VAULT) {
            return TER::TemDisabled;
        }
        if ctx.tx.contains(&sf::DOMAIN_ID) && !ctx.rules.enabled(&feature_ids::PERMISSIONED_DOMAINS)
        {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        match ctx.tx.get_h256(&sf::VAULT_ID) {
            Some(id) if !id.is_zero() => {}
            _ => return TER::TemMalformed,
        }

        if let Some(data) = ctx.tx.get_vl(&sf::DATA) {
            if data.is_empty() || data.len() > K_MAX_DATA_PAYLOAD_LENGTH {
                return TER::TemMalformed;
            }
        }

        if let Some(raw) = ctx.tx.get_number(&sf::ASSETS_MAXIMUM) {
            match number_from_st(raw) {
                Ok(max) if !max.is_negative() => {}
                _ => return TER::TemMalformed,
            }
        }

        if !ctx.tx.contains(&sf::DOMAIN_ID)
            && !ctx.tx.contains(&sf::ASSETS_MAXIMUM)
            && !ctx.tx.contains(&sf::DATA)
        {
            return TER::TemMalformed;
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        Self::preclaim_inner(ctx).unwrap_or(TER::TefInternal)
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let tx = ctx.tx;
        let vault_id = tx
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let vault_k = vault_keylet(vault_id);
        let Some(mut vault) = ctx.view.peek(&vault_k)? else {
            return Ok(TER::TefInternal);
        };
        let asset = vault_asset(&vault)?;

        let share_id = vault
            .get_h192(&sf::SHARE_MPT_ID)
            .ok_or(TxEngineError::MissingField("ShareMPTID"))?;
        let iss_k = Keylet::mptoken_issuance(&share_id.0);
        let Some(mut issuance) = ctx.view.peek(&iss_k)? else {
            return Ok(TER::TefInternal);
        };

        if let Some(data) = tx.get_vl(&sf::DATA) {
            vault.set_vl(sf::DATA, data.to_vec())?;
        }
        if let Some(raw) = tx.get_number(&sf::ASSETS_MAXIMUM) {
            let max = number_from_st(raw)?;
            if !max.is_zero() && WideTotal::from_st(raw)?.lt(get_assets_total(&vault)?) {
                return Ok(TER::TecLimitExceeded);
            }
            // sfAssetsMaximum is soeDEFAULT: assigning zero makes it absent.
            if max.is_zero() {
                vault.remove(&sf::ASSETS_MAXIMUM);
            } else {
                vault.set_number(sf::ASSETS_MAXIMUM, st_number(max))?;
            }
        }

        if let Some(domain) = tx.get_h256(&sf::DOMAIN_ID) {
            if !domain.is_zero() {
                issuance.set_h256(sf::DOMAIN_ID, domain)?;
            } else if issuance.contains(&sf::DOMAIN_ID) {
                issuance.remove(&sf::DOMAIN_ID);
            }
            ctx.view.update(iss_k.key, issuance)?;
        }

        // rippled updates the vault even when only the issuance's DomainID changes, then
        // rounds its Number fields to the asset on the same SLE.
        let ter = associate_vault_asset(&mut vault, asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        ctx.view.update(vault_k.key, vault)?;

        Ok(TER::TesSuccess)
    }
}

/// `authorizeMPToken` holder path with `tfMPTUnauthorize`: deletes `account`'s `MPToken`.
fn mptoken_holder_delete(
    view: &mut dyn ApplyView,
    mpt_id: &[u8; 24],
    account: &AccountId,
) -> Result<TER, TxEngineError> {
    if view.peek(&Keylet::account(account))?.is_none() {
        return Ok(TER::TecInternal);
    }
    let tok_k = Keylet::mptoken(&Keylet::mptoken_issuance(mpt_id).key, account);
    let Some(tok) = view.peek(&tok_k)? else {
        return Ok(TER::TecInternal);
    };
    let fix313 = view.rules().enabled(&feature_ids::FIX_CLEANUP3_1_3);
    if tok.get_u64(&sf::MPT_AMOUNT).unwrap_or(0) != 0
        || (fix313 && tok.get_u64(&sf::LOCKED_AMOUNT).unwrap_or(0) != 0)
    {
        return Ok(TER::TecInternal);
    }
    let page = tok.get_u64(&sf::OWNER_NODE).unwrap_or(0);
    if !owner_dir_remove(view, account, page, &tok_k.key, false)? {
        return Ok(TER::TecInternal);
    }
    let _ = adjust_owner_count(view, account, -1)?;
    view.erase(tok_k.key, tok)?;
    Ok(TER::TesSuccess)
}

/// `removeEmptyHolding(ctx, accountID, asset)`.
fn remove_empty_holding(
    view: &mut dyn ApplyView,
    account: &AccountId,
    asset: &Issue,
) -> Result<TER, TxEngineError> {
    match asset {
        Issue::Xrp => {
            let Some(sle) = view.read(&Keylet::account(account))? else {
                return Ok(TER::TecInternal);
            };
            if sle.get_amount(&sf::BALANCE).is_some_and(|b| !b.is_zero()) {
                return Ok(TER::TecHasObligations);
            }
            Ok(TER::TesSuccess)
        }
        Issue::Iou { currency, issuer } => {
            let account_is_issuer = account == issuer;
            let line_k = Keylet::ripple_state(account, issuer, currency);
            let Some(mut line) = view.peek(&line_k)? else {
                return Ok(if account_is_issuer {
                    TER::TesSuccess
                } else {
                    TER::TecObjectNotFound
                });
            };
            if !account_is_issuer && line.get_amount(&sf::BALANCE).is_some_and(|b| !b.is_zero()) {
                return Ok(TER::TecHasObligations);
            }
            let limit_issuer =
                |line: &STObject, field: &SField| match line.get_amount(field).map(|a| a.issue()) {
                    Some(Issue::Iou { issuer, .. }) => Some(issuer),
                    _ => None,
                };
            let low = limit_issuer(&line, &sf::LOW_LIMIT)
                .ok_or(TxEngineError::MissingField("LowLimit"))?;
            let high = limit_issuer(&line, &sf::HIGH_LIMIT)
                .ok_or(TxEngineError::MissingField("HighLimit"))?;
            if line.is_flag(LSF_LOW_RESERVE) {
                if view.peek(&Keylet::account(&low))?.is_none() {
                    return Ok(TER::TecInternal);
                }
                let _ = adjust_owner_count(view, &low, -1)?;
                line.set_u32(sf::FLAGS, line.flags() & !LSF_LOW_RESERVE)?;
            }
            if line.is_flag(LSF_HIGH_RESERVE) {
                if view.peek(&Keylet::account(&high))?.is_none() {
                    return Ok(TER::TecInternal);
                }
                let _ = adjust_owner_count(view, &high, -1)?;
                line.set_u32(sf::FLAGS, line.flags() & !LSF_HIGH_RESERVE)?;
            }
            trust_delete(view, line, &low, &high)
        }
        Issue::Mpt { mpt_id } => {
            let account_is_issuer = asset_issuer(asset) == Some(*account);
            let tok_k = Keylet::mptoken(&Keylet::mptoken_issuance(mpt_id).key, account);
            let Some(tok) = view.peek(&tok_k)? else {
                return Ok(if account_is_issuer {
                    TER::TesSuccess
                } else {
                    TER::TecObjectNotFound
                });
            };
            let fix313 = view.rules().enabled(&feature_ids::FIX_CLEANUP3_1_3);
            if tok.get_u64(&sf::MPT_AMOUNT).unwrap_or(0) != 0
                || (fix313 && tok.get_u64(&sf::LOCKED_AMOUNT).unwrap_or(0) != 0)
            {
                return Ok(TER::TecHasObligations);
            }
            if tok.contains(&sf::CONFIDENTIAL_BALANCE_INBOX)
                || tok.contains(&sf::CONFIDENTIAL_BALANCE_SPENDING)
                || tok.contains(&sf::ISSUER_ENCRYPTED_BALANCE)
                || tok.contains(&sf::AUDITOR_ENCRYPTED_BALANCE)
            {
                return Ok(TER::TecHasObligations);
            }
            mptoken_holder_delete(view, mpt_id, account)
        }
    }
}

// ---------------------------------------------------------------------------
// VaultDelete (67)
// ---------------------------------------------------------------------------

/// `VaultDelete` (`ttVAULT_DELETE = 67`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct VaultDelete;

impl VaultDelete {
    fn preclaim_inner(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
        let vault_id = ctx
            .tx
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let Some(vault) = read_entry(ctx.view, &vault_keylet(vault_id))? else {
            return Ok(TER::TecNoEntry);
        };
        if vault.get_account(&sf::OWNER) != ctx.tx.get_account(&sf::ACCOUNT) {
            return Ok(TER::TecNoPermission);
        }
        if !vault_number(&vault, &sf::ASSETS_AVAILABLE)?.is_zero() {
            return Ok(TER::TecHasObligations);
        }
        if !get_assets_total(&vault)?.is_zero() {
            return Ok(TER::TecHasObligations);
        }
        let share_id = vault
            .get_h192(&sf::SHARE_MPT_ID)
            .ok_or(TxEngineError::MissingField("ShareMPTID"))?;
        let Some(issuance) = read_entry(ctx.view, &Keylet::mptoken_issuance(&share_id.0))? else {
            return Ok(TER::TecObjectNotFound);
        };
        if issuance.get_account(&sf::ISSUER) != vault.get_account(&sf::ACCOUNT) {
            return Ok(TER::TecNoPermission);
        }
        if issuance.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0) != 0 {
            return Ok(TER::TecHasObligations);
        }
        Ok(TER::TesSuccess)
    }
}

impl Transactor for VaultDelete {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::SINGLE_ASSET_VAULT) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        match ctx.tx.get_h256(&sf::VAULT_ID) {
            Some(id) if !id.is_zero() => {}
            _ => return TER::TemMalformed,
        }
        if ctx.tx.contains(&sf::MEMO_DATA)
            && !ctx.rules.enabled(&feature_ids::LENDING_PROTOCOL_V1_1)
        {
            return TER::TemDisabled;
        }
        if !valid_data_length(ctx.tx.get_vl(&sf::MEMO_DATA), K_MAX_DATA_PAYLOAD_LENGTH) {
            return TER::TemMalformed;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        Self::preclaim_inner(ctx).unwrap_or(TER::TefInternal)
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let vault_id = ctx
            .tx
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let vault_k = vault_keylet(vault_id);
        let Some(vault) = ctx.view.peek(&vault_k)? else {
            return Ok(TER::TefInternal);
        };

        // Destroy the asset holding.
        let asset = vault_asset(&vault)?;
        let pseudo = vault
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let ter = remove_empty_holding(ctx.view, &pseudo, &asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }

        if ctx.view.peek(&Keylet::account(&pseudo))?.is_none() {
            return Ok(TER::TefBadLedger);
        }

        // Destroy the share issuance directly (not via MPTokenIssuanceDestroy).
        let share_id = vault
            .get_h192(&sf::SHARE_MPT_ID)
            .ok_or(TxEngineError::MissingField("ShareMPTID"))?
            .0;
        let iss_k = Keylet::mptoken_issuance(&share_id);
        let Some(mpt) = ctx.view.peek(&iss_k)? else {
            return Ok(TER::TefInternal);
        };

        // Remove the owner's share MPToken if it exists.
        if ctx
            .view
            .peek(&Keylet::mptoken(&iss_k.key, &account))?
            .is_some()
        {
            let ter = remove_empty_holding(ctx.view, &account, &Issue::Mpt { mpt_id: share_id })?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        }

        let mpt_page = mpt.get_u64(&sf::OWNER_NODE).unwrap_or(0);
        if !owner_dir_remove(ctx.view, &pseudo, mpt_page, &iss_k.key, false)? {
            return Ok(TER::TefBadLedger);
        }
        let _ = adjust_owner_count(ctx.view, &pseudo, -1)?;
        ctx.view.erase(iss_k.key, mpt)?;

        // The pseudo-account's directory should have been deleted already.
        let pseudo_dir = Keylet::owner_dir(&pseudo);
        if ctx.view.peek(&pseudo_dir)?.is_some() {
            return Ok(TER::TecHasObligations);
        }

        // Destroy the pseudo-account.
        let pseudo_k = Keylet::account(&pseudo);
        let Some(pseudo_sle) = ctx.view.peek(&pseudo_k)? else {
            return Ok(TER::TefBadLedger);
        };
        if pseudo_sle.get_h256(&sf::VAULT_ID) != Some(vault_k.key) {
            return Ok(TER::TefBadLedger);
        }
        if pseudo_sle
            .get_amount(&sf::BALANCE)
            .is_some_and(|b| !b.is_zero())
        {
            return Ok(TER::TecHasObligations);
        }
        if pseudo_sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0) != 0 {
            return Ok(TER::TecHasObligations);
        }
        if ctx.view.exists(&pseudo_dir)? {
            return Ok(TER::TecHasObligations);
        }
        ctx.view.erase(pseudo_k.key, pseudo_sle)?;

        // Remove the vault from its owner's directory.
        let owner = vault
            .get_account(&sf::OWNER)
            .ok_or(TxEngineError::MissingField("Owner"))?;
        let vault_page = vault.get_u64(&sf::OWNER_NODE).unwrap_or(0);
        if !owner_dir_remove(ctx.view, &owner, vault_page, &vault_k.key, false)? {
            return Ok(TER::TefBadLedger);
        }
        if ctx.view.peek(&Keylet::account(&owner))?.is_none() {
            return Ok(TER::TefBadLedger);
        }

        // The vault and its pseudo-account: OwnerCount -= 2.
        let _ = adjust_owner_count(ctx.view, &owner, -2)?;

        ctx.view.erase(vault_k.key, vault)?;
        Ok(TER::TesSuccess)
    }
}

/// `VaultWithdraw` (`ttVAULT_WITHDRAW = 69`). First cut: the vault must exist,
/// the amount must be present, and apply lowers `AssetsAvailable` when that
/// field is already a number with the same exponent as the amount.
#[derive(Debug, Clone, Copy, Default)]
pub struct VaultWithdraw;

impl Transactor for VaultWithdraw {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.rules.enabled(&feature_ids::SINGLE_ASSET_VAULT) {
            TER::TesSuccess
        } else {
            TER::TemDisabled
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        if tx.get_h256(&sf::VAULT_ID).is_none_or(|id| id.is_zero()) {
            return TER::TemInvalid;
        }
        match tx.get_amount(&sf::AMOUNT) {
            Some(amount) if !amount.is_zero() => TER::TesSuccess,
            _ => TER::TemBadAmount,
        }
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(id) = ctx.tx.get_h256(&sf::VAULT_ID) else {
            return TER::TemMalformed;
        };
        match ctx.view.read(&Keylet::new(id, LedgerEntryType::Vault)) {
            Ok(Some(_)) => TER::TesSuccess,
            Ok(None) => TER::TecNoEntry,
            Err(_) => TER::TefException,
        }
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let id = ctx
            .tx
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let amount = ctx
            .tx
            .get_amount(&sf::AMOUNT)
            .ok_or(TxEngineError::MissingField("Amount"))?;
        let Some(mut vault) = ctx.view.peek(&Keylet::new(id, LedgerEntryType::Vault))? else {
            return Ok(TER::TecNoEntry);
        };
        if let Some(available) = vault.get_number(&sf::ASSETS_AVAILABLE) {
            if i32::from(amount.exponent()) != available.exponent {
                return Ok(TER::TecPathDry);
            }
            if available.mantissa < amount.mantissa() as i64 {
                return Ok(TER::TecInsufficientFunds);
            }
            let next = STNumber::new(
                available.mantissa - amount.mantissa() as i64,
                available.exponent,
            );
            vault.set_number(sf::ASSETS_AVAILABLE, next)?;
            ctx.view.update(id, vault)?;
        }
        Ok(TER::TesSuccess)
    }
}

/// `VaultClawback` (`ttVAULT_CLAWBACK = 70`). First cut: the issuer claws the
/// named amount out of `AssetsAvailable`. Holder-share burn is the next iteration.
#[derive(Debug, Clone, Copy, Default)]
pub struct VaultClawback;

impl Transactor for VaultClawback {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.rules.enabled(&feature_ids::SINGLE_ASSET_VAULT) {
            TER::TesSuccess
        } else {
            TER::TemDisabled
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_h256(&sf::VAULT_ID).is_none_or(|id| id.is_zero()) {
            TER::TemInvalid
        } else {
            TER::TesSuccess
        }
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(id) = ctx.tx.get_h256(&sf::VAULT_ID) else {
            return TER::TemMalformed;
        };
        match ctx.view.read(&Keylet::new(id, LedgerEntryType::Vault)) {
            Ok(Some(vault)) => {
                let issuer = vault.get_account(&sf::ACCOUNT);
                let account = ctx.tx.get_account(&sf::ACCOUNT);
                if issuer.is_some() && issuer != account && ctx.tx.get_account(&sf::HOLDER).is_none()
                {
                    TER::TecNoPermission
                } else {
                    TER::TesSuccess
                }
            }
            Ok(None) => TER::TecNoEntry,
            Err(_) => TER::TefException,
        }
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        VaultWithdraw.do_apply(ctx)
    }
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
}
