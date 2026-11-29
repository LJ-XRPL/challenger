//! LendingProtocol transactors (XLS-66), ported from `rippled`'s
//! `src/libxrpl/tx/transactors/lending/`.
//!
//! Wired so far: `LoanBrokerSet` (74) and `LoanDelete` (81).

use xrpl_codec::{sf, Hash192, Issue, LedgerEntryType, RoundingMode, STAmount, STNumber, STObject};
use xrpl_crypto::{AccountId, Hash256};

use crate::amendments::{feature_ids, Rules};
use crate::directory::{adjust_owner_count, owner_dir_add};
use crate::error::TxEngineError;
use crate::flags::lsf_mptoken_issuance::{LSF_MPT_CAN_TRANSFER, LSF_MPT_LOCKED};
use crate::flags::{
    LSF_DEFAULT_RIPPLE, LSF_DEPOSIT_AUTH, LSF_DISABLE_MASTER, LSF_GLOBAL_FREEZE, TF_UNIVERSAL,
};
use crate::helpers::{
    account_reserve_apply, is_frozen, is_mpt_frozen, trust_create, TrustCreateParams,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::amm_math::{pseudo_account_address, Number};
use crate::view::{ApplyView, ReadView};

// ---------------------------------------------------------------------------
// Protocol constants (`Protocol.h`, `TxFlags.h`, `LedgerFormats.h`)
// ---------------------------------------------------------------------------

/// `tfLoanBrokerPrivate` (`TxFlags.h`).
pub const TF_LOAN_BROKER_PRIVATE: u32 = 0x0001_0000;
/// `tfLoanBrokerSetMask`: everything except the universal flags and `tfLoanBrokerPrivate`.
pub const TF_LOAN_BROKER_SET_MASK: u32 = !(TF_UNIVERSAL | TF_LOAN_BROKER_PRIVATE);
/// `lsfLoanBrokerPrivate` (`LedgerFormats.h`).
pub const LSF_LOAN_BROKER_PRIVATE: u32 = 0x0001_0000;

/// `kMaxManagementFeeRate` (`TenthBips16(10'000)`).
pub const K_MAX_MANAGEMENT_FEE_RATE: u16 = 10_000;
/// `kMaxCoverRate` (`percentageToTenthBips(100)` = `TenthBips32(100'000)`).
pub const K_MAX_COVER_RATE: u32 = 100_000;
/// `kMaxMpTokenAmount`.
pub const K_MAX_MP_TOKEN_AMOUNT: u64 = 0x7FFF_FFFF_FFFF_FFFF;
/// `kMaxDataPayloadLength`.
pub const K_MAX_DATA_PAYLOAD_LENGTH: usize = 256;

/// `VaultVersion::FixedPrecision` as persisted in `sfLEVersion`.
const VAULT_VERSION_FIXED_PRECISION: u8 = 2;
/// `VaultKind::ClosedEnded` as persisted in `sfVaultKind`.
const VAULT_KIND_CLOSED_ENDED: u8 = 1;

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// `checkLendingProtocolDependencies` (`LendingHelpers.cpp`).
pub(crate) fn check_lending_protocol_dependencies(rules: &Rules, tx: &STObject) -> bool {
    if !rules.enabled(&feature_ids::SINGLE_ASSET_VAULT) {
        return false;
    }
    if !rules.enabled(&feature_ids::MP_TOKENS_V1) {
        return false;
    }
    if tx.contains(&sf::DOMAIN_ID) && !rules.enabled(&feature_ids::PERMISSIONED_DOMAINS) {
        return false;
    }
    true
}

/// Decodes an `STNumber` into a normalized [`Number`].
fn number_from_st(v: STNumber) -> Result<Number, TxEngineError> {
    if v.mantissa == 0 {
        return Ok(Number::ZERO);
    }
    Number::new(v.mantissa, v.exponent)
}

/// Reads an `STNumber` field as a [`Number`] (absent = zero, matching `sle->at(sfField)`
/// for `soeDEFAULT` fields).
fn read_number(obj: &STObject, field: &xrpl_codec::SField) -> Result<Number, TxEngineError> {
    match obj.get_number(field) {
        Some(v) => number_from_st(v),
        None => Ok(Number::ZERO),
    }
}

/// Assigns a `soeDEFAULT` `Number` field: zero makes the field absent
/// (`STObject::ValueProxy::assign`), otherwise the normalized value is stored.
fn assign_number_default(
    obj: &mut STObject,
    field: xrpl_codec::SField,
    v: Number,
) -> Result<(), TxEngineError> {
    if v.is_zero() {
        obj.remove(&field);
    } else {
        obj.set_number(field, STNumber::new(v.mantissa(), v.exponent()))?;
    }
    Ok(())
}

/// Assigns a `soeDEFAULT` `UInt16` field (zero = absent).
fn assign_u16_default(
    obj: &mut STObject,
    field: xrpl_codec::SField,
    v: u16,
) -> Result<(), TxEngineError> {
    if v == 0 {
        obj.remove(&field);
    } else {
        obj.set_u16(field, v)?;
    }
    Ok(())
}

/// Assigns a `soeDEFAULT` `UInt32` field (zero = absent).
fn assign_u32_default(
    obj: &mut STObject,
    field: xrpl_codec::SField,
    v: u32,
) -> Result<(), TxEngineError> {
    if v == 0 {
        obj.remove(&field);
    } else {
        obj.set_u32(field, v)?;
    }
    Ok(())
}

/// Assigns a `soeDEFAULT` `Blob` field (empty = absent).
fn assign_vl_default(
    obj: &mut STObject,
    field: xrpl_codec::SField,
    v: &[u8],
) -> Result<(), TxEngineError> {
    if v.is_empty() {
        obj.remove(&field);
    } else {
        obj.set_vl(field, v.to_vec())?;
    }
    Ok(())
}

/// `STTx::getSeqProxy().value()`.
fn tx_seq_proxy_value(tx: &STObject) -> u32 {
    let seq = tx.get_u32(&sf::SEQUENCE).unwrap_or(0);
    if seq != 0 {
        return seq;
    }
    tx.get_u32(&sf::TICKET_SEQUENCE).unwrap_or(seq)
}

/// `getVaultKind(vault) == VaultKind::ClosedEnded`.
fn vault_is_closed_ended(vault: &STObject) -> bool {
    vault.get_u8(&sf::VAULT_KIND) == Some(VAULT_KIND_CLOSED_ENDED)
}

/// `getVaultVersion(vault) == VaultVersion::FixedPrecision`.
fn vault_is_fixed_precision(vault: &STObject) -> bool {
    vault.get_u8(&sf::LE_VERSION) == Some(VAULT_VERSION_FIXED_PRECISION)
}

/// `getVaultBaseScale` for a `FixedPrecision` vault (`fixedBaseScale` / `vaultBaseScale`).
fn fixed_base_scale(vault: &STObject, asset: &Issue) -> i32 {
    if matches!(asset, Issue::Xrp | Issue::Mpt { .. }) {
        return 0;
    }
    -i32::from(vault.get_u8(&sf::SCALE).unwrap_or(0))
}

/// Returns `true` if `amt` is unchanged by
/// `roundToScale(amt, scale, Number::RoundingMode::TowardsZero)` (`STAmount.cpp`).
///
/// For a non-zero IOU with `exponent < scale`, `(amt + ref) - ref` with a `10^15 * 10^scale`
/// reference truncates `amt` to a multiple of `10^scale`, so it is unchanged exactly when the
/// 16-digit mantissa is divisible by `10^(scale - exponent)`.
fn unchanged_by_round_to_scale(amt: &STAmount, scale: i32) -> bool {
    let STAmount::Iou { value, .. } = amt else {
        return true;
    };
    if value.mantissa == 0 {
        return true;
    }
    let exp = i32::from(value.exponent);
    if exp >= scale {
        return true;
    }
    let shift = scale - exp;
    if shift > 19 {
        return false;
    }
    let divisor = 10u128.pow(shift as u32);
    u128::from(value.mantissa) % divisor == 0
}

/// Preclaim representability check used by the lending transactors for user-supplied
/// `Number` values denominated in the vault asset:
/// `(fixCleanup3_5_0 && !isRepresentable) || STAmount{asset, v} != v ||
///  (FixedPrecision && !isOnVaultBaseGrid(asset, v, getVaultBaseScale(vault)))`.
///
/// Before `fixCleanup3_5_0` an out-of-range value makes `STAmount{asset, v}` throw inside
/// preclaim, which `rippled` reports as `tefEXCEPTION`.
fn check_value_representable(rules: &Rules, vault: &STObject, asset: &Issue, value: Number) -> TER {
    let fix350 = rules.enabled(&feature_ids::FIX_CLEANUP3_5_0);
    let Ok(amt) = value.to_stamount(*asset, RoundingMode::ToNearest) else {
        return if fix350 {
            TER::TecPrecisionLoss
        } else {
            TER::TefException
        };
    };
    if Number::from_amount(&amt) != value {
        return TER::TecPrecisionLoss;
    }
    if vault_is_fixed_precision(vault)
        && !unchanged_by_round_to_scale(&amt, fixed_base_scale(vault, asset))
    {
        return TER::TecPrecisionLoss;
    }
    TER::TesSuccess
}

/// `canAddHolding(view, asset)` (`TokenHelpers.cpp` / `MPTokenHelpers.cpp`).
pub(crate) fn can_add_holding(view: &dyn ReadView, asset: &Issue) -> Result<TER, TxEngineError> {
    match asset {
        Issue::Xrp => Ok(TER::TesSuccess),
        Issue::Iou { issuer, .. } => {
            let Some(sle) = view.read(&Keylet::account(issuer))? else {
                return Ok(TER::TerNoAccount);
            };
            if !sle.is_flag(LSF_DEFAULT_RIPPLE) {
                return Ok(TER::TerNoRipple);
            }
            Ok(TER::TesSuccess)
        }
        Issue::Mpt { mpt_id } => {
            let Some(iss) = view.read(&Keylet::mptoken_issuance(mpt_id))? else {
                return Ok(TER::TecObjectNotFound);
            };
            if !iss.is_flag(LSF_MPT_CAN_TRANSFER) {
                return Ok(TER::TecNoAuth);
            }
            Ok(TER::TesSuccess)
        }
    }
}

/// `checkFrozen(view, account, asset)` (`TokenHelpers.cpp`): `tecFROZEN` for IOUs,
/// `tecLOCKED` for MPTs.
///
/// The MPT branch of `isFrozen` also recurses through vault-share issuances
/// (`isVaultPseudoAccountFrozen`). A vault's asset can never be issued by a pseudo-account
/// (`VaultCreate` returns `tecWRONG_ASSET`), so for vault assets that recursion is always
/// `false`. If the issuance does look like a vault share, this returns an error instead of
/// silently diverging.
fn check_frozen(
    view: &dyn ReadView,
    account: &AccountId,
    asset: &Issue,
) -> Result<TER, TxEngineError> {
    match asset {
        Issue::Xrp => Ok(TER::TesSuccess),
        Issue::Iou { currency, issuer } => Ok(if is_frozen(view, account, currency, issuer)? {
            TER::TecFrozen
        } else {
            TER::TesSuccess
        }),
        Issue::Mpt { mpt_id } => {
            if is_mpt_frozen(view, account, mpt_id)? {
                return Ok(TER::TecLocked);
            }
            if view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT) {
                if let Some(iss) = view.read(&Keylet::mptoken_issuance(mpt_id))? {
                    let share_like = iss.contains(&sf::REFERENCE_HOLDING)
                        || match iss.get_account(&sf::ISSUER) {
                            Some(issuer) => view
                                .read(&Keylet::account(&issuer))?
                                .is_some_and(|a| a.contains(&sf::VAULT_ID)),
                            None => false,
                        };
                    if share_like {
                        return Err(TxEngineError::CorruptLedgerState(
                            "vault asset is a vault-share MPT; checkFrozen recursion not ported"
                                .to_string(),
                        ));
                    }
                }
            }
            Ok(TER::TesSuccess)
        }
    }
}

/// `createPseudoAccount(view, pseudoOwnerKey, ownerField)` (`AccountRootHelpers.cpp`).
fn create_pseudo_account(
    view: &mut dyn ApplyView,
    pseudo_owner_key: &Hash256,
    owner_field: xrpl_codec::SField,
) -> Result<Result<AccountId, TER>, TxEngineError> {
    let Some(account_id) = pseudo_account_address(view, pseudo_owner_key)? else {
        return Ok(Err(TER::TecDuplicate));
    };
    let mut sle = STObject::new();
    sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())?;
    sle.set_account(sf::ACCOUNT, account_id)?;
    sle.set_amount(sf::BALANCE, STAmount::zero_xrp())?;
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
    sle.set_h256(owner_field, *pseudo_owner_key)?;
    view.insert(Keylet::account(&account_id).key, sle)?;
    Ok(Ok(account_id))
}

/// `addEmptyHolding(ctx, accountID, priorBalance, asset)` (`RippleStateHelpers.cpp` /
/// `MPTokenHelpers.cpp`), for a holder that is a freshly created pseudo-account. A
/// pseudo-account is never the transaction's `Account`, so there is no reserve sponsor
/// (`getEffectiveTxReserveSponsor`).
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
            let line_k = Keylet::ripple_state(issuer, account, currency);
            let fix340 = view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0);
            if fix340 && view.exists(&line_k)? {
                return Ok(TER::TecDuplicate);
            }
            let Some(sle_src) = view.read(&Keylet::account(issuer))? else {
                return Ok(TER::TefInternal);
            };
            if sle_src.is_flag(LSF_GLOBAL_FREEZE) {
                return Ok(TER::TecFrozen);
            }
            let Some(sle_dst) = view.read(&Keylet::account(account))? else {
                return Ok(TER::TefInternal);
            };
            if !sle_src.is_flag(LSF_DEFAULT_RIPPLE) {
                return Ok(if fix340 {
                    TER::TerNoRipple
                } else {
                    TER::TecInternal
                });
            }
            if !fix340 && view.exists(&line_k)? {
                return Ok(TER::TecDuplicate);
            }
            // checkReserve(..., {.ownerCountDelta = 1}, tecNO_LINE_INSUF_RESERVE): rippled's
            // accountReserve does not exempt pseudo-accounts.
            let oc = sle_dst.get_u32(&sf::OWNER_COUNT).unwrap_or(0);
            let reserve = view.fees().account_reserve(oc.saturating_add(1), 1);
            if prior_balance < reserve {
                return Ok(TER::TecNoLineInsufReserve);
            }
            trust_create(
                view,
                &TrustCreateParams {
                    src: *issuer,
                    dst: *account,
                    currency: *currency,
                    balance: STAmount::zero_iou(*currency, AccountId::NO_ACCOUNT)?,
                    limit: STAmount::zero_iou(*currency, *account)?,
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
            let Some(iss) = view.read(&iss_k)? else {
                return Ok(TER::TefInternal);
            };
            if iss.is_flag(LSF_MPT_LOCKED) {
                return Ok(TER::TefInternal);
            }
            let tok_k = Keylet::mptoken(&iss_k.key, account);
            if view.exists(&tok_k)? {
                return Ok(TER::TecDuplicate);
            }
            let issuer = iss.get_account(&sf::ISSUER);
            if issuer == Some(*account) {
                return Ok(TER::TesSuccess);
            }
            // authorizeMPToken, holder path.
            let Some(sle_acct) = view.read(&Keylet::account(account))? else {
                return Ok(TER::TecInternal);
            };
            let oc = sle_acct.get_u32(&sf::OWNER_COUNT).unwrap_or(0);
            if oc >= 2 {
                let reserve = view.fees().account_reserve(oc.saturating_add(1), 1);
                if prior_balance < reserve {
                    return Ok(TER::TecInsufficientReserve);
                }
            }
            let Some(page) = owner_dir_add(view, account, tok_k.key)? else {
                return Ok(TER::TecDirFull);
            };
            let mut sle_tok = STObject::new();
            sle_tok.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())?;
            sle_tok.set_u32(sf::FLAGS, 0)?;
            sle_tok.set_account(sf::ACCOUNT, *account)?;
            sle_tok.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(*mpt_id))?;
            sle_tok.set_u64(sf::OWNER_NODE, page)?;
            view.insert(tok_k.key, sle_tok)?;
            let _ = adjust_owner_count(view, account, 1)?;
            Ok(TER::TesSuccess)
        }
    }
}

/// `validNumericRange(value, max, min)`.
fn valid_range<T: PartialOrd>(value: Option<T>, max: T, min: T) -> bool {
    value.is_none_or(|v| v >= min && v <= max)
}

// ---------------------------------------------------------------------------
// LoanBrokerSet
// ---------------------------------------------------------------------------

/// `LoanBrokerSet` (`ttLOAN_BROKER_SET = 74`), matching `LoanBrokerSet.cpp`.
#[derive(Debug, Clone, Copy, Default)]
pub struct LoanBrokerSet;

impl Transactor for LoanBrokerSet {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        // transactions.macro: `.amendment = featureLendingProtocol`.
        if !ctx.rules.enabled(&feature_ids::LENDING_PROTOCOL) {
            return TER::TemDisabled;
        }
        if !ctx.rules.enabled(&feature_ids::LENDING_PROTOCOL_V1_2)
            && ctx.tx.contains(&sf::DOMAIN_ID)
        {
            return TER::TemDisabled;
        }
        if !check_lending_protocol_dependencies(ctx.rules, ctx.tx) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, ctx: &PreflightContext<'_>) -> u32 {
        if ctx.rules.enabled(&feature_ids::LENDING_PROTOCOL_V1_2) {
            TF_LOAN_BROKER_SET_MASK
        } else {
            crate::flags::TF_UNIVERSAL_MASK
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        if let Some(data) = tx.get_vl(&sf::DATA) {
            if !data.is_empty() && data.len() > K_MAX_DATA_PAYLOAD_LENGTH {
                return TER::TemInvalid;
            }
        }
        if !valid_range(
            tx.get_u16(&sf::MANAGEMENT_FEE_RATE),
            K_MAX_MANAGEMENT_FEE_RATE,
            0,
        ) {
            return TER::TemInvalid;
        }
        if !valid_range(tx.get_u32(&sf::COVER_RATE_MINIMUM), K_MAX_COVER_RATE, 0) {
            return TER::TemInvalid;
        }
        if !valid_range(tx.get_u32(&sf::COVER_RATE_LIQUIDATION), K_MAX_COVER_RATE, 0) {
            return TER::TemInvalid;
        }
        let debt_max = match tx.get_number(&sf::DEBT_MAXIMUM).map(number_from_st) {
            None => None,
            Some(Ok(n)) => Some(n),
            Some(Err(_)) => return TER::TemMalformed,
        };
        if !valid_range(
            debt_max,
            Number::from_u64(K_MAX_MP_TOKEN_AMOUNT),
            Number::ZERO,
        ) {
            return TER::TemInvalid;
        }

        if tx.contains(&sf::LOAN_BROKER_ID) {
            if tx.contains(&sf::MANAGEMENT_FEE_RATE)
                || tx.contains(&sf::COVER_RATE_MINIMUM)
                || tx.contains(&sf::COVER_RATE_LIQUIDATION)
            {
                return TER::TemInvalid;
            }
            if tx
                .get_h256(&sf::LOAN_BROKER_ID)
                .is_none_or(|id| id.is_zero())
            {
                return TER::TemInvalid;
            }
            if tx.is_flag(TF_LOAN_BROKER_PRIVATE) {
                return TER::TemInvalid;
            }
        } else if tx.contains(&sf::DOMAIN_ID) {
            if tx.get_h256(&sf::DOMAIN_ID).is_none_or(|d| d.is_zero()) {
                return TER::TemMalformed;
            }
            if !tx.is_flag(TF_LOAN_BROKER_PRIVATE) {
                return TER::TemInvalid;
            }
        }

        if tx.contains(&sf::VAULT_ID) && tx.get_h256(&sf::VAULT_ID).is_none_or(|v| v.is_zero()) {
            return TER::TemInvalid;
        }

        let minimum_zero = tx.get_u32(&sf::COVER_RATE_MINIMUM).unwrap_or(0) == 0;
        let liquidation_zero = tx.get_u32(&sf::COVER_RATE_LIQUIDATION).unwrap_or(0) == 0;
        if minimum_zero != liquidation_zero {
            return TER::TemInvalid;
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        match loan_broker_set_preclaim(ctx) {
            Ok(ter) => ter,
            Err(_) => TER::TefException,
        }
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let tx = ctx.tx;
        let account = tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;

        if let Some(broker_id) = tx.get_h256(&sf::LOAN_BROKER_ID) {
            // Modify an existing LoanBroker.
            let broker_k = Keylet::new(broker_id, LedgerEntryType::LoanBroker);
            let Some(mut broker) = ctx.view.peek(&broker_k)? else {
                return Ok(TER::TefBadLedger);
            };
            let vault_id = broker
                .get_h256(&sf::VAULT_ID)
                .ok_or(TxEngineError::MissingField("VaultID"))?;
            if ctx
                .view
                .read(&Keylet::new(vault_id, LedgerEntryType::Vault))?
                .is_none()
            {
                return Ok(TER::TecInternal);
            }

            if let Some(data) = tx.get_vl(&sf::DATA) {
                assign_vl_default(&mut broker, sf::DATA, data)?;
            }
            if let Some(debt_max) = tx.get_number(&sf::DEBT_MAXIMUM) {
                assign_number_default(&mut broker, sf::DEBT_MAXIMUM, number_from_st(debt_max)?)?;
            }
            if let Some(domain_id) = tx.get_h256(&sf::DOMAIN_ID) {
                if !domain_id.is_zero() {
                    broker.set_h256(sf::DOMAIN_ID, domain_id)?;
                } else {
                    broker.remove(&sf::DOMAIN_ID);
                }
            }
            // associateAsset: stored NeedsAsset numbers were already rounded to the vault
            // asset when serialized, and DebtMaximum passed the exact-representation check in
            // preclaim, so rounding is the identity here.
            ctx.view.update(broker_k.key, broker)?;
            return Ok(TER::TesSuccess);
        }

        // Create a new LoanBroker pointing back to the given Vault.
        let vault_id = tx
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let Some(sle_vault) = ctx
            .view
            .read(&Keylet::new(vault_id, LedgerEntryType::Vault))?
        else {
            return Ok(TER::TefBadLedger);
        };
        let vault_pseudo = sle_vault
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let vault_asset = sle_vault
            .get_issue(&sf::ASSET)
            .ok_or(TxEngineError::MissingField("Asset"))?;
        let sequence = tx_seq_proxy_value(tx);

        if ctx.view.peek(&Keylet::account(&account))?.is_none() {
            return Ok(TER::TefBadLedger);
        }
        let broker_k = Keylet::loan_broker(&account, sequence);

        let Some(owner_node) = owner_dir_add(ctx.view, &account, broker_k.key)? else {
            return Ok(TER::TecDirFull);
        };
        let Some(vault_node) = owner_dir_add(ctx.view, &vault_pseudo, broker_k.key)? else {
            return Ok(TER::TecDirFull);
        };

        // One for the LoanBroker object, one for the pseudo-account.
        let _ = adjust_owner_count(ctx.view, &account, 2)?;
        let Some(owner_sle) = ctx.view.peek(&Keylet::account(&account))? else {
            return Ok(TER::TefBadLedger);
        };
        if ctx.pre_fee_balance < account_reserve_apply(ctx.view, &owner_sle, 0) {
            return Ok(TER::TecInsufficientReserve);
        }

        let pseudo_id = match create_pseudo_account(ctx.view, &broker_k.key, sf::LOAN_BROKER_ID)? {
            Ok(id) => id,
            Err(ter) => return Ok(ter),
        };

        let ter = add_empty_holding(ctx.view, &pseudo_id, ctx.pre_fee_balance, &vault_asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }

        let mut broker = STObject::new();
        broker.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::LoanBroker.as_u16())?;
        broker.set_u32(sf::FLAGS, 0)?;
        broker.set_u64(sf::OWNER_NODE, owner_node)?;
        broker.set_u64(sf::VAULT_NODE, vault_node)?;
        broker.set_u32(sf::SEQUENCE, sequence)?;
        broker.set_h256(sf::VAULT_ID, vault_id)?;
        broker.set_account(sf::OWNER, account)?;
        broker.set_account(sf::ACCOUNT, pseudo_id)?;
        broker.set_u32(sf::LOAN_SEQUENCE, 1)?;
        if let Some(data) = tx.get_vl(&sf::DATA) {
            assign_vl_default(&mut broker, sf::DATA, data)?;
        }
        if let Some(rate) = tx.get_u16(&sf::MANAGEMENT_FEE_RATE) {
            assign_u16_default(&mut broker, sf::MANAGEMENT_FEE_RATE, rate)?;
        }
        if let Some(debt_max) = tx.get_number(&sf::DEBT_MAXIMUM) {
            assign_number_default(&mut broker, sf::DEBT_MAXIMUM, number_from_st(debt_max)?)?;
        }
        if let Some(cover_min) = tx.get_u32(&sf::COVER_RATE_MINIMUM) {
            assign_u32_default(&mut broker, sf::COVER_RATE_MINIMUM, cover_min)?;
        }
        if let Some(cover_liq) = tx.get_u32(&sf::COVER_RATE_LIQUIDATION) {
            assign_u32_default(&mut broker, sf::COVER_RATE_LIQUIDATION, cover_liq)?;
        }
        if tx.is_flag(TF_LOAN_BROKER_PRIVATE) {
            broker.set_flag(LSF_LOAN_BROKER_PRIVATE);
            if let Some(domain_id) = tx.get_h256(&sf::DOMAIN_ID) {
                broker.set_h256(sf::DOMAIN_ID, domain_id)?;
            }
        }
        ctx.view.insert(broker_k.key, broker)?;
        Ok(TER::TesSuccess)
    }
}

fn loan_broker_set_preclaim(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
    let tx = ctx.tx;
    let rules = ctx.view.rules();
    let Some(account) = tx.get_account(&sf::ACCOUNT) else {
        return Ok(TER::TemBadSrcAccount);
    };
    let Some(vault_id) = tx.get_h256(&sf::VAULT_ID) else {
        return Ok(TER::TemMalformed);
    };
    let Some(sle_vault) = ctx
        .view
        .read(&Keylet::new(vault_id, LedgerEntryType::Vault))?
    else {
        return Ok(TER::TecNoEntry);
    };
    let asset = sle_vault
        .get_issue(&sf::ASSET)
        .ok_or(TxEngineError::MissingField("Asset"))?;

    if sle_vault.get_account(&sf::OWNER) != Some(account) {
        return Ok(TER::TecNoPermission);
    }

    if let Some(broker_id) = tx.get_h256(&sf::LOAN_BROKER_ID) {
        let Some(sle_broker) = ctx
            .view
            .read(&Keylet::new(broker_id, LedgerEntryType::LoanBroker))?
        else {
            return Ok(TER::TecNoEntry);
        };
        if sle_broker.get_h256(&sf::VAULT_ID) != Some(vault_id) {
            return Ok(TER::TecNoPermission);
        }
        if sle_broker.get_account(&sf::OWNER) != Some(account) {
            return Ok(TER::TecNoPermission);
        }
        if let Some(debt_max) = tx.get_number(&sf::DEBT_MAXIMUM) {
            let debt_max = number_from_st(debt_max)?;
            let current_debt_total = read_number(&sle_broker, &sf::DEBT_TOTAL)?;
            if !debt_max.is_zero() && debt_max < current_debt_total {
                return Ok(TER::TecLimitExceeded);
            }
        }
        if !sle_broker.is_flag(LSF_LOAN_BROKER_PRIVATE) && tx.contains(&sf::DOMAIN_ID) {
            return Ok(TER::TecNoPermission);
        }
    } else {
        if rules.enabled(&feature_ids::LENDING_PROTOCOL_V1_1) && !vault_is_closed_ended(&sle_vault)
        {
            return Ok(TER::TecNoPermission);
        }
        let ter = can_add_holding(ctx.view, &asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        let vault_pseudo = sle_vault
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let ter = check_frozen(ctx.view, &vault_pseudo, &asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    }

    if let Some(domain_id) = tx.get_h256(&sf::DOMAIN_ID) {
        if !domain_id.is_zero()
            && !ctx
                .view
                .exists(&Keylet::new(domain_id, LedgerEntryType::PermissionedDomain))?
        {
            return Ok(TER::TecObjectNotFound);
        }
    }

    // getValueFields(): only DebtMaximum.
    if let Some(debt_max) = tx.get_number(&sf::DEBT_MAXIMUM) {
        let ter = check_value_representable(rules, &sle_vault, &asset, number_from_st(debt_max)?);
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    }

    Ok(TER::TesSuccess)
}

pub(crate) fn lending_features(ctx: &PreflightContext<'_>) -> TER {
    if ctx.rules.enabled(&feature_ids::LENDING_PROTOCOL)
        && check_lending_protocol_dependencies(ctx.rules, ctx.tx)
    {
        TER::TesSuccess
    } else {
        TER::TemDisabled
    }
}

/// `decreaseOwnerCountForObject` releases the object's reserve sponsorship, if
/// any, without crediting the sponsorship's remaining budget.
fn release_owner_count(
    view: &mut dyn ApplyView,
    owner: &AccountId,
    object: &STObject,
    count: u32,
) -> Result<(), TxEngineError> {
    if view.rules().enabled(&feature_ids::SPONSOR) {
        if let Some(sponsor) = object.get_account(&sf::SPONSOR) {
            let sponsor_k = Keylet::account(&sponsor);
            if let Some(mut sponsor_sle) = view.peek(&sponsor_k)? {
                let next = sponsor_sle
                    .get_u32(&sf::SPONSORING_OWNER_COUNT)
                    .unwrap_or(0)
                    .saturating_sub(count);
                assign_u32_default(&mut sponsor_sle, sf::SPONSORING_OWNER_COUNT, next)?;
                view.update(sponsor_k.key, sponsor_sle)?;

                let owner_k = Keylet::account(owner);
                let mut owner_sle = view
                    .peek(&owner_k)?
                    .ok_or(TxEngineError::MissingField("AccountRoot"))?;
                let next = owner_sle
                    .get_u32(&sf::SPONSORED_OWNER_COUNT)
                    .unwrap_or(0)
                    .saturating_sub(count);
                assign_u32_default(&mut owner_sle, sf::SPONSORED_OWNER_COUNT, next)?;
                view.update(owner_k.key, owner_sle)?;
            }
        }
    }
    adjust_owner_count(view, owner, -(count as i32))?;
    Ok(())
}

/// `LoanDelete` (`ttLOAN_DELETE = 81`).
#[derive(Debug, Clone, Copy, Default)]
pub struct LoanDelete;

impl Transactor for LoanDelete {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        lending_features(ctx)
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_h256(&sf::LOAN_ID).is_none_or(|id| id.is_zero()) {
            TER::TemInvalid
        } else {
            TER::TesSuccess
        }
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        loan_delete_preclaim(ctx).unwrap_or(TER::TefException)
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let id = ctx
            .tx
            .get_h256(&sf::LOAN_ID)
            .ok_or(TxEngineError::MissingField("LoanID"))?;
        let Some(loan) = ctx.view.peek(&Keylet::new(id, LedgerEntryType::Loan))? else {
            return Ok(TER::TefBadLedger);
        };
        let borrower = loan
            .get_account(&sf::BORROWER)
            .ok_or(TxEngineError::MissingField("Borrower"))?;
        if !ctx.view.exists(&Keylet::account(&borrower))? {
            return Ok(TER::TefBadLedger);
        }
        let broker_id = loan
            .get_h256(&sf::LOAN_BROKER_ID)
            .ok_or(TxEngineError::MissingField("LoanBrokerID"))?;
        let broker_k = Keylet::new(broker_id, LedgerEntryType::LoanBroker);
        let Some(mut broker) = ctx.view.peek(&broker_k)? else {
            return Ok(TER::TefBadLedger);
        };
        let pseudo = broker
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let vault_id = broker
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let Some(vault) = ctx
            .view
            .peek(&Keylet::new(vault_id, LedgerEntryType::Vault))?
        else {
            return Ok(TER::TefBadLedger);
        };
        // associateAsset only affects in-memory number rounding. The vault is not
        // updated, and its stored numbers are already associated with its asset.
        vault
            .get_issue(&sf::ASSET)
            .ok_or(TxEngineError::MissingField("Asset"))?;

        for (owner, field) in [(pseudo, sf::LOAN_BROKER_NODE), (borrower, sf::OWNER_NODE)] {
            let page = loan
                .get_u64(&field)
                .ok_or(TxEngineError::MissingField("Loan directory node"))?;
            if !crate::directory::owner_dir_remove(ctx.view, &owner, page, &id, false)? {
                return Ok(TER::TefBadLedger);
            }
        }
        ctx.view.erase(id, loan.clone())?;
        let count = broker
            .get_u32(&sf::OWNER_COUNT)
            .unwrap_or(0)
            .saturating_sub(1);
        assign_u32_default(&mut broker, sf::OWNER_COUNT, count)?;
        if count == 0 {
            broker.remove(&sf::DEBT_TOTAL);
        }
        ctx.view.update(broker_id, broker)?;
        release_owner_count(ctx.view, &borrower, &loan, 1)?;
        Ok(TER::TesSuccess)
    }
}

fn loan_delete_preclaim(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
    let id = ctx
        .tx
        .get_h256(&sf::LOAN_ID)
        .ok_or(TxEngineError::MissingField("LoanID"))?;
    let account = ctx
        .tx
        .get_account(&sf::ACCOUNT)
        .ok_or(TxEngineError::MissingField("Account"))?;
    let Some(loan) = ctx.view.read(&Keylet::new(id, LedgerEntryType::Loan))? else {
        return Ok(TER::TecNoEntry);
    };
    if loan.get_u32(&sf::PAYMENT_REMAINING).unwrap_or(0) > 0 {
        return Ok(TER::TecHasObligations);
    }
    let broker_id = loan
        .get_h256(&sf::LOAN_BROKER_ID)
        .ok_or(TxEngineError::MissingField("LoanBrokerID"))?;
    let Some(broker) = ctx
        .view
        .read(&Keylet::new(broker_id, LedgerEntryType::LoanBroker))?
    else {
        return Ok(TER::TecInternal);
    };
    if broker.get_account(&sf::OWNER) != Some(account)
        && loan.get_account(&sf::BORROWER) != Some(account)
    {
        return Ok(TER::TecNoPermission);
    }
    Ok(TER::TesSuccess)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fees::FeeSettings;
    use crate::flags::{ApplyFlags, TF_FULLY_CANONICAL_SIG};
    use crate::helpers::{create_account_root, read_account};
    use crate::tx::apply_transaction;
    use crate::view::OpenView;
    use xrpl_codec::{sign_transaction, Currency, TransactionType};
    use xrpl_crypto::{KeyType, PublicKey, SecretKey, Seed};

    const ALICE_BAL: u64 = 1_000_000_000;

    fn keypair(seed_byte: u8) -> (PublicKey, SecretKey, AccountId) {
        let seed = Seed::from_bytes([seed_byte; 16]);
        let (apk, ask) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
        let acct = apk.account_id();
        (apk.0, ask.as_secret_key().clone(), acct)
    }

    struct Fixture {
        view: OpenView,
        alice: (PublicKey, SecretKey, AccountId),
        evan: (PublicKey, SecretKey, AccountId),
        issuer: AccountId,
        vault_id: Hash256,
    }

    fn lending_rules(extra: &[Hash256]) -> Rules {
        let mut ids = vec![
            feature_ids::LENDING_PROTOCOL,
            feature_ids::SINGLE_ASSET_VAULT,
            feature_ids::MP_TOKENS_V1,
        ];
        ids.extend_from_slice(extra);
        Rules::from_ids(ids)
    }

    /// Ledger with alice (vault owner), evan, an IOU issuer, and a closed-ended Vault owned
    /// by alice holding `asset`.
    fn fixture(rules: Rules, asset: Issue) -> Fixture {
        let alice = keypair(1);
        let evan = keypair(2);
        let issuer = keypair(3).2;
        let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
        let mut total = 0u64;
        for (acct, bal) in [
            (alice.2, ALICE_BAL),
            (evan.2, ALICE_BAL),
            (issuer, ALICE_BAL),
        ] {
            let mut sle = create_account_root(acct, bal, 1).unwrap();
            if acct == issuer {
                sle.set_flag(LSF_DEFAULT_RIPPLE);
            }
            view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
            total += bal;
        }

        let vault_k = Keylet::vault(&alice.2, 100);
        let vault_pseudo = keypair(4).2;
        let mut pseudo = create_account_root(vault_pseudo, 0, 0).unwrap();
        pseudo
            .set_u32(
                sf::FLAGS,
                LSF_DISABLE_MASTER | LSF_DEFAULT_RIPPLE | LSF_DEPOSIT_AUTH,
            )
            .unwrap();
        pseudo.set_h256(sf::VAULT_ID, vault_k.key).unwrap();
        view.raw_insert(Keylet::account(&vault_pseudo).key, &pseudo)
            .unwrap();

        let mut vault = STObject::new();
        vault
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Vault.as_u16())
            .unwrap();
        vault.set_u32(sf::FLAGS, 0).unwrap();
        vault.set_u32(sf::SEQUENCE, 100).unwrap();
        vault.set_u64(sf::OWNER_NODE, 0).unwrap();
        vault.set_account(sf::OWNER, alice.2).unwrap();
        vault.set_account(sf::ACCOUNT, vault_pseudo).unwrap();
        vault.set_issue(sf::ASSET, asset).unwrap();
        vault.set_u8(sf::WITHDRAWAL_POLICY, 1).unwrap();
        vault
            .set_u8(sf::VAULT_KIND, VAULT_KIND_CLOSED_ENDED)
            .unwrap();
        view.raw_insert(vault_k.key, &vault).unwrap();

        view.header_mut().drops = total;
        view.header_mut().ledger_seq = 2;
        view.header_mut().parent_close_time = 1000;
        Fixture {
            view,
            alice,
            evan,
            issuer,
            vault_id: vault_k.key,
        }
    }

    fn broker_set_tx(
        who: &(PublicKey, SecretKey, AccountId),
        seq: u32,
        vault_id: Hash256,
        flags: u32,
        edit: impl FnOnce(&mut STObject),
    ) -> STObject {
        let mut tx = STObject::new();
        tx.set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::LoanBrokerSet.as_u16(),
        )
        .unwrap();
        tx.set_u32(sf::FLAGS, flags | TF_FULLY_CANONICAL_SIG)
            .unwrap();
        tx.set_account(sf::ACCOUNT, who.2).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        tx.set_h256(sf::VAULT_ID, vault_id).unwrap();
        edit(&mut tx);
        sign_transaction(&mut tx, &who.0, &who.1).unwrap();
        tx
    }

    fn apply(view: &mut OpenView, tx: STObject) -> TER {
        apply_transaction(view, tx, ApplyFlags::NONE).unwrap().ter
    }

    fn lending_tx(
        who: &(PublicKey, SecretKey, AccountId),
        seq: u32,
        tt: TransactionType,
        edit: impl FnOnce(&mut STObject),
    ) -> STObject {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, tt.as_u16()).unwrap();
        tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
        tx.set_account(sf::ACCOUNT, who.2).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        edit(&mut tx);
        sign_transaction(&mut tx, &who.0, &who.1).unwrap();
        tx
    }

    fn create_broker(f: &mut Fixture) -> (Keylet, AccountId) {
        let tx = broker_set_tx(&f.alice, 1, f.vault_id, 0, |_| {});
        assert_eq!(apply(&mut f.view, tx), TER::TesSuccess);
        let key = Keylet::loan_broker(&f.alice.2, 1);
        let pseudo = f
            .view
            .read(&key)
            .unwrap()
            .unwrap()
            .get_account(&sf::ACCOUNT)
            .unwrap();
        (key, pseudo)
    }

    #[test]
    fn loan_delete_dispatch() {
        let mut f = fixture(lending_rules(&[]), Issue::Xrp);
        let tx = lending_tx(&f.alice, 1, TransactionType::LoanDelete, |tx| {
            tx.set_h256(sf::LOAN_ID, Hash256([1; 32])).unwrap();
        });
        assert_eq!(apply(&mut f.view, tx), TER::TecNoEntry);
    }

    #[test]
    fn loan_delete_rippled_broker_owner_deletes_repaid_loan() {
        // LoanBroker_test.cpp:1078–1081: the broker owner deletes a repaid 50 IOU loan.
        // Seed the post-payment state; this test does not depend on LoanSet or LoanPay.
        let currency = Currency::from_iso("IOU").unwrap();
        let issuer = keypair(3).2;
        let mut f = fixture(
            lending_rules(&[
                feature_ids::LENDING_PROTOCOL_V1_1,
                feature_ids::CREDENTIALS,
                feature_ids::SPONSOR,
                feature_ids::FIX_CLEANUP3_1_3,
                feature_ids::FIX_CLEANUP3_2_0,
                feature_ids::FIX_CLEANUP3_3_0,
                feature_ids::FIX_CLEANUP3_4_0,
                feature_ids::FIX_CLEANUP3_5_0,
            ]),
            Issue::Iou { currency, issuer },
        );
        let (broker_k, pseudo) = create_broker(&mut f);
        let borrower = f.evan.2;
        let loan_k = Keylet::loan(&broker_k.key, 1);
        let mut seed = crate::view::Sandbox::new(&f.view, ApplyFlags::NONE);
        let broker_page = owner_dir_add(&mut seed, &pseudo, loan_k.key)
            .unwrap()
            .unwrap();
        let borrower_page = owner_dir_add(&mut seed, &borrower, loan_k.key)
            .unwrap()
            .unwrap();
        adjust_owner_count(&mut seed, &borrower, 1).unwrap();
        let mut broker = seed.peek(&broker_k).unwrap().unwrap();
        broker.set_u32(sf::OWNER_COUNT, 1).unwrap();
        broker.set_u32(sf::LOAN_SEQUENCE, 2).unwrap();
        seed.update(broker_k.key, broker).unwrap();
        let mut loan = STObject::new();
        loan.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Loan.as_u16())
            .unwrap();
        loan.set_u32(sf::FLAGS, 0).unwrap();
        loan.set_h256(sf::PREVIOUS_TXN_ID, Hash256([2; 32]))
            .unwrap();
        loan.set_u32(sf::PREVIOUS_TXN_LGR_SEQ, 2).unwrap();
        loan.set_u32(sf::LOAN_SEQUENCE, 1).unwrap();
        loan.set_u32(sf::START_DATE, 1000).unwrap();
        loan.set_u32(sf::PAYMENT_INTERVAL, 3600).unwrap();
        loan.set_number(
            sf::PERIODIC_PAYMENT,
            STNumber::new(5_000_000_000_000_000_000, -17),
        )
        .unwrap();
        loan.set_i32(sf::LOAN_SCALE, -14).unwrap();
        loan.set_account(sf::BORROWER, borrower).unwrap();
        loan.set_h256(sf::LOAN_BROKER_ID, broker_k.key).unwrap();
        loan.set_u64(sf::OWNER_NODE, borrower_page).unwrap();
        loan.set_u64(sf::LOAN_BROKER_NODE, broker_page).unwrap();
        seed.insert(loan_k.key, loan).unwrap();
        let mut objects = Vec::new();
        seed.visit_changes(|key, _, before, after| {
            objects.push((*key, before.is_some(), after.unwrap().clone()));
        });
        for (key, replace, sle) in objects {
            if replace {
                f.view.raw_replace(key, &sle).unwrap();
            } else {
                f.view.raw_insert(key, &sle).unwrap();
            }
        }

        let tx = lending_tx(&f.alice, 2, TransactionType::LoanDelete, |tx| {
            tx.set_h256(sf::LOAN_ID, loan_k.key).unwrap();
        });
        assert_eq!(apply(&mut f.view, tx), TER::TesSuccess);
        assert!(!f.view.exists(&loan_k).unwrap());
        assert!(!f.view.exists(&Keylet::owner_dir(&borrower)).unwrap());
        let line = Keylet::ripple_state(&issuer, &pseudo, &currency);
        let dir = f.view.read(&Keylet::owner_dir(&pseudo)).unwrap().unwrap();
        assert_eq!(dir.get_vector256(&sf::INDEXES), Some(&[line.key][..]));
        assert!(f.view.exists(&line).unwrap());
        let broker = f.view.read(&broker_k).unwrap().unwrap();
        assert!(!broker.contains(&sf::OWNER_COUNT));
        assert_eq!(owner_count(&f.view, &borrower), 0);
    }

    fn owner_count(view: &OpenView, acct: &AccountId) -> u32 {
        read_account(view, acct)
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT)
            .unwrap_or(0)
    }

    #[test]
    fn loan_broker_set_disabled_without_lending_protocol() {
        // Every other dependency is on, so removing the LendingProtocol gate in
        // check_extra_features turns this into tesSUCCESS and fails the test.
        let rules = Rules::from_ids([
            feature_ids::SINGLE_ASSET_VAULT,
            feature_ids::MP_TOKENS_V1,
            feature_ids::PERMISSIONED_DOMAINS,
        ]);
        let mut f = fixture(rules, Issue::Xrp);
        let tx = broker_set_tx(&f.alice, 1, f.vault_id, 0, |_| {});
        assert_eq!(apply(&mut f.view, tx), TER::TemDisabled);
        let broker_k = Keylet::loan_broker(&f.alice.2, 1);
        assert!(f.view.read(&broker_k).unwrap().is_none());
    }

    #[test]
    fn loan_broker_set_enabled_with_lending_protocol() {
        let mut f = fixture(lending_rules(&[]), Issue::Xrp);
        let tx = broker_set_tx(&f.alice, 1, f.vault_id, 0, |_| {});
        let ter = apply(&mut f.view, tx);
        assert_ne!(ter, TER::TemDisabled);
        assert_eq!(ter, TER::TesSuccess);
    }

    #[test]
    fn loan_broker_set_requires_vault_and_mpt_dependencies() {
        for missing in [feature_ids::SINGLE_ASSET_VAULT, feature_ids::MP_TOKENS_V1] {
            let mut rules = lending_rules(&[]);
            rules.disable(&missing);
            let mut f = fixture(rules, Issue::Xrp);
            let tx = broker_set_tx(&f.alice, 1, f.vault_id, 0, |_| {});
            assert_eq!(apply(&mut f.view, tx), TER::TemDisabled);
        }
    }

    #[test]
    fn loan_broker_set_v1_2_gates_domain_and_private_flag() {
        // LoanBroker_test.cpp:150-151 (LendingProtocolV1_2 disabled).
        let mut f = fixture(
            lending_rules(&[feature_ids::PERMISSIONED_DOMAINS]),
            Issue::Xrp,
        );
        let tx = broker_set_tx(&f.alice, 1, f.vault_id, TF_LOAN_BROKER_PRIVATE, |_| {});
        assert_eq!(apply(&mut f.view, tx), TER::TemInvalidFlag);
        let tx = broker_set_tx(&f.alice, 1, f.vault_id, 0, |tx| {
            tx.set_h256(sf::DOMAIN_ID, Hash256([1u8; 32])).unwrap();
        });
        assert_eq!(apply(&mut f.view, tx), TER::TemDisabled);

        // With V1_2 the private flag is accepted.
        let mut f = fixture(
            lending_rules(&[
                feature_ids::PERMISSIONED_DOMAINS,
                feature_ids::LENDING_PROTOCOL_V1_2,
            ]),
            Issue::Xrp,
        );
        let tx = broker_set_tx(&f.alice, 1, f.vault_id, TF_LOAN_BROKER_PRIVATE, |_| {});
        assert_eq!(apply(&mut f.view, tx), TER::TesSuccess);
        let broker = f
            .view
            .read(&Keylet::loan_broker(&f.alice.2, 1))
            .unwrap()
            .unwrap();
        assert!(broker.is_flag(LSF_LOAN_BROKER_PRIVATE));
    }

    /// Port of `LoanBroker_test.cpp` lifecycle "default fields" (lines 232-296, 503-532):
    /// create with defaults, no-op update, then explicit default values remove fields.
    #[test]
    fn loan_broker_set_rippled_success_default_fields() {
        let mut f = fixture(lending_rules(&[]), Issue::Xrp);
        let alice = f.alice.2;
        let before = owner_count(&f.view, &alice);

        let tx = broker_set_tx(&f.alice, 1, f.vault_id, 0, |_| {});
        assert_eq!(apply(&mut f.view, tx), TER::TesSuccess);

        let broker_k = Keylet::loan_broker(&alice, 1);
        let broker = f.view.read(&broker_k).unwrap().unwrap();
        assert_eq!(broker.get_h256(&sf::VAULT_ID), Some(f.vault_id));
        let pseudo = broker.get_account(&sf::ACCOUNT).unwrap();
        assert_ne!(pseudo, alice);
        assert_eq!(broker.get_account(&sf::OWNER), Some(alice));
        assert_eq!(broker.flags(), 0);
        assert_eq!(broker.get_u32(&sf::SEQUENCE), Some(1));
        assert_eq!(broker.get_u32(&sf::LOAN_SEQUENCE), Some(1));
        for absent in [
            sf::OWNER_COUNT,
            sf::DEBT_TOTAL,
            sf::COVER_AVAILABLE,
            sf::MANAGEMENT_FEE_RATE,
            sf::COVER_RATE_MINIMUM,
            sf::COVER_RATE_LIQUIDATION,
            sf::DATA,
            sf::DEBT_MAXIMUM,
        ] {
            assert!(!broker.contains(&absent), "{absent:?} should be absent");
        }
        assert_eq!(owner_count(&f.view, &alice), before + 2);

        let pseudo_sle = read_account(&f.view, &pseudo).unwrap().unwrap();
        assert_eq!(
            pseudo_sle.flags(),
            LSF_DISABLE_MASTER | LSF_DEFAULT_RIPPLE | LSF_DEPOSIT_AUTH
        );
        assert_eq!(pseudo_sle.get_u32(&sf::SEQUENCE), Some(0));
        assert_eq!(
            pseudo_sle.get_amount(&sf::BALANCE),
            Some(STAmount::zero_xrp())
        );
        assert_eq!(pseudo_sle.get_u32(&sf::OWNER_COUNT), Some(0));
        assert!(!pseudo_sle.contains(&sf::AMMID));
        assert!(!pseudo_sle.contains(&sf::VAULT_ID));
        assert_eq!(pseudo_sle.get_h256(&sf::LOAN_BROKER_ID), Some(broker_k.key));

        // Set Data and DebtMaximum, then clear them with explicit defaults.
        let tx = broker_set_tx(&f.alice, 2, f.vault_id, 0, |tx| {
            tx.set_h256(sf::LOAN_BROKER_ID, broker_k.key).unwrap();
            tx.set_vl(sf::DATA, b"hello".to_vec()).unwrap();
            tx.set_number(sf::DEBT_MAXIMUM, STNumber::new(250, 0))
                .unwrap();
        });
        assert_eq!(apply(&mut f.view, tx), TER::TesSuccess);
        let broker = f.view.read(&broker_k).unwrap().unwrap();
        assert_eq!(broker.get_vl(&sf::DATA), Some(&b"hello"[..]));
        let dm = number_from_st(broker.get_number(&sf::DEBT_MAXIMUM).unwrap()).unwrap();
        assert_eq!(dm, Number::from_u64(250));

        let tx = broker_set_tx(&f.alice, 3, f.vault_id, 0, |tx| {
            tx.set_h256(sf::LOAN_BROKER_ID, broker_k.key).unwrap();
            tx.set_number(sf::DEBT_MAXIMUM, STNumber::new(0, 0))
                .unwrap();
            tx.set_vl(sf::DATA, Vec::new()).unwrap();
        });
        assert_eq!(apply(&mut f.view, tx), TER::TesSuccess);
        let broker = f.view.read(&broker_k).unwrap().unwrap();
        assert!(!broker.contains(&sf::DEBT_MAXIMUM));
        assert!(!broker.contains(&sf::DATA));
        assert_eq!(owner_count(&f.view, &alice), before + 2);
    }

    /// Port of `LoanBroker_test.cpp` failure cases (lines 687-747).
    #[test]
    fn loan_broker_set_rippled_failure_cases() {
        let mut f = fixture(lending_rules(&[]), Issue::Xrp);
        let vid = f.vault_id;
        let bad_vault = Keylet::vault(&f.alice.2, 1).key;
        let alice = f.alice.clone();
        let evan = f.evan.clone();
        let run = |f: &mut Fixture,
                   who: &(PublicKey, SecretKey, AccountId),
                   v: Hash256,
                   flags: u32,
                   edit: &dyn Fn(&mut STObject)| {
            let seq = read_account(&f.view, &who.2)
                .unwrap()
                .unwrap()
                .get_u32(&sf::SEQUENCE)
                .unwrap();
            let tx = broker_set_tx(who, seq, v, flags, |tx| edit(tx));
            apply(&mut f.view, tx)
        };

        // not the vault owner
        assert_eq!(run(&mut f, &evan, vid, 0, &|_| {}), TER::TecNoPermission);
        // not a vault
        assert_eq!(run(&mut f, &alice, bad_vault, 0, &|_| {}), TER::TecNoEntry);
        // flags are checked first
        assert_eq!(
            run(
                &mut f,
                &evan,
                vid,
                !TF_UNIVERSAL & !TF_FULLY_CANONICAL_SIG,
                &|_| {}
            ),
            TER::TemInvalidFlag
        );
        // sfData: good length, bad account / too long
        assert_eq!(
            run(&mut f, &evan, vid, 0, &|tx| tx
                .set_vl(sf::DATA, vec![b'X'; K_MAX_DATA_PAYLOAD_LENGTH])
                .unwrap()),
            TER::TecNoPermission
        );
        assert_eq!(
            run(&mut f, &evan, vid, 0, &|tx| tx
                .set_vl(sf::DATA, vec![b'Y'; K_MAX_DATA_PAYLOAD_LENGTH + 1])
                .unwrap()),
            TER::TemInvalid
        );
        // sfManagementFeeRate: good value, bad account / too big
        assert_eq!(
            run(&mut f, &evan, vid, 0, &|tx| tx
                .set_u16(sf::MANAGEMENT_FEE_RATE, K_MAX_MANAGEMENT_FEE_RATE)
                .unwrap()),
            TER::TecNoPermission
        );
        assert_eq!(
            run(&mut f, &evan, vid, 0, &|tx| tx
                .set_u16(sf::MANAGEMENT_FEE_RATE, K_MAX_MANAGEMENT_FEE_RATE + 10)
                .unwrap()),
            TER::TemInvalid
        );
        // Cover rates are linked.
        let cover = |min: Option<u32>, liq: Option<u32>| {
            move |tx: &mut STObject| {
                if let Some(m) = min {
                    tx.set_u32(sf::COVER_RATE_MINIMUM, m).unwrap();
                }
                if let Some(l) = liq {
                    tx.set_u32(sf::COVER_RATE_LIQUIDATION, l).unwrap();
                }
            }
        };
        let m = K_MAX_COVER_RATE;
        assert_eq!(
            run(&mut f, &evan, vid, 0, &cover(Some(m), Some(m))),
            TER::TecNoPermission
        );
        assert_eq!(
            run(&mut f, &evan, vid, 0, &cover(Some(m + 1), Some(m + 1))),
            TER::TemInvalid
        );
        assert_eq!(
            run(&mut f, &evan, vid, 0, &cover(Some(m / 2), Some(m + 1))),
            TER::TemInvalid
        );
        assert_eq!(
            run(&mut f, &evan, vid, 0, &cover(None, Some(m))),
            TER::TemInvalid
        );
        assert_eq!(
            run(&mut f, &evan, vid, 0, &cover(Some(0), Some(m))),
            TER::TemInvalid
        );
        assert_eq!(
            run(&mut f, &evan, vid, 0, &cover(Some(m), None)),
            TER::TemInvalid
        );
        assert_eq!(
            run(&mut f, &evan, vid, 0, &cover(Some(m), Some(0))),
            TER::TemInvalid
        );
        // sfDebtMaximum: good value, bad account / overflow / negative
        assert_eq!(
            run(&mut f, &evan, vid, 0, &|tx| tx
                .set_number(sf::DEBT_MAXIMUM, STNumber::new(0, 0))
                .unwrap()),
            TER::TecNoPermission
        );
        assert_eq!(
            run(&mut f, &evan, vid, 0, &|tx| tx
                .set_number(sf::DEBT_MAXIMUM, STNumber::new(1, 100))
                .unwrap()),
            TER::TemInvalid
        );
        assert_eq!(
            run(&mut f, &evan, vid, 0, &|tx| tx
                .set_number(sf::DEBT_MAXIMUM, STNumber::new(-1, 0))
                .unwrap()),
            TER::TemInvalid
        );
        assert!(f
            .view
            .read(&Keylet::loan_broker(&f.alice.2, 1))
            .unwrap()
            .is_none());
    }

    #[test]
    fn loan_broker_set_iou_vault_creates_pseudo_trust_line() {
        let currency = Currency::from_iso("USD").unwrap();
        let issuer = keypair(3).2;
        let asset = Issue::Iou { currency, issuer };
        let mut f = fixture(lending_rules(&[]), asset);
        assert_eq!(f.issuer, issuer);
        let tx = broker_set_tx(&f.alice, 1, f.vault_id, 0, |_| {});
        assert_eq!(apply(&mut f.view, tx), TER::TesSuccess);
        let broker = f
            .view
            .read(&Keylet::loan_broker(&f.alice.2, 1))
            .unwrap()
            .unwrap();
        let pseudo = broker.get_account(&sf::ACCOUNT).unwrap();
        assert_eq!(owner_count(&f.view, &pseudo), 1);
        assert_eq!(owner_count(&f.view, &issuer), 0);
        assert!(f
            .view
            .exists(&Keylet::ripple_state(&issuer, &pseudo, &currency))
            .unwrap());
    }

    #[test]
    fn loan_broker_set_precision_loss_for_fractional_xrp_debt_maximum() {
        let mut f = fixture(lending_rules(&[]), Issue::Xrp);
        let tx = broker_set_tx(&f.alice, 1, f.vault_id, 0, |tx| {
            tx.set_number(sf::DEBT_MAXIMUM, STNumber::new(15, -1))
                .unwrap();
        });
        assert_eq!(apply(&mut f.view, tx), TER::TecPrecisionLoss);
    }
}
