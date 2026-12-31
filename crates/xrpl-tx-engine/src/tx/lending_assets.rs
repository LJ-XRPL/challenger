//! Asset, freeze, authorization, transfer and cover-scale helpers shared by the
//! LendingProtocol transactors.
//!
//! Each function is a port of the named `rippled` helper from
//! `src/libxrpl/ledger/helpers/` (`TokenHelpers.cpp`, `RippleStateHelpers.cpp`,
//! `MPTokenHelpers.cpp`, `CredentialHelpers.cpp`, `AccountRootHelpers.cpp`,
//! `VaultHelpers.cpp`, `LendingHelpers.cpp`). They are kept local to the lending family
//! because the crate-wide helpers of the same name are narrower (no permissioned-domain
//! MPT authorization, no `fixCleanup3_4_0` pseudo-account trust-line exemption, an MPT
//! transit that checks `MaximumAmount` on the issuer leg).
//!
//! Vault-share assets are out of scope: `VaultCreate` rejects an asset whose issuer is a
//! pseudo-account, so the vault-share recursion branches (`isVaultPseudoAccountFrozen`,
//! `sfReferenceHolding` inheritance) can never fire for a vault asset. If one does, these
//! helpers return an error instead of silently diverging.

use xrpl_codec::{sf, Issue, RoundingMode, STAmount, STObject};
use xrpl_crypto::AccountId;

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::flags::lsf_mptoken::{LSF_MPT_AUTHORIZED, LSF_MPT_LOCKED as LSF_MPTOKEN_LOCKED};
use crate::flags::lsf_mptoken_issuance::{
    LSF_MPT_CAN_TRANSFER, LSF_MPT_LOCKED as LSF_ISSUANCE_LOCKED, LSF_MPT_REQUIRE_AUTH,
};
use crate::flags::lsf_ripple_state::{
    LSF_HIGH_AUTH, LSF_HIGH_DEEP_FREEZE, LSF_HIGH_FREEZE, LSF_HIGH_NO_RIPPLE, LSF_LOW_AUTH,
    LSF_LOW_DEEP_FREEZE, LSF_LOW_FREEZE, LSF_LOW_NO_RIPPLE,
};
use crate::flags::{LSF_ACCEPTED, LSF_DEFAULT_RIPPLE, LSF_GLOBAL_FREEZE, LSF_REQUIRE_AUTH};
use crate::helpers::{is_pseudo_account, read_account, ripple_credit};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::ApplyContext;
use crate::tx::amm_math::Number;
use crate::tx::vault::VaultVersion;
use crate::view::{ApplyView, ReadView};

/// `kMaxAssetCheckDepth` (`Protocol.h`).
const K_MAX_ASSET_CHECK_DEPTH: u8 = 5;
/// `kMaxMPTokenAmount`.
const K_MAX_MP_TOKEN_AMOUNT: u64 = 0x7FFF_FFFF_FFFF_FFFF;
/// `kTenthBipsPerUnity`.
const K_TENTH_BIPS_PER_UNITY: u64 = 100_000;

fn share_asset_unsupported() -> TxEngineError {
    TxEngineError::CorruptLedgerState(
        "lending asset is a vault share; share recursion is not ported".to_string(),
    )
}

/// `AuthType` (`TokenHelpers.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthType {
    /// Fail if the holding does not exist.
    StrongAuth,
    /// Only fail if a holding exists but is not authorized.
    WeakAuth,
}

/// `Asset::getIssuer()`; XRP is the zero account.
pub(crate) fn asset_issuer(asset: &Issue) -> Result<AccountId, TxEngineError> {
    Ok(match asset {
        Issue::Xrp => AccountId::ZERO,
        Issue::Iou { issuer, .. } => *issuer,
        Issue::Mpt { mpt_id } => AccountId::from_slice(&mpt_id[4..24])?,
    })
}

/// `Asset::integral()`.
pub(crate) const fn asset_integral(asset: &Issue) -> bool {
    matches!(asset, Issue::Xrp | Issue::Mpt { .. })
}

/// `isPseudoAccount(view, id)`.
pub(crate) fn is_pseudo_account_id(
    view: &dyn ReadView,
    id: &AccountId,
) -> Result<bool, TxEngineError> {
    Ok(read_account(view, id)?.is_some_and(|sle| is_pseudo_account(&sle)))
}

/// `maxMPTAmount(issuance)`.
pub(crate) fn max_mpt_amount(issuance: &STObject) -> u64 {
    issuance
        .get_u64(&sf::MAXIMUM_AMOUNT)
        .unwrap_or(K_MAX_MP_TOKEN_AMOUNT)
}

/// `isVaultPseudoAccountFrozen(view, account, mptIssue, depth)` (`View.cpp`) for a vault
/// asset: always `false` unless the issuance is a vault share, which cannot be a vault
/// asset (see the module docs).
fn vault_pseudo_account_frozen(
    view: &dyn ReadView,
    mpt_id: &[u8; 24],
) -> Result<bool, TxEngineError> {
    if !view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT) {
        return Ok(false);
    }
    let Some(iss) = view.read(&Keylet::mptoken_issuance(mpt_id))? else {
        return Ok(false);
    };
    if iss.contains(&sf::REFERENCE_HOLDING) {
        return Err(share_asset_unsupported());
    }
    let Some(issuer) = iss.get_account(&sf::ISSUER) else {
        return Ok(false);
    };
    if read_account(view, &issuer)?.is_some_and(|a| a.contains(&sf::VAULT_ID)) {
        return Err(share_asset_unsupported());
    }
    Ok(false)
}

// ---------------------------------------------------------------------------
// Freeze checks (`TokenHelpers.cpp`)
// ---------------------------------------------------------------------------

fn frozen_ter(asset: &Issue) -> TER {
    if matches!(asset, Issue::Mpt { .. }) {
        TER::TecLocked
    } else {
        TER::TecFrozen
    }
}

/// `isGlobalFrozen(view, asset)`.
fn is_global_frozen_asset(view: &dyn ReadView, asset: &Issue) -> Result<bool, TxEngineError> {
    Ok(match asset {
        Issue::Xrp => false,
        Issue::Iou { issuer, .. } => {
            read_account(view, issuer)?.is_some_and(|s| s.is_flag(LSF_GLOBAL_FREEZE))
        }
        Issue::Mpt { mpt_id } => view
            .read(&Keylet::mptoken_issuance(mpt_id))?
            .is_some_and(|s| s.is_flag(LSF_ISSUANCE_LOCKED)),
    })
}

/// `isIndividualFrozen(view, account, asset)`.
fn is_individual_frozen_asset(
    view: &dyn ReadView,
    account: &AccountId,
    asset: &Issue,
) -> Result<bool, TxEngineError> {
    Ok(match asset {
        Issue::Xrp => false,
        Issue::Iou { currency, issuer } => {
            if issuer == account {
                return Ok(false);
            }
            let flag = if issuer > account {
                LSF_HIGH_FREEZE
            } else {
                LSF_LOW_FREEZE
            };
            view.read(&Keylet::ripple_state(account, issuer, currency))?
                .is_some_and(|l| l.is_flag(flag))
        }
        Issue::Mpt { mpt_id } => {
            let iss_k = Keylet::mptoken_issuance(mpt_id);
            view.read(&Keylet::mptoken(&iss_k.key, account))?
                .is_some_and(|t| t.is_flag(LSF_MPTOKEN_LOCKED))
        }
    })
}

/// `isFrozen(view, account, asset)`.
pub(crate) fn is_frozen_asset(
    view: &dyn ReadView,
    account: &AccountId,
    asset: &Issue,
) -> Result<bool, TxEngineError> {
    match asset {
        Issue::Mpt { mpt_id } => crate::helpers::is_mpt_frozen(view, account, mpt_id),
        _ => Ok(is_global_frozen_asset(view, asset)?
            || is_individual_frozen_asset(view, account, asset)?),
    }
}

/// `isDeepFrozen(view, account, asset)`: for MPTs this is `isFrozen`.
fn is_deep_frozen_asset(
    view: &dyn ReadView,
    account: &AccountId,
    asset: &Issue,
) -> Result<bool, TxEngineError> {
    match asset {
        Issue::Xrp => Ok(false),
        Issue::Iou { currency, issuer } => {
            if issuer == account {
                return Ok(false);
            }
            Ok(view
                .read(&Keylet::ripple_state(account, issuer, currency))?
                .is_some_and(|l| l.is_flag(LSF_HIGH_DEEP_FREEZE) || l.is_flag(LSF_LOW_DEEP_FREEZE)))
        }
        Issue::Mpt { .. } => is_frozen_asset(view, account, asset),
    }
}

/// `checkGlobalFrozen`.
pub(crate) fn check_global_frozen(
    view: &dyn ReadView,
    asset: &Issue,
) -> Result<TER, TxEngineError> {
    Ok(if is_global_frozen_asset(view, asset)? {
        frozen_ter(asset)
    } else {
        TER::TesSuccess
    })
}

/// `checkIndividualFrozen`.
pub(crate) fn check_individual_frozen(
    view: &dyn ReadView,
    account: &AccountId,
    asset: &Issue,
) -> Result<TER, TxEngineError> {
    Ok(if is_individual_frozen_asset(view, account, asset)? {
        frozen_ter(asset)
    } else {
        TER::TesSuccess
    })
}

/// `checkFrozen(view, account, asset)`.
pub(crate) fn check_frozen_asset(
    view: &dyn ReadView,
    account: &AccountId,
    asset: &Issue,
) -> Result<TER, TxEngineError> {
    Ok(if is_frozen_asset(view, account, asset)? {
        frozen_ter(asset)
    } else {
        TER::TesSuccess
    })
}

/// `checkDeepFrozen(view, account, asset)`.
pub(crate) fn check_deep_frozen(
    view: &dyn ReadView,
    account: &AccountId,
    asset: &Issue,
) -> Result<TER, TxEngineError> {
    Ok(if is_deep_frozen_asset(view, account, asset)? {
        frozen_ter(asset)
    } else {
        TER::TesSuccess
    })
}

/// `checkDepositFreeze(view, srcAcct, pseudoAcct, asset)`.
pub(crate) fn check_deposit_freeze(
    view: &dyn ReadView,
    src: &AccountId,
    pseudo: &AccountId,
    asset: &Issue,
) -> Result<TER, TxEngineError> {
    let ter = check_global_frozen(view, asset)?;
    if !ter.is_tes_success() {
        return Ok(ter);
    }
    if *src != asset_issuer(asset)? {
        let ter = check_individual_frozen(view, src, asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    }
    let ter = check_individual_frozen(view, pseudo, asset)?;
    if !ter.is_tes_success() {
        return Ok(ter);
    }
    if let Issue::Mpt { mpt_id } = asset {
        if vault_pseudo_account_frozen(view, mpt_id)? {
            return Ok(TER::TecInternal);
        }
    }
    Ok(TER::TesSuccess)
}

/// `checkWithdrawFreeze(view, pseudoAcct, submitterAcct, dstAcct, asset)`.
pub(crate) fn check_withdraw_freeze(
    view: &dyn ReadView,
    pseudo: &AccountId,
    submitter: &AccountId,
    dst: &AccountId,
    asset: &Issue,
) -> Result<TER, TxEngineError> {
    if *dst == asset_issuer(asset)? {
        return Ok(TER::TesSuccess);
    }
    let ter = check_global_frozen(view, asset)?;
    if !ter.is_tes_success() {
        return Ok(ter);
    }
    let ter = check_individual_frozen(view, pseudo, asset)?;
    if !ter.is_tes_success() {
        return Ok(ter);
    }
    if submitter != dst {
        let ter = check_individual_frozen(view, submitter, asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    }
    let ter = check_deep_frozen(view, dst, asset)?;
    if !ter.is_tes_success() {
        return Ok(ter);
    }
    if let Issue::Mpt { mpt_id } = asset {
        if vault_pseudo_account_frozen(view, mpt_id)? {
            return Ok(TER::TecInternal);
        }
    }
    Ok(TER::TesSuccess)
}

// ---------------------------------------------------------------------------
// Authorization (`RippleStateHelpers.cpp`, `MPTokenHelpers.cpp`, `CredentialHelpers.cpp`)
// ---------------------------------------------------------------------------

/// `credentials::validDomain(view, domainID, subject)`.
pub(crate) fn valid_domain(
    view: &dyn ReadView,
    domain_id: &xrpl_crypto::Hash256,
    subject: &AccountId,
) -> Result<TER, TxEngineError> {
    let Some(pd) = view.read(&Keylet::new(
        *domain_id,
        xrpl_codec::LedgerEntryType::PermissionedDomain,
    ))?
    else {
        return Ok(TER::TecObjectNotFound);
    };
    let close_time = view.parent_close_time();
    let mut found_expired = false;
    if let Some(arr) = pd.get_array(&sf::ACCEPTED_CREDENTIALS) {
        for (_, h) in arr.iter() {
            let (Some(issuer), Some(ctype)) =
                (h.get_account(&sf::ISSUER), h.get_vl(&sf::CREDENTIAL_TYPE))
            else {
                continue;
            };
            let Some(cred) = view.read(&Keylet::credential(subject, &issuer, ctype))? else {
                continue;
            };
            let exp = cred.get_u32(&sf::EXPIRATION).unwrap_or(u32::MAX);
            if close_time > exp {
                found_expired = true;
                continue;
            }
            if cred.is_flag(LSF_ACCEPTED) {
                return Ok(TER::TesSuccess);
            }
        }
    }
    Ok(if found_expired {
        TER::TecExpired
    } else {
        TER::TecNoAuth
    })
}

fn require_auth_iou(
    view: &dyn ReadView,
    currency: &xrpl_codec::Currency,
    issuer: &AccountId,
    account: &AccountId,
    auth: AuthType,
) -> Result<TER, TxEngineError> {
    if issuer == account {
        return Ok(TER::TesSuccess);
    }
    let line = view.read(&Keylet::ripple_state(account, issuer, currency))?;
    if line.is_none() && auth == AuthType::StrongAuth {
        return Ok(TER::TecNoLine);
    }
    if read_account(view, issuer)?.is_some_and(|s| s.is_flag(LSF_REQUIRE_AUTH)) {
        let Some(line) = line else {
            return Ok(TER::TecNoLine);
        };
        let flag = if account > issuer {
            LSF_LOW_AUTH
        } else {
            LSF_HIGH_AUTH
        };
        if line.is_flag(flag) {
            return Ok(TER::TesSuccess);
        }
        if view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0)
            && is_pseudo_account_id(view, account)?
        {
            return Ok(TER::TesSuccess);
        }
        return Ok(TER::TecNoAuth);
    }
    Ok(TER::TesSuccess)
}

fn require_auth_mpt(
    view: &dyn ReadView,
    mpt_id: &[u8; 24],
    account: &AccountId,
    auth: AuthType,
    depth: u8,
) -> Result<TER, TxEngineError> {
    let rules = view.rules();
    let fix330 = rules.enabled(&feature_ids::FIX_CLEANUP3_3_0);
    let sav = rules.enabled(&feature_ids::SINGLE_ASSET_VAULT);
    let mpt_v2 = rules.enabled(&feature_ids::MP_TOKENS_V2);
    let pseudo_exempt = |view: &dyn ReadView| -> Result<bool, TxEngineError> {
        Ok((sav || mpt_v2) && is_pseudo_account_id(view, account)?)
    };

    let iss_k = Keylet::mptoken_issuance(mpt_id);
    let Some(iss) = view.read(&iss_k)? else {
        return Ok(TER::TecObjectNotFound);
    };
    let mpt_issuer = iss.get_account(&sf::ISSUER).unwrap_or(AccountId::ZERO);
    if mpt_issuer == *account {
        return Ok(TER::TesSuccess);
    }
    if fix330 && pseudo_exempt(view)? {
        return Ok(TER::TesSuccess);
    }
    if sav {
        if depth >= K_MAX_ASSET_CHECK_DEPTH {
            return Ok(TER::TecInternal);
        }
        let Some(sle_issuer) = read_account(view, &mpt_issuer)? else {
            return Ok(TER::TefInternal);
        };
        if let Some(vault_id) = sle_issuer.get_h256(&sf::VAULT_ID) {
            let Some(vault) =
                view.read(&Keylet::new(vault_id, xrpl_codec::LedgerEntryType::Vault))?
            else {
                return Ok(TER::TefInternal);
            };
            let asset = vault
                .get_issue(&sf::ASSET)
                .ok_or(TxEngineError::MissingField("Asset"))?;
            let err = match asset {
                Issue::Xrp => TER::TesSuccess,
                Issue::Iou { currency, issuer } => {
                    // IOU underlying vault assets use WeakAuth so non-RequireAuth IOUs do not
                    // fail with TecNoLine when a share holder has no trust line (xrpld Legacy parity).
                    require_auth_iou(view, &currency, &issuer, account, AuthType::WeakAuth)?
                }
                Issue::Mpt { mpt_id } => {
                    // MPT underlying vault assets preserve `auth` (StrongAuth still requires an
                    // underlying MPToken entry, matching xrpld's AuthType::Legacy behavior).
                    require_auth_mpt(view, &mpt_id, account, auth, depth + 1)?
                }
            };
            if !err.is_tes_success() {
                return Ok(err);
            }
        }
    }

    let token = view.read(&Keylet::mptoken(&iss_k.key, account))?;
    if token.is_none() && auth == AuthType::StrongAuth {
        return Ok(TER::TecNoAuth);
    }
    if let Some(domain_id) = iss.get_h256(&sf::DOMAIN_ID) {
        let ter = valid_domain(view, &domain_id, account)?;
        if ter.is_tes_success() {
            return Ok(ter);
        }
        if token.is_none() {
            return Ok(ter);
        }
    }
    if !fix330 && pseudo_exempt(view)? {
        return Ok(TER::TesSuccess);
    }
    if iss.is_flag(LSF_MPT_REQUIRE_AUTH)
        && token
            .as_ref()
            .is_none_or(|t| !t.is_flag(LSF_MPT_AUTHORIZED))
    {
        return Ok(TER::TecNoAuth);
    }
    Ok(TER::TesSuccess)
}

/// `requireAuth(view, asset, account, authType)`.
pub(crate) fn require_auth(
    view: &dyn ReadView,
    asset: &Issue,
    account: &AccountId,
    auth: AuthType,
) -> Result<TER, TxEngineError> {
    match asset {
        Issue::Xrp => Ok(TER::TesSuccess),
        Issue::Iou { currency, issuer } => require_auth_iou(view, currency, issuer, account, auth),
        Issue::Mpt { mpt_id } => require_auth_mpt(view, mpt_id, account, auth, 0),
    }
}

/// `canTransfer(view, asset, from, to)` with `WaiveMPTCanTransfer::No`.
pub(crate) fn can_transfer(
    view: &dyn ReadView,
    asset: &Issue,
    from: &AccountId,
    to: &AccountId,
) -> Result<TER, TxEngineError> {
    can_transfer_depth(view, asset, from, to, 0)
}

fn can_transfer_depth(
    view: &dyn ReadView,
    asset: &Issue,
    from: &AccountId,
    to: &AccountId,
    depth: u8,
) -> Result<TER, TxEngineError> {
    match asset {
        Issue::Xrp => Ok(TER::TesSuccess),
        Issue::Iou { currency, issuer } => {
            if issuer == from || issuer == to {
                return Ok(TER::TesSuccess);
            }
            let Some(sle_issuer) = read_account(view, issuer)? else {
                return Ok(TER::TefInternal);
            };
            let ripple_disabled = |acct: &AccountId| -> Result<bool, TxEngineError> {
                Ok(
                    match view.read(&Keylet::ripple_state(acct, issuer, currency))? {
                        Some(line) => line.is_flag(if issuer > acct {
                            LSF_HIGH_NO_RIPPLE
                        } else {
                            LSF_LOW_NO_RIPPLE
                        }),
                        None => !sle_issuer.is_flag(LSF_DEFAULT_RIPPLE),
                    },
                )
            };
            if ripple_disabled(from)? && ripple_disabled(to)? {
                return Ok(TER::TerNoRipple);
            }
            Ok(TER::TesSuccess)
        }
        Issue::Mpt { mpt_id } => {
            let Some(iss) = view.read(&Keylet::mptoken_issuance(mpt_id))? else {
                return Ok(TER::TecObjectNotFound);
            };
            let issuer = iss.get_account(&sf::ISSUER);
            if issuer == Some(*from) || issuer == Some(*to) {
                return Ok(TER::TesSuccess);
            }
            if !iss.is_flag(LSF_MPT_CAN_TRANSFER) {
                return Ok(TER::TecNoAuth);
            }
            if view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0) {
                if let Some(ref_holding) = iss.get_h256(&sf::REFERENCE_HOLDING) {
                    if depth >= crate::helpers::MAX_ASSET_CHECK_DEPTH {
                        return Ok(TER::TecInternal);
                    }
                    let Some(sle_holding) = view.read(&Keylet::unchecked(ref_holding))? else {
                        return Ok(TER::TefInternal);
                    };
                    let Some(vault_pseudo) = issuer else {
                        return Ok(TER::TefInternal);
                    };
                    let Some(underlying) =
                        crate::helpers::asset_of_holding(&vault_pseudo, &sle_holding)
                    else {
                        return Ok(TER::TefInternal);
                    };
                    return can_transfer_depth(view, &underlying, from, to, depth + 1);
                }
            }
            Ok(TER::TesSuccess)
        }
    }
}

// ---------------------------------------------------------------------------
// Balances (`TokenHelpers.cpp::accountHolds`, `AccountRootHelpers.cpp::xrpLiquid`)
// ---------------------------------------------------------------------------

/// `xrpLiquid(view, id, 0)`: balance above the sponsor-aware reserve
/// (`OwnerCounts::count()` and `accountCountImpl`).
pub(crate) fn xrp_liquid(view: &dyn ReadView, id: &AccountId) -> Result<u64, TxEngineError> {
    let Some(sle) = read_account(view, id)? else {
        return Ok(0);
    };
    let owner = i64::from(sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0));
    let sponsored = i64::from(sle.get_u32(&sf::SPONSORED_OWNER_COUNT).unwrap_or(0));
    let sponsoring = i64::from(sle.get_u32(&sf::SPONSORING_OWNER_COUNT).unwrap_or(0));
    let count = (owner - sponsored + sponsoring).clamp(0, i64::from(u32::MAX)) as u32;
    let accounts = (i64::from(!sle.contains(&sf::SPONSOR))
        + i64::from(sle.get_u32(&sf::SPONSORING_ACCOUNT_COUNT).unwrap_or(0)))
    .clamp(0, i64::from(u32::MAX)) as u32;
    let reserve = if is_pseudo_account(&sle) {
        0
    } else {
        view.fees().account_reserve(count, accounts)
    };
    let balance = match sle.get_amount(&sf::BALANCE) {
        Some(STAmount::Xrp {
            drops,
            negative: false,
        }) => drops,
        _ => 0,
    };
    Ok(balance.saturating_sub(reserve))
}

/// `accountHolds(view, account, asset, freezeHandling, authHandling, includeFullBalance)`
/// for a view without balance hooks (preclaim, or an apply sandbox that is not a
/// `PaymentSandbox`).
pub(crate) fn account_holds(
    view: &dyn ReadView,
    account: &AccountId,
    asset: &Issue,
    zero_if_frozen: bool,
    zero_if_unauthorized: bool,
    full_balance: bool,
) -> Result<STAmount, TxEngineError> {
    match asset {
        Issue::Xrp => Ok(STAmount::xrp(xrp_liquid(view, account)?)?),
        Issue::Iou { currency, issuer } => {
            if full_balance && account == issuer {
                return Ok(STAmount::iou_from_u64(
                    9_999_999_999_999_999,
                    80,
                    false,
                    *currency,
                    *issuer,
                )?);
            }
            let zero = STAmount::zero_iou(*currency, *issuer)?;
            let mut line = view.read(&Keylet::ripple_state(account, issuer, currency))?;
            if line.is_some() && zero_if_frozen {
                let frozen = read_account(view, issuer)?
                    .is_some_and(|s| s.is_flag(LSF_GLOBAL_FREEZE))
                    || is_individual_frozen_asset(view, account, asset)?
                    || is_deep_frozen_asset(view, account, asset)?;
                if frozen {
                    line = None;
                }
            }
            let Some(line) = line else {
                return Ok(zero);
            };
            let mut bal = line.get_amount(&sf::BALANCE).unwrap_or(zero);
            let high = account > issuer;
            if high {
                bal = bal.neg();
            }
            if full_balance {
                let opp = if high {
                    &sf::LOW_LIMIT
                } else {
                    &sf::HIGH_LIMIT
                };
                if let Some(limit) = line.get_amount(opp) {
                    bal = bal.add(&limit)?;
                }
            }
            Ok(match bal {
                STAmount::Iou {
                    value, currency, ..
                } => STAmount::Iou {
                    value,
                    currency,
                    issuer: *issuer,
                },
                _ => zero,
            })
        }
        Issue::Mpt { mpt_id } => {
            let zero = STAmount::mpt(0, false, *mpt_id)?;
            let iss_k = Keylet::mptoken_issuance(mpt_id);
            if full_balance && *account == asset_issuer(asset)? {
                let Some(iss) = view.read(&iss_k)? else {
                    return Ok(zero);
                };
                let outstanding = iss.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
                return Ok(STAmount::mpt(
                    max_mpt_amount(&iss).saturating_sub(outstanding),
                    false,
                    *mpt_id,
                )?);
            }
            let Some(token) = view.read(&Keylet::mptoken(&iss_k.key, account))? else {
                return Ok(zero);
            };
            if zero_if_frozen && is_frozen_asset(view, account, asset)? {
                return Ok(zero);
            }
            let amount = token.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
            let rules = view.rules();
            if zero_if_unauthorized
                && (rules.enabled(&feature_ids::SINGLE_ASSET_VAULT)
                    || rules.enabled(&feature_ids::CONFIDENTIAL_TRANSFER))
            {
                if !require_auth_mpt(view, mpt_id, account, AuthType::StrongAuth, 0)?
                    .is_tes_success()
                {
                    return Ok(zero);
                }
            } else if zero_if_unauthorized
                && view
                    .read(&iss_k)?
                    .is_some_and(|i| i.is_flag(LSF_MPT_REQUIRE_AUTH))
                && !token.is_flag(LSF_MPT_AUTHORIZED)
            {
                return Ok(zero);
            }
            Ok(STAmount::mpt(amount, false, *mpt_id)?)
        }
    }
}

// ---------------------------------------------------------------------------
// Transfers (`TokenHelpers.cpp::accountSend`)
// ---------------------------------------------------------------------------

/// `directSendNoFeeMPT`.
pub(crate) fn direct_send_no_fee_mpt(
    view: &mut dyn ApplyView,
    from: &AccountId,
    to: &AccountId,
    mpt_id: &[u8; 24],
    amt: u64,
) -> Result<TER, TxEngineError> {
    let iss_k = Keylet::mptoken_issuance(mpt_id);
    let issuer = AccountId::from_slice(&mpt_id[4..24])?;
    let Some(mut iss) = view.peek(&iss_k)? else {
        return Ok(TER::TecObjectNotFound);
    };
    let max_amount = max_mpt_amount(&iss);
    let outstanding = iss.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
    let mpt_v2 = view.rules().enabled(&feature_ids::MP_TOKENS_V2);

    if *from == issuer {
        if mpt_v2 && (amt > max_amount || outstanding > u64::MAX - amt) {
            return Ok(TER::TecPathDry);
        }
        iss.set_u64(sf::OUTSTANDING_AMOUNT, outstanding.wrapping_add(amt))?;
        view.update(iss_k.key, iss.clone())?;
    } else {
        let tok_k = Keylet::mptoken(&iss_k.key, from);
        let Some(mut tok) = view.peek(&tok_k)? else {
            return Ok(TER::TecNoAuth);
        };
        let bal = tok.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
        if bal < amt {
            return Ok(TER::TecInsufficientFunds);
        }
        set_mpt_amount(&mut tok, bal - amt)?;
        view.update(tok_k.key, tok)?;
    }

    if *to == issuer {
        if outstanding < amt {
            return Ok(TER::TecInternal);
        }
        let mut iss = view
            .peek(&iss_k)?
            .ok_or(TxEngineError::MissingField("MPTokenIssuance"))?;
        iss.set_u64(sf::OUTSTANDING_AMOUNT, outstanding - amt)?;
        view.update(iss_k.key, iss)?;
    } else {
        let tok_k = Keylet::mptoken(&iss_k.key, to);
        let Some(mut tok) = view.peek(&tok_k)? else {
            return Ok(TER::TecNoAuth);
        };
        let bal = tok.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
        if mpt_v2 && bal.checked_add(amt).is_none() {
            return Ok(TER::TecInternal);
        }
        set_mpt_amount(&mut tok, bal.wrapping_add(amt))?;
        view.update(tok_k.key, tok)?;
    }
    Ok(TER::TesSuccess)
}

/// `sfMPTAmount` is `soeDEFAULT` on `MPToken`.
fn set_mpt_amount(tok: &mut STObject, v: u64) -> Result<(), TxEngineError> {
    if v == 0 {
        tok.remove(&sf::MPT_AMOUNT);
    } else {
        tok.set_u64(sf::MPT_AMOUNT, v)?;
    }
    Ok(())
}

pub(crate) fn xrp_drops(amt: &STAmount) -> Option<u64> {
    match amt {
        STAmount::Xrp {
            drops,
            negative: false,
        } => Some(*drops),
        _ => None,
    }
}

/// `accountSend(view, from, to, amount, j, {}, waiveFee)` with the default
/// `AllowMPTOverflow::No`. Only the fee-waived form is used by the ported transactors;
/// a non-waived third-party send returns an error rather than guessing the transfer-fee
/// rounding.
pub(crate) fn account_send(
    view: &mut dyn ApplyView,
    from: &AccountId,
    to: &AccountId,
    amount: &STAmount,
    waive_fee: bool,
) -> Result<TER, TxEngineError> {
    if amount.is_negative() {
        return Ok(TER::TecInternal);
    }
    if amount.is_zero() || from == to {
        return Ok(TER::TesSuccess);
    }
    match *amount {
        STAmount::Xrp { .. } => {
            // accountSendIOU's native leg: the zero account permits a pure adjustment.
            for (id, debit) in [(from, true), (to, false)] {
                if id.is_zero() {
                    continue;
                }
                let key = Keylet::account(id);
                let Some(mut account) = view.peek(&key)? else {
                    continue;
                };
                let balance = account
                    .get_amount(&sf::BALANCE)
                    .ok_or(TxEngineError::MissingField("Balance"))?;
                let next = if debit {
                    if balance < *amount {
                        return Ok(if view.is_open() {
                            TER::TelFailedProcessing
                        } else {
                            TER::TecFailedProcessing
                        });
                    }
                    view.credit_hook_iou(from, &AccountId::ZERO, amount, &balance);
                    balance.sub(amount)?
                } else {
                    view.credit_hook_iou(&AccountId::ZERO, to, amount, &balance.neg());
                    balance.add(amount)?
                };
                account.set_amount(sf::BALANCE, next)?;
                view.update(key.key, account)?;
            }
            Ok(TER::TesSuccess)
        }
        STAmount::Iou { issuer, .. } => {
            if *from == issuer || *to == issuer || issuer == AccountId::NO_ACCOUNT {
                return ripple_credit(view, from, to, amount);
            }
            if !waive_fee {
                return Err(TxEngineError::CorruptLedgerState(
                    "non-waived lending IOU transit is not ported".to_string(),
                ));
            }
            let ter = ripple_credit(view, &issuer, to, amount)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
            ripple_credit(view, from, &issuer, amount)
        }
        STAmount::Mpt { value, mpt_id, .. } => {
            let iss_k = Keylet::mptoken_issuance(&mpt_id);
            let Some(iss) = view.read(&iss_k)? else {
                return Ok(TER::TecObjectNotFound);
            };
            let issuer = AccountId::from_slice(&mpt_id[4..24])?;
            if *from == issuer || *to == issuer {
                if *from == issuer {
                    let max_amount = max_mpt_amount(&iss);
                    let outstanding = iss.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
                    if value > max_amount || outstanding > max_amount - value {
                        return Ok(TER::TecPathDry);
                    }
                }
                return direct_send_no_fee_mpt(view, from, to, &mpt_id, value);
            }
            if !waive_fee {
                return Err(TxEngineError::CorruptLedgerState(
                    "non-waived lending MPT transit is not ported".to_string(),
                ));
            }
            let ter = direct_send_no_fee_mpt(view, &issuer, to, &mpt_id, value)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
            direct_send_no_fee_mpt(view, from, &issuer, &mpt_id, value)
        }
    }
}

// ---------------------------------------------------------------------------
// Vault / LoanBroker scale helpers (`VaultHelpers.cpp`, `LendingHelpers.cpp`)
// ---------------------------------------------------------------------------

/// `getVaultVersion(vault)`.
pub(crate) fn vault_version(vault: &STObject) -> VaultVersion {
    match vault.get_u8(&sf::LE_VERSION) {
        Some(1) => VaultVersion::CashBasis,
        Some(2) => VaultVersion::FixedPrecision,
        _ => VaultVersion::Legacy,
    }
}

/// `sfAsset` of a vault.
pub(crate) fn vault_asset(vault: &STObject) -> Result<Issue, TxEngineError> {
    vault
        .get_issue(&sf::ASSET)
        .ok_or(TxEngineError::MissingField("Asset"))
}

/// Reads a `soeDEFAULT` `STNumber` (absent is zero).
pub(crate) fn number_field(
    obj: &STObject,
    field: &xrpl_codec::SField,
) -> Result<Number, TxEngineError> {
    match obj.get_number(field) {
        Some(v) if v.mantissa != 0 => Number::new(v.mantissa, v.exponent),
        _ => Ok(Number::ZERO),
    }
}

/// Writes a `soeDEFAULT` `STNumber` (zero removes it).
pub(crate) fn set_number_field(
    obj: &mut STObject,
    field: xrpl_codec::SField,
    v: Number,
) -> Result<(), TxEngineError> {
    if v.is_zero() {
        obj.remove(&field);
    } else {
        obj.set_number(field, xrpl_codec::STNumber::new(v.mantissa(), v.exponent()))?;
    }
    Ok(())
}

/// `scale(number, asset)` = `STAmount{asset, number}.exponent()` under `mode`.
pub(crate) fn scale_of(n: Number, asset: Issue, mode: RoundingMode) -> Result<i32, TxEngineError> {
    Ok(i32::from(n.to_stamount(asset, mode)?.exponent()))
}

/// `roundToAsset(asset, value, scale, mode)`.
pub(crate) fn round_to_asset_scale(
    asset: Issue,
    value: Number,
    scale: i32,
    mode: RoundingMode,
) -> Result<Number, TxEngineError> {
    let ret = value.to_stamount(asset, mode)?;
    if ret.is_integral() {
        return Ok(Number::from_amount(&ret));
    }
    Ok(Number::from_amount(&ret.round_to_scale(scale, mode)?))
}

/// `fixedBaseScale(vault)`.
pub(crate) fn fixed_base_scale(vault: &STObject) -> Result<i32, TxEngineError> {
    let asset = vault_asset(vault)?;
    if asset_integral(&asset) {
        return Ok(0);
    }
    Ok(-i32::from(vault.get_u8(&sf::SCALE).unwrap_or(0)))
}

/// `getVaultBaseScale(vault)`. Legacy/CashBasis use `getVaultScale` =
/// `scale(sfAssetsTotal, asset)` under the ambient `ToNearest` mode.
pub(crate) fn vault_base_scale(vault: &STObject) -> Result<i32, TxEngineError> {
    match vault_version(vault) {
        VaultVersion::FixedPrecision => fixed_base_scale(vault),
        VaultVersion::Legacy | VaultVersion::CashBasis => scale_of(
            number_field(vault, &sf::ASSETS_TOTAL)?,
            vault_asset(vault)?,
            RoundingMode::ToNearest,
        ),
    }
}

/// `detail::liveScale(reference, asset, baseScale)`.
pub(crate) fn live_scale(
    reference: Number,
    asset: Issue,
    base_scale: i32,
) -> Result<i32, TxEngineError> {
    if reference.is_zero() {
        return Ok(base_scale);
    }
    Ok(base_scale.max(scale_of(reference, asset, RoundingMode::Downward)?))
}

/// `detail::posteriorAssetScale(version, asset, baseScale, reference, delta)`.
fn posterior_asset_scale(
    version: VaultVersion,
    asset: Issue,
    base_scale: i32,
    reference: Number,
    delta: Number,
) -> Result<i32, TxEngineError> {
    let posterior = reference.add_round(delta, RoundingMode::ToNearest)?;
    match version {
        VaultVersion::Legacy | VaultVersion::CashBasis => {
            scale_of(posterior, asset, RoundingMode::ToNearest)
        }
        VaultVersion::FixedPrecision => live_scale(posterior, asset, base_scale),
    }
}

/// `detail::creditToPosteriorScale(asset, reference, baseScale, raw, mode)`.
fn credit_to_posterior_scale(
    asset: Issue,
    reference: Number,
    base_scale: i32,
    raw: Number,
    mode: RoundingMode,
) -> Result<STAmount, TxEngineError> {
    let sum = reference.add_round(raw, mode)?;
    let at_scale = live_scale(sum, asset, base_scale)?;
    let floored = round_to_asset_scale(asset, sum, at_scale, mode)?;
    floored.sub_round(reference, mode)?.to_stamount(asset, mode)
}

/// `detail::getPosteriorBrokerCoverScale(vault, broker, delta)`.
fn posterior_broker_cover_scale(
    vault: &STObject,
    broker: &STObject,
    delta: Number,
) -> Result<i32, TxEngineError> {
    posterior_asset_scale(
        vault_version(vault),
        vault_asset(vault)?,
        vault_base_scale(vault)?,
        number_field(broker, &sf::COVER_AVAILABLE)?,
        delta,
    )
}

/// `creditToPosteriorBrokerCoverScale(vault, broker, raw, mode)`.
pub(crate) fn credit_to_posterior_broker_cover_scale(
    vault: &STObject,
    broker: &STObject,
    raw: Number,
    mode: RoundingMode,
) -> Result<STAmount, TxEngineError> {
    let asset = vault_asset(vault)?;
    if asset_integral(&asset) {
        return raw.to_stamount(asset, mode);
    }
    credit_to_posterior_scale(
        asset,
        number_field(broker, &sf::COVER_AVAILABLE)?,
        vault_base_scale(vault)?,
        raw,
        mode,
    )
}

/// `debitToPosteriorBrokerCoverScale(vault, broker, amount, mode)`:
/// `-roundToPosteriorBrokerCoverScale(vault, broker, -amount, mode)`.
pub(crate) fn debit_to_posterior_broker_cover_scale(
    vault: &STObject,
    broker: &STObject,
    amount: &STAmount,
    mode: RoundingMode,
) -> Result<STAmount, TxEngineError> {
    let delta = amount.neg();
    if delta.is_integral() {
        return Ok(delta.neg());
    }
    let scale = posterior_broker_cover_scale(vault, broker, Number::from_amount(&delta))?;
    Ok(delta.round_to_scale(scale, mode)?.neg())
}

/// `getVaultOpenLimit(vault)` = `Number{9, 15 + baseScale}`.
pub(crate) fn vault_open_limit(vault: &STObject) -> Result<Number, TxEngineError> {
    Number::new(9, 15 + vault_base_scale(vault)?)
}

/// `checkOptionalBrokerCoverInflow(vault, broker, amount)`.
pub(crate) fn check_optional_broker_cover_inflow(
    vault: &STObject,
    broker: &STObject,
    amount: &STAmount,
) -> Result<TER, TxEngineError> {
    if vault_version(vault) != VaultVersion::FixedPrecision {
        return Ok(TER::TesSuccess);
    }
    let rounded = Number::from_amount(amount);
    let base_scale = vault_base_scale(vault)?;
    if posterior_broker_cover_scale(vault, broker, rounded)? != base_scale {
        return Ok(TER::TecLimitExceeded);
    }
    let posterior = number_field(broker, &sf::COVER_AVAILABLE)?
        .add_round(rounded, RoundingMode::TowardsZero)?;
    if posterior > vault_open_limit(vault)? {
        return Ok(TER::TecLimitExceeded);
    }
    Ok(TER::TesSuccess)
}

/// `tenthBipsOfValue(value, bips)` = `value * bips / kTenthBipsPerUnity` under `mode`.
pub(crate) fn tenth_bips_of_value(
    value: Number,
    bips: u32,
    mode: RoundingMode,
) -> Result<Number, TxEngineError> {
    value
        .mul_round(Number::from_u64(u64::from(bips)), mode)?
        .div_round(Number::from_u64(K_TENTH_BIPS_PER_UNITY), mode)
}

/// `minimumBrokerCover(debtTotal, coverRateMinimum, vault)`: computed with the ambient
/// mode set to `Upward`, including the final `roundToAsset` at the vault base scale.
pub(crate) fn minimum_broker_cover(
    debt_total: Number,
    cover_rate_minimum: u32,
    vault: &STObject,
) -> Result<Number, TxEngineError> {
    let up = RoundingMode::Upward;
    round_to_asset_scale(
        vault_asset(vault)?,
        tenth_bips_of_value(debt_total, cover_rate_minimum, up)?,
        vault_base_scale(vault)?,
        up,
    )
}

/// LoanBroker `kSmdNeedsAsset` fields (`sfields.macro`).
const BROKER_NUMBER_FIELDS: [xrpl_codec::SField; 3] =
    [sf::DEBT_TOTAL, sf::DEBT_MAXIMUM, sf::COVER_AVAILABLE];

/// `associateAsset(broker, asset)`: rounds each present `NeedsAsset` number to the asset
/// under the ambient `ToNearest` mode and drops it when it becomes zero. Out-of-range
/// values throw in `rippled` (`tefEXCEPTION`).
pub(crate) fn associate_broker_asset(
    broker: &mut STObject,
    asset: Issue,
) -> Result<TER, TxEngineError> {
    associate_asset_fields(broker, asset, &BROKER_NUMBER_FIELDS)
}

/// `STAmount` comparison by value (`operator<`).
pub(crate) fn amount_lt(a: &STAmount, b: &STAmount) -> bool {
    Number::from_amount(a) < Number::from_amount(b)
}

// ---------------------------------------------------------------------------
// Withdraw path (`View.cpp::canWithdraw` / `doWithdraw`, `addEmptyHolding`)
// ---------------------------------------------------------------------------

/// `canTransfer(view, asset, from, to, waive)`: `WaiveMPTCanTransfer::Yes` skips every MPT
/// check except the issuance's existence; IOUs ignore `waive`.
pub(crate) fn can_transfer_waive(
    view: &dyn ReadView,
    asset: &Issue,
    from: &AccountId,
    to: &AccountId,
    waive_mpt: bool,
) -> Result<TER, TxEngineError> {
    if let (true, Issue::Mpt { mpt_id }) = (waive_mpt, asset) {
        return Ok(if view.exists(&Keylet::mptoken_issuance(mpt_id))? {
            TER::TesSuccess
        } else {
            TER::TecObjectNotFound
        });
    }
    can_transfer(view, asset, from, to)
}

/// `holdingExists(view, account, asset)`.
pub(crate) fn holding_exists(
    view: &dyn ReadView,
    account: &AccountId,
    asset: &Issue,
) -> Result<bool, TxEngineError> {
    match asset {
        Issue::Xrp => Ok(true),
        Issue::Iou { currency, issuer } => {
            if account == issuer {
                return Ok(true);
            }
            view.exists(&Keylet::ripple_state(account, issuer, currency))
        }
        Issue::Mpt { mpt_id } => {
            if *account == asset_issuer(asset)? {
                return Ok(true);
            }
            let iss_k = Keylet::mptoken_issuance(mpt_id);
            view.exists(&Keylet::mptoken(&iss_k.key, account))
        }
    }
}

/// `credentials::authorizedDepositPreauth(view, credIDs, dst)`.
fn authorized_deposit_preauth(
    view: &dyn ReadView,
    cred_ids: &[xrpl_crypto::Hash256],
    dst: &AccountId,
) -> Result<TER, TxEngineError> {
    let fix340 = view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0);
    let mut pairs: Vec<(AccountId, Vec<u8>)> = Vec::with_capacity(cred_ids.len());
    for h in cred_ids {
        if fix340 && h.is_zero() {
            return Ok(TER::TefInternal);
        }
        let Some(cred) = view.read(&Keylet::new(*h, xrpl_codec::LedgerEntryType::Credential))?
        else {
            return Ok(TER::TefInternal);
        };
        let (Some(issuer), Some(ctype)) = (
            cred.get_account(&sf::ISSUER),
            cred.get_vl(&sf::CREDENTIAL_TYPE),
        ) else {
            return Ok(TER::TefInternal);
        };
        let pair = (issuer, ctype.to_vec());
        if pairs.contains(&pair) {
            return Ok(TER::TefInternal);
        }
        pairs.push(pair);
    }
    pairs.sort();
    let hashes: Vec<xrpl_crypto::Hash256> = pairs
        .iter()
        .map(|(iss, ctype)| {
            xrpl_crypto::Hash256(xrpl_crypto::sha512_half_chunks(&[
                iss.as_bytes(),
                ctype.as_slice(),
            ]))
        })
        .collect();
    Ok(
        if view.exists(&Keylet::deposit_preauth_creds(dst, &hashes))? {
            TER::TesSuccess
        } else {
            TER::TecNoPermission
        },
    )
}

/// `withdrawToDestExceedsLimit(view, from, to, amount)` (`View.cpp`).
fn withdraw_to_dest_exceeds_limit(
    view: &dyn ReadView,
    from: &AccountId,
    to: &AccountId,
    amount: &STAmount,
) -> Result<TER, TxEngineError> {
    let Issue::Iou { currency, issuer } = amount.issue() else {
        return Ok(TER::TesSuccess);
    };
    if from == to || *to == issuer {
        return Ok(TER::TesSuccess);
    }
    let owed = crate::helpers::credit_balance(view, to, &issuer, &currency)?;
    if !owed.is_negative() && !owed.is_zero() {
        return Ok(TER::TesSuccess);
    }
    let limit = crate::helpers::credit_limit(view, to, &issuer, &currency)?;
    let room = limit.add(&owed)?;
    if !amount_lt(&owed.neg(), &limit) || amount_lt(&room, amount) {
        return Ok(TER::TecNoLine);
    }
    Ok(TER::TesSuccess)
}

/// `canWithdraw(view, from, to, amount, hasDestinationTag, credentialIDs)` (`View.cpp`).
pub(crate) fn can_withdraw(
    view: &dyn ReadView,
    from: &AccountId,
    to: &AccountId,
    amount: &STAmount,
    has_destination_tag: bool,
    credential_ids: Option<&[xrpl_crypto::Hash256]>,
) -> Result<TER, TxEngineError> {
    let Some(to_sle) = read_account(view, to)? else {
        return Ok(TER::TecNoDst);
    };
    let ter = crate::helpers::check_destination_and_tag(&to_sle, has_destination_tag);
    if !ter.is_tes_success() {
        return Ok(ter);
    }
    if from == to {
        return Ok(TER::TesSuccess);
    }
    if to_sle.is_flag(crate::flags::LSF_DEPOSIT_AUTH)
        && !view.exists(&Keylet::deposit_preauth(to, from))?
    {
        let Some(ids) = credential_ids else {
            return Ok(TER::TecNoPermission);
        };
        for h in ids {
            if !view.exists(&Keylet::new(*h, xrpl_codec::LedgerEntryType::Credential))? {
                return Ok(TER::TecInternal);
            }
        }
        let ter = authorized_deposit_preauth(view, ids, to)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    }
    withdraw_to_dest_exceeds_limit(view, from, to, amount)
}

/// `authorizeMPToken` holder path without `tfMPTUnauthorize`: creates `account`'s `MPToken`.
pub(crate) fn mptoken_holder_create(
    view: &mut dyn ApplyView,
    prior_balance: u64,
    mpt_id: &[u8; 24],
    account: &AccountId,
) -> Result<TER, TxEngineError> {
    mptoken_holder_create_sponsored(view, prior_balance, mpt_id, account, None)
}

/// Sponsored variant of [`mptoken_holder_create`]. When `sponsor` is `Some`,
/// skips the holder's own reserve check (the caller already verified the sponsor's
/// reserve and agreement), records `sfSponsor`, and updates owner counts via
/// [`crate::tx::sponsor::adjust_owner_count_sponsored`].
pub(crate) fn mptoken_holder_create_sponsored(
    view: &mut dyn ApplyView,
    prior_balance: u64,
    mpt_id: &[u8; 24],
    account: &AccountId,
    sponsor: Option<&AccountId>,
) -> Result<TER, TxEngineError> {
    let Some(acct) = read_account(view, account)? else {
        return Ok(TER::TecInternal);
    };
    if sponsor.is_none()
        && crate::tx::sponsor::effective_owner_count(&acct) >= 2
        && prior_balance < crate::helpers::account_reserve_apply(view, &acct, 1)
    {
        return Ok(TER::TecInsufficientReserve);
    }
    let iss_k = Keylet::mptoken_issuance(mpt_id);
    let issuer_is_account = match view.read(&iss_k)? {
        Some(iss) => iss.get_account(&sf::ISSUER) == Some(*account),
        None => true,
    };
    if issuer_is_account && view.rules().enabled(&feature_ids::LENDING_PROTOCOL) {
        return Ok(TER::TecInternal);
    }
    let tok_k = Keylet::mptoken(&iss_k.key, account);
    let Some(page) = crate::directory::owner_dir_add(view, account, tok_k.key)? else {
        return Ok(TER::TecDirFull);
    };
    let mut tok = STObject::new();
    tok.set_u16(
        sf::LEDGER_ENTRY_TYPE,
        xrpl_codec::LedgerEntryType::MPToken.as_u16(),
    )?;
    tok.set_u32(sf::FLAGS, 0)?;
    tok.set_account(sf::ACCOUNT, *account)?;
    tok.set_h192(sf::MPTOKEN_ISSUANCE_ID, xrpl_codec::Hash192(*mpt_id))?;
    tok.set_u64(sf::OWNER_NODE, page)?;
    if let Some(sp) = sponsor {
        tok.set_account(sf::SPONSOR, *sp)?;
    }
    view.insert(tok_k.key, tok)?;
    crate::tx::sponsor::adjust_owner_count_sponsored(view, account, sponsor, 1)?;
    Ok(TER::TesSuccess)
}

/// `addEmptyHolding(ctx, account, priorBalance, asset)` for a transaction whose reserve is
/// never sponsored (no lending transactor is on `isReserveSponsorAllowed`, so
/// `getEffectiveTxReserveSponsor` is always null here).
pub(crate) fn add_empty_holding_unsponsored(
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
            if read_account(view, issuer)?.is_some_and(|s| s.is_flag(LSF_GLOBAL_FREEZE)) {
                return Ok(TER::TecFrozen);
            }
            let (Some(src), Some(dst)) =
                (read_account(view, issuer)?, read_account(view, account)?)
            else {
                return Ok(TER::TefInternal);
            };
            if !src.is_flag(LSF_DEFAULT_RIPPLE) {
                return Ok(if fix340 {
                    TER::TerNoRipple
                } else {
                    TER::TecInternal
                });
            }
            if !fix340 && view.exists(&line_k)? {
                return Ok(TER::TecDuplicate);
            }
            if prior_balance < crate::helpers::account_reserve_apply(view, &dst, 1) {
                return Ok(TER::TecNoLineInsufReserve);
            }
            crate::helpers::trust_create(
                view,
                &crate::helpers::TrustCreateParams {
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
            if iss.is_flag(LSF_ISSUANCE_LOCKED) {
                return Ok(TER::TefInternal);
            }
            let tok_k = Keylet::mptoken(&iss_k.key, account);
            if view.exists(&tok_k)? {
                return Ok(TER::TecDuplicate);
            }
            if iss.get_account(&sf::ISSUER) == Some(*account) {
                return Ok(TER::TesSuccess);
            }
            mptoken_holder_create(view, prior_balance, mpt_id, account)
        }
    }
}

/// Unsponsored `doWithdraw` (`View.cpp`): the gross and delivered amounts differ only for fees.
pub(crate) fn do_withdraw(
    ctx: &mut ApplyContext<'_, '_>,
    sender: &AccountId,
    dst: &AccountId,
    source: &AccountId,
    gross: &STAmount,
    delivered: &STAmount,
) -> Result<TER, TxEngineError> {
    let (view, tx) = (&mut *ctx.view, ctx.tx);
    let asset = delivered.issue();
    if sender == dst {
        let positive = !delivered.is_zero() && !delivered.is_negative();
        if positive || !view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0) {
            let ter = add_empty_holding_unsponsored(view, sender, ctx.pre_fee_balance, &asset)?;
            if !ter.is_tes_success() && ter != TER::TecDuplicate {
                return Ok(ter);
            }
        }
    } else if let Some(dst_sle) = read_account(view, dst)? {
        let ter = crate::helpers::verify_deposit_preauth(tx, view, sender, dst, &dst_sle)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    } else {
        let ter = crate::helpers::cleanup_expired_credentials(tx, view)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    }

    let held = account_holds(view, source, &asset, false, false, false)?;
    if amount_lt(&held, gross) {
        return Ok(TER::TefInternal);
    }
    if gross == delivered {
        return account_send(view, source, dst, delivered, true);
    }
    let issuer = asset_issuer(&asset)?;
    match asset {
        Issue::Mpt { mpt_id } => {
            let ter = direct_send_no_fee_mpt(view, source, &issuer, &mpt_id, gross.mantissa())?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
            // Direct issuance checks the leg, not the resulting outstanding cap.
            direct_send_no_fee_mpt(view, &issuer, dst, &mpt_id, delivered.mantissa())
        }
        Issue::Iou { .. } => {
            let ter = ripple_credit(view, source, &issuer, gross)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
            ripple_credit(view, &issuer, dst, delivered)
        }
        Issue::Xrp => Ok(TER::TefInternal),
    }
}

// ---------------------------------------------------------------------------
// LoanBrokerDelete helpers
// ---------------------------------------------------------------------------

/// `getVaultScale(vault)` (`VaultHelpers.cpp`).
pub(crate) fn vault_scale(vault: &STObject) -> Result<i32, TxEngineError> {
    let assets_total = number_field(vault, &sf::ASSETS_TOTAL)?;
    let asset = vault_asset(vault)?;
    match vault_version(vault) {
        VaultVersion::Legacy | VaultVersion::CashBasis => {
            scale_of(assets_total, asset, RoundingMode::ToNearest)
        }
        VaultVersion::FixedPrecision => live_scale(assets_total, asset, fixed_base_scale(vault)?),
    }
}

/// `getLedgerEntryReserveSponsorID(sle, field)` + the account's existence.
fn entry_reserve_sponsor(
    view: &dyn ReadView,
    sle: &STObject,
    field: &xrpl_codec::SField,
) -> Result<Option<AccountId>, TxEngineError> {
    match sle.get_account(field) {
        Some(s) if view.exists(&Keylet::account(&s))? => Ok(Some(s)),
        _ => Ok(None),
    }
}

/// `removeEmptyHolding(ctx, accountID, asset)` (`RippleStateHelpers.cpp`,
/// `MPTokenHelpers.cpp`), reserve-sponsor aware.
pub(crate) fn remove_empty_holding(
    view: &mut dyn ApplyView,
    account: &AccountId,
    asset: &Issue,
) -> Result<TER, TxEngineError> {
    match asset {
        Issue::Xrp => {
            let Some(sle) = read_account(view, account)? else {
                return Ok(TER::TecInternal);
            };
            if sle
                .get_amount(&sf::BALANCE)
                .as_ref()
                .and_then(xrp_drops)
                .unwrap_or(0)
                != 0
            {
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
            let limit_issuer = |f: &xrpl_codec::SField| match line.get_amount(f).map(|a| a.issue())
            {
                Some(Issue::Iou { issuer, .. }) => Ok(issuer),
                _ => Err(TxEngineError::MissingField("Limit")),
            };
            let low = limit_issuer(&sf::LOW_LIMIT)?;
            let high = limit_issuer(&sf::HIGH_LIMIT)?;
            for (side, reserve_flag, sponsor_field) in [
                (low, crate::flags::LSF_LOW_RESERVE, sf::LOW_SPONSOR),
                (high, crate::flags::LSF_HIGH_RESERVE, sf::HIGH_SPONSOR),
            ] {
                if line.is_flag(reserve_flag) {
                    if read_account(view, &side)?.is_none() {
                        return Ok(TER::TecInternal);
                    }
                    let sponsor = entry_reserve_sponsor(view, &line, &sponsor_field)?;
                    crate::tx::sponsor::adjust_owner_count_sponsored(
                        view,
                        &side,
                        sponsor.as_ref(),
                        -1,
                    )?;
                    line.set_u32(sf::FLAGS, line.flags() & !reserve_flag)?;
                    line.remove(&sponsor_field);
                }
            }
            crate::helpers::trust_delete(view, line, &low, &high)
        }
        Issue::Mpt { mpt_id } => {
            let account_is_issuer = *account == asset_issuer(asset)?;
            let iss_k = Keylet::mptoken_issuance(mpt_id);
            let tok_k = Keylet::mptoken(&iss_k.key, account);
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
            // authorizeMPToken(..., tfMPTUnauthorize), holder path.
            if read_account(view, account)?.is_none() {
                return Ok(TER::TecInternal);
            }
            let page = tok.get_u64(&sf::OWNER_NODE).unwrap_or(0);
            if !crate::directory::owner_dir_remove(view, account, page, &tok_k.key, false)? {
                return Ok(TER::TecInternal);
            }
            crate::tx::sponsor::decrease_owner_count_for_object(view, account, &tok, 1)?;
            view.erase(tok_k.key, tok)?;
            Ok(TER::TesSuccess)
        }
    }
}

// ---------------------------------------------------------------------------
// Loan accounting (`LendingHelpers.cpp`, `VaultHelpers.cpp`, `View.cpp::hasExpired`)
// ---------------------------------------------------------------------------

/// `lsfLoanDefault` / `lsfLoanImpaired` (`LedgerFormats.h`).
pub(crate) const LSF_LOAN_DEFAULT: u32 = 0x0001_0000;
pub(crate) const LSF_LOAN_IMPAIRED: u32 = 0x0002_0000;
/// `tfLoanDefault` / `tfLoanImpair` / `tfLoanUnimpair` (`TxFlags.h`).
pub(crate) const TF_LOAN_DEFAULT: u32 = 0x0001_0000;
pub(crate) const TF_LOAN_IMPAIR: u32 = 0x0002_0000;
pub(crate) const TF_LOAN_UNIMPAIR: u32 = 0x0004_0000;

/// `keylet::loan(id)`.
pub(crate) fn loan_keylet(id: xrpl_crypto::Hash256) -> Keylet {
    Keylet::new(id, xrpl_codec::LedgerEntryType::Loan)
}

/// `keylet::loanBroker(id)`.
pub(crate) fn broker_keylet(id: xrpl_crypto::Hash256) -> Keylet {
    Keylet::new(id, xrpl_codec::LedgerEntryType::LoanBroker)
}

/// `keylet::vault(id)`.
pub(crate) fn vault_keylet(id: xrpl_crypto::Hash256) -> Keylet {
    Keylet::new(id, xrpl_codec::LedgerEntryType::Vault)
}

/// Required `AccountID` field lookup.
pub(crate) fn required_account(
    obj: &STObject,
    field: &xrpl_codec::SField,
) -> Result<AccountId, TxEngineError> {
    obj.get_account(field)
        .ok_or(TxEngineError::MissingField(field.name))
}

/// Required `Hash256` field lookup.
pub(crate) fn required_h256(
    obj: &STObject,
    field: &xrpl_codec::SField,
) -> Result<xrpl_crypto::Hash256, TxEngineError> {
    obj.get_h256(field)
        .ok_or(TxEngineError::MissingField(field.name))
}

/// Match `Number::power`'s multiplication order: decimal rounding is not associative.
pub(crate) fn number_power(base: Number, exp: u32) -> Result<Number, TxEngineError> {
    if exp < 2 {
        return Ok(if exp == 0 { Number::ONE } else { base });
    }
    let half = number_power(base, exp / 2)?;
    let square = half.mul_round(half, RoundingMode::ToNearest)?;
    if exp.is_multiple_of(2) {
        Ok(square)
    } else {
        square.mul_round(base, RoundingMode::ToNearest)
    }
}

/// `hasExpired(view, exp, comparison)`: `Inclusive` is `parentCloseTime >= exp`,
/// `Exclusive` is `parentCloseTime > exp`.
pub(crate) fn has_expired(view: &dyn ReadView, exp: Option<u32>, exclusive: bool) -> bool {
    let Some(exp) = exp else {
        return false;
    };
    let now = view.parent_close_time();
    if exclusive {
        now > exp
    } else {
        now >= exp
    }
}

/// `isPaymentLate(view, loan)`.
pub(crate) fn is_payment_late(view: &dyn ReadView, loan: &STObject) -> bool {
    has_expired(
        view,
        Some(loan.get_u32(&sf::NEXT_PAYMENT_DUE_DATE).unwrap_or(0)),
        view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0),
    )
}

/// `loanVaultExposure(vault, loan)`: cash basis (`CashBasis` and later) is
/// `PrincipalOutstanding`; instant recognition is `TotalValueOutstanding -
/// ManagementFeeOutstanding`.
pub(crate) fn loan_vault_exposure(
    vault: &STObject,
    loan: &STObject,
) -> Result<Number, TxEngineError> {
    if vault_version(vault) >= VaultVersion::CashBasis {
        return number_field(loan, &sf::PRINCIPAL_OUTSTANDING);
    }
    number_field(loan, &sf::TOTAL_VALUE_OUTSTANDING)?.sub_round(
        number_field(loan, &sf::MANAGEMENT_FEE_OUTSTANDING)?,
        RoundingMode::ToNearest,
    )
}

/// `adjustImpreciseNumber(value, adjustment, asset, vaultScale)` under `mode` (the caller's
/// ambient mode): `roundToAsset(asset, value + adjustment, vaultScale)`, floored at zero.
pub(crate) fn adjust_imprecise_number(
    obj: &mut STObject,
    field: xrpl_codec::SField,
    adjustment: Number,
    asset: Issue,
    vault_scale: i32,
    mode: RoundingMode,
) -> Result<(), TxEngineError> {
    let v = number_field(obj, &field)?.add_round(adjustment, mode)?;
    let v = round_to_asset_scale(asset, v, vault_scale, mode)?;
    set_number_field(obj, field, if v.is_negative() { Number::ZERO } else { v })
}

/// `VaultBalanceChange` (`VaultHelpers.h`).
#[derive(Debug, Clone, Default)]
pub(crate) struct VaultBalanceChange {
    pub cash: Option<STAmount>,
    pub deployed: Number,
    pub yield_: Number,
    pub loss: Number,
}

/// `adjustVaultBalances(vault, change)` + `syncAssetsTotal` for FixedPrecision vaults.
pub(crate) fn adjust_vault_balances(
    vault: &mut STObject,
    change: &VaultBalanceChange,
) -> Result<TER, TxEngineError> {
    let asset = vault_asset(vault)?;
    let near = RoundingMode::ToNearest;
    let cash = change
        .cash
        .as_ref()
        .map_or(Number::ZERO, Number::from_amount);
    let available_after = number_field(vault, &sf::ASSETS_AVAILABLE)?
        .add_round(cash, near)?
        .to_stamount(asset, near)?;
    let available_after = Number::from_amount(&available_after);
    let deployed_after =
        number_field(vault, &sf::ASSETS_DEPLOYED)?.add_round(change.deployed, near)?;
    let loss_after = number_field(vault, &sf::LOSS_UNREALIZED)?.add_round(change.loss, near)?;
    let yield_after = number_field(vault, &sf::YIELD_UNREALIZED)?.add_round(change.yield_, near)?;
    if available_after.is_negative()
        || deployed_after.is_negative()
        || loss_after.is_negative()
        || yield_after.is_negative()
    {
        return Ok(TER::TefBadLedger);
    }
    if loss_after > deployed_after {
        return Ok(TER::TecLimitExceeded);
    }
    set_number_field(vault, sf::ASSETS_AVAILABLE, available_after)?;
    set_number_field(vault, sf::ASSETS_DEPLOYED, deployed_after)?;
    set_number_field(vault, sf::LOSS_UNREALIZED, loss_after)?;
    set_number_field(vault, sf::YIELD_UNREALIZED, yield_after)?;
    // syncAssetsTotal: STAmount{asset, AA + AD} under Downward.
    let down = RoundingMode::Downward;
    let total = available_after
        .add_round(deployed_after, down)?
        .to_stamount(asset, down)?;
    set_number_field(vault, sf::ASSETS_TOTAL, Number::from_amount(&total))?;
    Ok(TER::TesSuccess)
}

/// `creditToPosteriorAvailableScale(vault, raw, mode)` (`VaultHelpers.cpp`).
pub(crate) fn credit_to_posterior_available_scale(
    vault: &STObject,
    raw: Number,
    mode: RoundingMode,
) -> Result<STAmount, TxEngineError> {
    let asset = vault_asset(vault)?;
    if asset_integral(&asset) {
        return raw.to_stamount(asset, mode);
    }
    credit_to_posterior_scale(
        asset,
        number_field(vault, &sf::ASSETS_AVAILABLE)?,
        fixed_base_scale(vault)?,
        raw,
        mode,
    )
}

/// Loan `kSmdNeedsAsset` fields (`sfields.macro`).
pub(crate) const LOAN_NUMBER_FIELDS: [xrpl_codec::SField; 3] = [
    sf::PRINCIPAL_OUTSTANDING,
    sf::TOTAL_VALUE_OUTSTANDING,
    sf::MANAGEMENT_FEE_OUTSTANDING,
];
/// Vault `kSmdNeedsAsset` fields (`sfields.macro`).
pub(crate) const VAULT_NUMBER_FIELDS: [xrpl_codec::SField; 6] = [
    sf::ASSETS_AVAILABLE,
    sf::ASSETS_MAXIMUM,
    sf::ASSETS_TOTAL,
    sf::LOSS_UNREALIZED,
    sf::YIELD_UNREALIZED,
    sf::ASSETS_DEPLOYED,
];

/// `associateAsset(sle, asset)` over `fields` (see [`associate_broker_asset`]).
pub(crate) fn associate_asset_fields(
    obj: &mut STObject,
    asset: Issue,
    fields: &[xrpl_codec::SField],
) -> Result<TER, TxEngineError> {
    for field in fields {
        if !obj.contains(field) {
            continue;
        }
        let v = number_field(obj, field)?;
        let Ok(amt) = v.to_stamount(asset, RoundingMode::ToNearest) else {
            return Ok(TER::TefException);
        };
        set_number_field(obj, *field, Number::from_amount(&amt))?;
    }
    Ok(TER::TesSuccess)
}

/// `LoanDefaultFreezeExemptAccounts` (`LendingHelpers.h`).
#[derive(Debug, Clone)]
pub(crate) struct LoanDefaultExempt {
    pub issuer: AccountId,
    pub broker: AccountId,
    pub vault: AccountId,
    pub asset: Issue,
}

/// `getLoanDefaultFreezeExemptAccounts(view, tx)`: a fixCleanup3_4_0 `LoanManage` default's
/// broker -> vault cover transfer is exempt from the freeze invariants (and, with
/// fixCleanup3_5_0, from the MPT CanTransfer invariant).
pub(crate) fn loan_default_freeze_exempt_accounts(
    view: &dyn ReadView,
    tx: &STObject,
) -> Option<LoanDefaultExempt> {
    let tt = tx
        .get_u16(&sf::TRANSACTION_TYPE)
        .and_then(xrpl_codec::TransactionType::from_u16);
    if tt != Some(xrpl_codec::TransactionType::LoanManage)
        || tx.get_u32(&sf::FLAGS).unwrap_or(0) & TF_LOAN_DEFAULT == 0
        || !view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0)
    {
        return None;
    }
    let loan = view.read(&loan_keylet(tx.get_h256(&sf::LOAN_ID)?)).ok()??;
    let broker = view
        .read(&Keylet::new(
            loan.get_h256(&sf::LOAN_BROKER_ID)?,
            xrpl_codec::LedgerEntryType::LoanBroker,
        ))
        .ok()??;
    let vault = view
        .read(&Keylet::new(
            broker.get_h256(&sf::VAULT_ID)?,
            xrpl_codec::LedgerEntryType::Vault,
        ))
        .ok()??;
    let asset = vault_asset(&vault).ok()?;
    Some(LoanDefaultExempt {
        issuer: asset_issuer(&asset).unwrap_or(AccountId::ZERO),
        broker: broker.get_account(&sf::ACCOUNT)?,
        vault: vault.get_account(&sf::ACCOUNT)?,
        asset,
    })
}
