use super::*;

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

fn vault_phase_blocks_deposit(view: &dyn ReadView, vault: &STObject) -> bool {
    if vault.get_u8(&sf::VAULT_KIND) != Some(VaultKind::ClosedEnded as u8) {
        return false;
    }
    let now = view.parent_close_time();
    let sub = vault.get_u32(&sf::SUBSCRIPTION_DATE).unwrap_or(0);
    // Subscription includes `now == SubscriptionDate`. Investment starts strictly after.
    now > sub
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

/// Apply-time domain authorization (`CredentialHelpers.cpp::verifyValidDomain`):
/// deletes any expired matching credentials on `subject` before checking for an
/// accepted credential, returning `tecEXPIRED` if expired credentials were removed
/// and no valid accepted credential remains.
fn verify_valid_domain_apply(
    view: &mut dyn ApplyView,
    issuance: &STObject,
    subject: &AccountId,
) -> Result<TER, TxEngineError> {
    let Some(domain_id) = issuance.get_h256(&sf::DOMAIN_ID) else {
        return Ok(TER::TecNoAuth);
    };
    if domain_id.is_zero() {
        return Ok(TER::TecNoAuth);
    }
    let Some(domain) = view.read(&domain_keylet(domain_id))? else {
        return Ok(TER::TecObjectNotFound);
    };
    let Some(accepted) = domain.get_array(&sf::ACCEPTED_CREDENTIALS) else {
        return Ok(TER::TecNoAuth);
    };
    let mut cred_ids = Vec::new();
    for (_, cred) in accepted.iter() {
        let Some(issuer) = cred.get_account(&sf::ISSUER) else {
            continue;
        };
        let Some(kind) = cred.get_vl(&sf::CREDENTIAL_TYPE) else {
            continue;
        };
        let k = Keylet::credential(subject, &issuer, kind);
        if view.exists(&k)? {
            cred_ids.push(k.key);
        }
    }
    let found_expired = match crate::helpers::remove_expired_credentials_list(view, &cred_ids)? {
        Ok(expired) => expired,
        Err(ter) => return Ok(ter),
    };
    for id in &cred_ids {
        let Some(sle) = view.read(&Keylet::new(*id, LedgerEntryType::Credential))? else {
            continue;
        };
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
                    Some(mut bal) => {
                        let account_high = *account > issuer;
                        if account_high {
                            bal = bal.neg();
                        }
                        let opp_field = if account_high {
                            &sf::LOW_LIMIT
                        } else {
                            &sf::HIGH_LIMIT
                        };
                        if let Some(opp_limit) = line.get_amount(opp_field) {
                            bal = bal.add(&opp_limit)?;
                        }
                        bal >= *amount
                    }
                    None => false,
                }
            }
        }
        Issue::Mpt { mpt_id } => {
            let bal = account_holds_mpt(
                view,
                account,
                &mpt_id,
                FreezeHandling::ZeroIfFrozen,
                true,
                SpendableHandling::FullBalance,
            )?;
            bal >= *amount
        }
    })
}

fn wide_to_number(total: WideTotal) -> Result<Number, ()> {
    if total.m == 0 {
        return Ok(Number::ZERO);
    }
    Number::from_i128_with_exp(total.m as i128, total.e, RoundingMode::Downward).map_err(|_| ())
}

fn shares_from_assets(
    vault: &STObject,
    issuance: &STObject,
    assets: &STAmount,
) -> Result<STAmount, TER> {
    let share_id = vault.get_h192(&sf::SHARE_MPT_ID).ok_or(TER::TecInternal)?.0;
    let scale = i32::from(vault.get_u8(&sf::SCALE).unwrap_or(0));
    let total = assets_total(vault).map_err(|_| TER::TecInternal)?;
    let outstanding = issuance.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
    if total.is_zero() {
        if outstanding != 0 {
            return Err(TER::TecPrecisionLoss);
        }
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
    shares_to_mpt(
        share_id,
        vault_ratio(share_total, assets, asset_total, RoundingMode::TowardsZero)?,
    )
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
    let total = assets_total(vault).map_err(|_| TER::TecInternal)?;
    let outstanding = issuance.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
    if total.is_zero() {
        if outstanding != 0 {
            return Ok(STAmount::zero_for_issue(asset));
        }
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
    vault_ratio(asset_total, shares, share_total, RoundingMode::TowardsZero)?
        .to_stamount(asset, RoundingMode::TowardsZero)
        .map_err(|_| TER::TecPathDry)
}

fn credit_vault_cash(vault: &mut STObject, delta: &STAmount) -> Result<TER, TxEngineError> {
    if vault_version(vault) == VaultVersion::FixedPrecision {
        return rails::adjust_vault_balances(
            vault,
            &rails::VaultBalanceChange {
                cash: Some(*delta),
                ..Default::default()
            },
        );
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

fn round_to_posterior_vault_scale(
    vault: &STObject,
    amount: STAmount,
    mode: RoundingMode,
) -> Result<STAmount, TxEngineError> {
    if amount.is_integral() {
        return Ok(amount);
    }
    let asset = amount.issue();
    let total = match wide_to_number(assets_total(vault)?) {
        Ok(n) => n,
        Err(()) => vault_number(vault, &sf::ASSETS_TOTAL)?,
    };
    let posterior = total.add_round(Number::from_amount(&amount), NEAREST)?;
    let scale = match vault_version(vault) {
        VaultVersion::Legacy | VaultVersion::CashBasis => {
            rails::scale_of(posterior, asset, NEAREST)?
        }
        VaultVersion::FixedPrecision => {
            rails::live_scale(posterior, asset, rails::fixed_base_scale(vault)?)?
        }
    };
    Ok(amount.round_to_scale(scale, mode)?)
}

fn is_zero_at_scale(amount: &STAmount, scale: i32) -> Result<bool, TxEngineError> {
    Ok(amount.round_to_scale(scale, NEAREST)?.is_zero())
}

fn clamp_to_assets_total_scale(vault: &STObject, delta: STAmount) -> Result<STAmount, TER> {
    if delta.is_integral() {
        return Ok(delta);
    }
    let asset = delta.issue();
    let actual = (|| -> Result<STAmount, TxEngineError> {
        if vault_version(vault) == VaultVersion::FixedPrecision {
            return round_to_posterior_vault_scale(vault, delta, RoundingMode::TowardsZero);
        }
        let total = vault_number(vault, &sf::ASSETS_TOTAL)?;
        let d = Number::from_amount(&delta);
        let post_scale = rails::scale_of(total.add_round(d, NEAREST)?, asset, NEAREST)?;
        let posterior = total.add_round(d, RoundingMode::Downward)?;
        let rounded_post =
            rails::round_to_asset_scale(asset, posterior, post_scale, RoundingMode::Downward)?;
        rounded_post
            .sub_round(total, NEAREST)?
            .to_stamount(asset, NEAREST)
    })()
    .map_err(|_| TER::TecPathDry)?;
    if actual.is_zero() || actual.is_negative() {
        Err(TER::TecPrecisionLoss)
    } else {
        Ok(actual)
    }
}

fn rounds_to_zero_for_depositor(
    view: &dyn ReadView,
    account: &AccountId,
    assets: &STAmount,
) -> Result<bool, TxEngineError> {
    if assets.is_integral() {
        return Ok(false);
    }
    let balance = rails::account_holds(view, account, &assets.issue(), true, true, false)?;
    Ok(balance.sub(assets)? == balance)
}

impl VaultDeposit {
    fn preclaim_inner(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
        let fix320 = ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0);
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
            // `checkDepositFreeze(view, account, vaultAccount, vaultAsset)`:
            // blocks deposit if asset is globally frozen or individually frozen for either
            // the depositor or the vault pseudo-account (`TokenHelpers.cpp:223-263`).
            if is_asset_frozen(ctx.view, &account, &asset)?
                || is_asset_frozen(ctx.view, &pseudo, &asset)?
            {
                return Ok(if matches!(asset, Issue::Iou { .. }) {
                    TER::TecFrozen
                } else {
                    TER::TecLocked
                });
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
            if issuance.contains(&sf::DOMAIN_ID) {
                // Expired credentials are tolerated in preclaim because `do_apply`
                // deletes them (`VaultDeposit.cpp:163`, `SuppressExpired::Yes`).
                let ter = domain_allows(ctx.view, &issuance, &account)?;
                if !ter.is_tes_success() && ter != TER::TecExpired {
                    return Ok(ter);
                }
            } else {
                let ter = is_mpt_authorized(ctx.view, &account, &share_id, false)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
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
        let rounded_amount = if fix320 {
            round_to_posterior_vault_scale(&vault, amount, RoundingMode::TowardsZero)?
        } else {
            amount
        };
        if fix320 && rounded_amount.is_zero() {
            return Ok(TER::TecPrecisionLoss);
        }
        if !depositor_can_cover(ctx.view, &account, &rounded_amount)? {
            return Ok(TER::TecInsufficientFunds);
        }
        if fix320 && !rounded_amount.is_integral() && asset_issuer(&asset) != Some(account) {
            let bal = rails::account_holds(ctx.view, &account, &asset, true, true, true)?;
            if is_zero_at_scale(&amount, i32::from(bal.exponent()))? {
                return Ok(TER::TecPrecisionLoss);
            }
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
        let fix320 = ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0);
        let fix340 = ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0);
        let raw_offered = ctx
            .tx
            .get_amount(&sf::AMOUNT)
            .ok_or(TxEngineError::MissingField("Amount"))?;
        let offered = if fix320 {
            round_to_posterior_vault_scale(&vault, raw_offered, RoundingMode::TowardsZero)?
        } else {
            raw_offered
        };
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
        let tok_k = Keylet::mptoken(&Keylet::mptoken_issuance(&share_id).key, &account);
        if vault.is_flag(LSF_VAULT_PRIVATE) && Some(account) != owner {
            if issuance.contains(&sf::DOMAIN_ID) {
                // Authorized by PermissionedDomain (`enforceMPTokenAuthorization`):
                // remove any expired credentials first, then create the MPToken if absent.
                let dom_ter = verify_valid_domain_apply(ctx.view, &issuance, &account)?;
                if !dom_ter.is_tes_success() {
                    return Ok(dom_ter);
                }
                if ctx.view.read(&tok_k)?.is_none() {
                    let ter =
                        mptoken_holder_create(ctx.view, ctx.pre_fee_balance, &share_id, &account)?;
                    if !ter.is_tes_success() {
                        return Ok(ter);
                    }
                }
            } else {
                let Some(tok) = ctx.view.read(&tok_k)? else {
                    return Ok(TER::TecNoAuth);
                };
                if !tok.is_flag(LSF_MPT_AUTHORIZED) {
                    return Ok(TER::TecNoAuth);
                }
            }
        } else {
            if ctx.view.read(&tok_k)?.is_none() {
                let ter =
                    mptoken_holder_create(ctx.view, ctx.pre_fee_balance, &share_id, &account)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }
            if vault.is_flag(LSF_VAULT_PRIVATE) {
                let ter = mptoken_issuer_authorize(ctx.view, &share_id, &pseudo, &account)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }
        }

        let shares = match shares_from_assets(&vault, &issuance, &offered) {
            Ok(shares) => shares,
            Err(ter) => return Ok(ter),
        };
        if shares.is_zero() {
            return Ok(TER::TecPrecisionLoss);
        }
        let mut deposited = match assets_from_shares(&vault, &issuance, &shares) {
            Ok(assets) => assets,
            Err(ter) => return Ok(ter),
        };
        if deposited.is_negative() || deposited > offered {
            return Ok(TER::TecInternal);
        }
        if fix340 {
            deposited = match clamp_to_assets_total_scale(&vault, deposited) {
                Ok(d) => d,
                Err(ter) => return Ok(ter),
            };
            if rounds_to_zero_for_depositor(ctx.view, &account, &deposited)? {
                return Ok(TER::TecPrecisionLoss);
            }
        } else if deposited.is_zero() {
            return Ok(TER::TecPrecisionLoss);
        }

        let ter = credit_vault_cash(&mut vault, &deposited)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        let maximum = vault_number(&vault, &sf::ASSETS_MAXIMUM)?;
        if !maximum.is_zero() {
            let total = assets_total(&vault)?;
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

/// `VaultWithdraw` (`ttVAULT_WITHDRAW = 69`).
#[derive(Debug, Clone, Copy, Default)]
pub struct VaultWithdraw;

impl VaultWithdraw {
    fn preclaim_inner(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
        let tx = ctx.tx;
        let view = ctx.view;
        let rules = view.rules();
        let fix340 = rules.enabled(&feature_ids::FIX_CLEANUP3_4_0);
        let fix320 = rules.enabled(&feature_ids::FIX_CLEANUP3_2_0);
        let id = tx
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let Some(vault) = read_entry(view, &vault_keylet(id))? else {
            return Ok(TER::TecNoEntry);
        };
        if rules.enabled(&feature_ids::LENDING_PROTOCOL_V1_1)
            && vault_phase_blocks_deposit(view, &vault)
            && !has_expired(view, vault.get_u32(&sf::REDEMPTION_DATE))
        {
            return Ok(TER::TecTooSoon);
        }
        let amount = tx
            .get_amount(&sf::AMOUNT)
            .ok_or(TxEngineError::MissingField("Amount"))?;
        let asset = vault_asset(&vault)?;
        let share_id = vault_share_id(&vault)?;
        let share = Issue::Mpt { mpt_id: share_id };
        if amount.issue() != asset && amount.issue() != share {
            return Ok(TER::TecWrongAsset);
        }
        let pseudo = vault_pseudo(&vault)?;
        let account = tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let dst = tx.get_account(&sf::DESTINATION).unwrap_or(account);
        vault_check!(rails::can_transfer_waive(
            view, &asset, &pseudo, &dst, fix320
        ));
        if vault.get_u8(&sf::WITHDRAWAL_POLICY) != Some(K_VAULT_STRATEGY_FIRST_COME_FIRST_SERVE) {
            return Ok(TER::TefInternal);
        }
        vault_check!(credentials_valid(view, tx, &account));
        if fix340 && is_pseudo_account_id(view, &dst)? {
            return Ok(TER::TecPseudoAccount);
        }
        let issuance_key = Keylet::mptoken_issuance(&share_id);
        let payout = if rules.enabled(&feature_ids::FIX_CLEANUP3_1_3) && amount.issue() == share {
            let Some(issuance) = read_entry(view, &issuance_key)? else {
                return Ok(TER::TefInternal);
            };
            let waive = fix320 && is_sole_shareholder(view, &account, &issuance_key, &issuance)?;
            let redemption = vault_math!(VaultRedemption::new(
                &vault, asset, share_id, &issuance, waive
            ));
            let gross = vault_math!(redemption.shares_to_assets(&amount));
            let rate = withdrawal_rate(view, &account, &dst, &asset)?;
            vault_math!(withdrawal_fee(&gross, rate, false))
        } else {
            amount
        };
        vault_check!(rails::can_withdraw(
            view,
            &account,
            &dst,
            &payout,
            tx.contains(&sf::DESTINATION_TAG),
            tx.get_vector256(&sf::CREDENTIAL_IDS)
        ));
        let auth = if account == dst {
            rails::AuthType::WeakAuth
        } else {
            rails::AuthType::StrongAuth
        };
        vault_check!(rails::require_auth(view, &asset, &dst, auth));
        if fix340 && account == dst && !rails::holding_exists(view, &dst, &asset)? {
            vault_check!(can_add_holding(view, &asset));
        }
        if fix340
            && vault.is_flag(LSF_VAULT_PRIVATE)
            && dst != account
            && Some(dst) != asset_issuer(&asset)
        {
            let Some(issuance) = read_entry(view, &issuance_key)? else {
                return Ok(TER::TefInternal);
            };
            let Some(domain_id) = issuance.get_h256(&sf::DOMAIN_ID) else {
                return Ok(TER::TecNoAuth);
            };
            vault_check!(rails::valid_domain(view, &domain_id, &account));
            vault_check!(rails::valid_domain(view, &domain_id, &dst));
        }
        if rules.enabled(&feature_ids::FIX_CLEANUP3_3_0) {
            rails::check_withdraw_freeze(view, &pseudo, &account, &dst, &asset)
        } else {
            vault_check!(rails::check_frozen_asset(view, &dst, &asset));
            rails::check_frozen_asset(view, &account, &share)
        }
    }
}

impl Transactor for VaultWithdraw {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::SINGLE_ASSET_VAULT)
            || (ctx.tx.contains(&sf::CREDENTIAL_IDS)
                && !(ctx.rules.enabled(&feature_ids::CREDENTIALS)
                    && ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_4_0)))
        {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        if tx.get_h256(&sf::VAULT_ID).is_none_or(|id| id.is_zero()) {
            return TER::TemMalformed;
        }
        if !tx
            .get_amount(&sf::AMOUNT)
            .is_some_and(|amount| amount_positive(&amount))
        {
            return TER::TemBadAmount;
        }
        if tx
            .get_account(&sf::DESTINATION)
            .is_some_and(|dst| dst.is_zero())
        {
            return TER::TemMalformed;
        }
        credentials_check_fields(tx, ctx.rules)
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        Self::preclaim_inner(ctx).unwrap_or(TER::TefException)
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let tx = ctx.tx;
        let id = tx
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let Some(mut vault) = ctx.view.peek(&vault_keylet(id))? else {
            return Ok(TER::TefInternal);
        };
        let share_id = vault_share_id(&vault)?;
        let share = Issue::Mpt { mpt_id: share_id };
        let issuance_key = Keylet::mptoken_issuance(&share_id);
        let Some(issuance) = read_entry(ctx.view, &issuance_key)? else {
            return Ok(TER::TefInternal);
        };
        let amount = tx
            .get_amount(&sf::AMOUNT)
            .ok_or(TxEngineError::MissingField("Amount"))?;
        let asset = vault_asset(&vault)?;
        let account = tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let dst = tx.get_account(&sf::DESTINATION).unwrap_or(account);
        let pseudo = vault_pseudo(&vault)?;
        let rules = ctx.view.rules();
        let fix340 = rules.enabled(&feature_ids::FIX_CLEANUP3_4_0);
        let fix330 = rules.enabled(&feature_ids::FIX_CLEANUP3_3_0);
        let fix320 = rules.enabled(&feature_ids::FIX_CLEANUP3_2_0);
        let rate = withdrawal_rate(ctx.view, &account, &dst, &asset)?;
        let waive = fix320 && is_sole_shareholder(ctx.view, &account, &issuance_key, &issuance)?;
        let redemption = vault_math!(VaultRedemption::new(
            &vault, asset, share_id, &issuance, waive
        ));
        let shares = if amount.issue() == asset {
            let gross = vault_math!(withdrawal_fee(&amount, rate, true));
            let shares = vault_math!(redemption.assets_to_shares(&gross, fix340));
            if shares.is_zero() {
                return Ok(TER::TecPrecisionLoss);
            }
            shares
        } else if amount.issue() == share {
            amount
        } else {
            return Ok(TER::TefInternal);
        };
        let mut assets = vault_math!(redemption.shares_to_assets(&shares));
        let final_withdrawal = shares.mantissa() == redemption.outstanding;
        if final_withdrawal
            && vault_version(&vault) == VaultVersion::FixedPrecision
            && !vault_number(&vault, &sf::ASSETS_DEPLOYED)?.is_zero()
        {
            return Ok(TER::TecHasObligations);
        }
        if fix340 && !final_withdrawal {
            if amount.issue() == share && assets.is_zero() && !redemption.asset_total.is_zero() {
                return Ok(TER::TecPrecisionLoss);
            }
            vault_math!(check_vault_debit_dust(&vault, &assets));
        }
        let held = rails::account_holds(ctx.view, &account, &share, !fix330, false, false)?;
        if held < shares {
            return Ok(TER::TecInsufficientFunds);
        }
        let available = vault_number(&vault, &sf::ASSETS_AVAILABLE)?;
        if available < Number::from_amount(&assets) {
            return Ok(TER::TecInsufficientFunds);
        }
        // The clamp can only shrink the payout, so one availability check suffices.
        if fix340 && !final_withdrawal && amount_positive(&assets) {
            assets = vault_math!(clamp_vault_outflow(&vault, &assets));
        }
        let final_payout = fix320 && final_withdrawal;
        if final_payout {
            if !vault_number(&vault, &sf::LOSS_UNREALIZED)?.is_zero() {
                return Ok(TER::TefInternal);
            }
            assets = match available.to_stamount(asset, NEAREST) {
                Ok(a) => a,
                Err(_) => return Ok(TER::TecPathDry),
            };
        }
        let delivered = vault_math!(withdrawal_fee(&assets, rate, false));
        if amount_positive(&assets) && delivered.is_zero() {
            return Ok(TER::TecPrecisionLoss);
        }
        vault_check!(debit_vault_cash(&mut vault, &assets, final_payout));
        vault_check!(burn_vault_shares(
            ctx.view, &vault, &account, &pseudo, &shares
        ));
        vault_check!(associate_vault_asset(&mut vault, asset));
        ctx.view.update(id, vault)?;
        rails::do_withdraw(ctx, &account, &dst, &pseudo, &assets, &delivered)
    }
}
