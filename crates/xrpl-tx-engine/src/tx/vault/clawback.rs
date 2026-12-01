use super::*;

/// `VaultClawback` (`ttVAULT_CLAWBACK = 70`).
#[derive(Debug, Clone, Copy, Default)]
pub struct VaultClawback;

impl VaultClawback {
    fn amount(
        tx: &STObject,
        vault: &STObject,
        account: AccountId,
        share: Issue,
        asset: Issue,
    ) -> Result<STAmount, TxEngineError> {
        if let Some(amount) = tx.get_amount(&sf::AMOUNT) {
            return Ok(amount);
        }
        let issue = if vault.get_account(&sf::OWNER) == Some(account) {
            share
        } else {
            asset
        };
        Number::ZERO.to_stamount(issue, NEAREST)
    }

    fn preclaim_inner(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
        let tx = ctx.tx;
        let view = ctx.view;
        let id = tx
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let Some(vault) = read_entry(view, &vault_keylet(id))? else {
            return Ok(TER::TecNoEntry);
        };
        let asset = vault_asset(&vault)?;
        let account = tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let holder = tx
            .get_account(&sf::HOLDER)
            .ok_or(TxEngineError::MissingField("Holder"))?;
        let share_id = vault_share_id(&vault)?;
        let share = Issue::Mpt { mpt_id: share_id };
        let Some(issuance) = read_entry(view, &Keylet::mptoken_issuance(&share_id))? else {
            return Ok(TER::TefInternal);
        };
        if view.rules().enabled(&feature_ids::FIX_CLEANUP3_5_0)
            && !view.exists(&Keylet::account(&holder))?
        {
            return Ok(TER::TerNoAccount);
        }
        if view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0)
            && is_pseudo_account_id(view, &holder)?
        {
            return Ok(TER::TecPseudoAccount);
        }
        let owner = vault.get_account(&sf::OWNER);
        if !tx.contains(&sf::AMOUNT)
            && asset_issuer(&asset).is_some_and(|issuer| Some(issuer) == owner)
        {
            return Ok(TER::TecWrongAsset);
        }
        let amount = Self::amount(tx, &vault, account, share, asset)?;
        if amount.issue() == share {
            // The vault owner can clean up worthless shares, but may not take backing assets.
            if Some(account) != owner
                || issuance.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0) == 0
                || !vault_number(&vault, &sf::ASSETS_TOTAL)?.is_zero()
                || !vault_number(&vault, &sf::ASSETS_AVAILABLE)?.is_zero()
            {
                return Ok(TER::TecNoPermission);
            }
            if !amount.is_zero()
                && amount != rails::account_holds(view, &holder, &share, false, false, false)?
            {
                return Ok(TER::TecLimitExceeded);
            }
            return Ok(TER::TesSuccess);
        }
        if amount.issue() != asset {
            return Ok(TER::TecWrongAsset);
        }
        if asset_issuer(&asset) != Some(account) || account == holder {
            return Ok(TER::TecNoPermission);
        }
        match asset {
            Issue::Mpt { mpt_id } => {
                let Some(issuance) = read_entry(view, &Keylet::mptoken_issuance(&mpt_id))? else {
                    return Ok(TER::TecObjectNotFound);
                };
                if !issuance.is_flag(LSF_MPT_CAN_CLAWBACK) {
                    return Ok(TER::TecNoPermission);
                }
            }
            Issue::Iou { .. } => {
                let Some(issuer) = read_entry(view, &Keylet::account(&account))? else {
                    return Ok(TER::TefInternal);
                };
                if !issuer.is_flag(LSF_ALLOW_TRUST_LINE_CLAWBACK) || issuer.is_flag(LSF_NO_FREEZE) {
                    return Ok(TER::TecNoPermission);
                }
            }
            Issue::Xrp => return Ok(TER::TecNoPermission),
        }
        Ok(TER::TesSuccess)
    }

    fn recovery(
        vault: &STObject,
        redemption: &VaultRedemption,
        amount: &STAmount,
        held: STAmount,
        fix340: bool,
    ) -> Result<(STAmount, STAmount), TER> {
        if amount.issue() != redemption.asset {
            return Err(TER::TecInternal);
        }
        let mut shares = if amount.is_zero() {
            held
        } else {
            redemption.assets_to_shares(amount, fix340)?
        };
        let mut assets = redemption.shares_to_assets(&shares)?;
        let available = vault_number(vault, &sf::ASSETS_AVAILABLE).map_err(|_| TER::TecPathDry)?;
        if Number::from_amount(&assets) > available {
            let limit = available
                .to_stamount(redemption.asset, NEAREST)
                .map_err(|_| TER::TecPathDry)?;
            shares = redemption.assets_to_shares(&limit, true)?;
            assets = redemption.shares_to_assets(&shares)?;
            if Number::from_amount(&assets) > available {
                return Err(TER::TecInternal);
            }
        }
        if shares.mantissa() == redemption.outstanding
            && vault_version(vault) == VaultVersion::FixedPrecision
            && !vault_number(vault, &sf::ASSETS_DEPLOYED)
                .map_err(|_| TER::TecPathDry)?
                .is_zero()
        {
            return Err(TER::TecHasObligations);
        }
        if fix340 && amount_positive(&assets) {
            assets = clamp_vault_outflow(vault, &assets)?;
        }
        Ok((assets, shares))
    }
}

impl Transactor for VaultClawback {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.rules.enabled(&feature_ids::SINGLE_ASSET_VAULT) {
            TER::TesSuccess
        } else {
            TER::TemDisabled
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_h256(&sf::VAULT_ID).is_none_or(|id| id.is_zero())
            || !ctx.tx.contains(&sf::HOLDER)
        {
            return TER::TemMalformed;
        }
        if let Some(amount) = ctx.tx.get_amount(&sf::AMOUNT) {
            if amount.is_negative() {
                return TER::TemBadAmount;
            }
            if amount.issue() == Issue::Xrp {
                return TER::TemMalformed;
            }
        }
        TER::TesSuccess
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
        let asset = vault_asset(&vault)?;
        let account = tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let holder = tx
            .get_account(&sf::HOLDER)
            .ok_or(TxEngineError::MissingField("Holder"))?;
        let amount = Self::amount(tx, &vault, account, share, asset)?;
        let pseudo = vault_pseudo(&vault)?;
        let fix313 = ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_1_3);
        let fix340 = ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0);
        let held = rails::account_holds(ctx.view, &holder, &share, false, false, false)?;
        let (assets, shares) = if amount.issue() == share {
            (Number::ZERO.to_stamount(asset, NEAREST)?, held)
        } else {
            let legacy_all_shares = !fix313 && amount.is_zero();
            let waive = fix340
                && !legacy_all_shares
                && is_sole_shareholder(ctx.view, &holder, &issuance_key, &issuance)?;
            let redemption = VaultRedemption::new(&vault, asset, share_id, &issuance, waive);
            if legacy_all_shares {
                // Before fix313, overflow here was not caught as tecPATH_DRY.
                let recovered = vault_math!(redemption
                    .and_then(|r| r.shares_to_assets(&held))
                    .map_err(|_| TER::TefException));
                (recovered, held)
            } else {
                let redemption = vault_math!(redemption);
                vault_math!(Self::recovery(&vault, &redemption, &amount, held, fix340))
            }
        };
        if shares.is_zero() {
            return Ok(TER::TecPrecisionLoss);
        }
        if fix340 {
            vault_math!(check_vault_debit_dust(&vault, &assets));
        }
        vault_check!(debit_vault_cash(&mut vault, &assets, false));
        vault_check!(burn_vault_shares(
            ctx.view, &vault, &holder, &pseudo, &shares
        ));
        if amount_positive(&assets) {
            vault_check!(rails::account_send(
                ctx.view, &pseudo, &account, &assets, true
            ));
            if rails::account_holds(ctx.view, &pseudo, &asset, false, false, false)?.is_negative() {
                return Ok(TER::TefInternal);
            }
        }
        vault_check!(associate_vault_asset(&mut vault, asset));
        ctx.view.update(id, vault)?;
        Ok(TER::TesSuccess)
    }
}
