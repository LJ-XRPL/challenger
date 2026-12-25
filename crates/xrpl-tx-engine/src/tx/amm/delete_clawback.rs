use super::*;

// ---------------------------------------------------------------------------
// 6. AMMDelete (TransactionType = 40)
// ---------------------------------------------------------------------------

/// `AMMDelete` transactor (`tt = 40`) — cleans up an empty AMM (`LPTokenBalance == 0`), returning
/// `TecIncomplete` after deleting 512 trustlines if more remain.
#[derive(Debug, Clone, Copy, Default)]
pub struct AMMDelete;

impl Transactor for AMMDelete {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::AMM) {
            return TER::TemDisabled;
        }
        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V2) && amm_has_mpt_asset(ctx.tx) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_UNIVERSAL_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };
        invalid_amm_asset_pair(&asset1, &asset2, None)
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };
        let Ok(Some(amm_sle)) = ctx.view.read(&Keylet::amm(&asset1, &asset2)) else {
            return TER::TerNoAmm;
        };
        let Some(lpt_bal) = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE) else {
            return TER::TecInternal;
        };
        if !lpt_bal.is_zero() {
            return TER::TecAmmNotEmpty;
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let asset1 = ctx
            .tx
            .get_issue(&sf::ASSET)
            .ok_or(TxEngineError::MissingField("Asset"))?;
        let asset2 = ctx
            .tx
            .get_issue(&sf::ASSET2)
            .ok_or(TxEngineError::MissingField("Asset2"))?;
        let amm_kl = Keylet::amm(&asset1, &asset2);
        let amm_sle = ctx
            .view
            .peek(&amm_kl)?
            .ok_or(TxEngineError::MissingField("AMM"))?;
        delete_amm_account(ctx.view, &amm_sle, &amm_kl, &asset1, &asset2)
    }
}

// ---------------------------------------------------------------------------
// 7. AMMClawback (TransactionType = 31)
// ---------------------------------------------------------------------------

/// `AMMClawback` transactor (`tt = 31`, `featureAMMClawback`) — lets an issuer claw back
/// issued/MPT assets from an AMM holder's LP position, ignoring freeze/auth/reserve.
#[derive(Debug, Clone, Copy, Default)]
pub struct AMMClawback;

impl Transactor for AMMClawback {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::AMM) || !ctx.rules.enabled(&feature_ids::AMM_CLAWBACK) {
            return TER::TemDisabled;
        }
        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V2) && amm_has_mpt_asset(ctx.tx) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_AMM_CLAWBACK_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(issuer) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemMalformed;
        };
        let Some(holder) = ctx.tx.get_account(&sf::HOLDER) else {
            return TER::TemMalformed;
        };
        if issuer == holder {
            return TER::TemMalformed;
        }
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };
        let err = invalid_amm_asset_pair(&asset1, &asset2, None);
        if err != TER::TesSuccess {
            return err;
        }
        if matches!(asset1, Issue::Xrp) {
            return TER::TemMalformed;
        }
        if issue_issuer(&asset1) != Some(issuer) {
            return TER::TemMalformed;
        }
        if (ctx.tx.flags() & TF_CLAW_TWO_ASSETS) != 0 && issue_issuer(&asset2) != Some(issuer) {
            return TER::TemInvalidFlag;
        }
        if let Some(amt) = ctx.tx.get_amount(&sf::AMOUNT) {
            if invalid_amm_amount(&amt, false) || amt.issue() != asset1 {
                return TER::TemBadAmount;
            }
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(issuer) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TefInternal;
        };
        let Some(holder) = ctx.tx.get_account(&sf::HOLDER) else {
            return TER::TemMalformed;
        };
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };

        if read_account(ctx.view, &holder).ok().flatten().is_none() {
            return TER::TerNoAccount;
        }

        // Match `AMMClawback::preclaim`: check AMM existence (`terNO_AMM`) before
        // checking issuer clawback permission flags (`tecNO_PERMISSION`).
        let Ok(Some(amm_sle)) = ctx.view.read(&Keylet::amm(&asset1, &asset2)) else {
            return TER::TerNoAmm;
        };

        // Check issuer clawback permissions on Asset (and Asset2 if tfClawTwoAssets)
        let mut to_check = vec![asset1];
        if (ctx.tx.flags() & TF_CLAW_TWO_ASSETS) != 0 {
            to_check.push(asset2);
        }
        for iss in &to_check {
            match iss {
                Issue::Xrp => return TER::TemMalformed,
                Issue::Iou { .. } => {
                    let Ok(Some(iss_sle)) = read_account(ctx.view, &issuer) else {
                        return TER::TerNoAccount;
                    };
                    if !iss_sle.is_flag(LSF_ALLOW_TRUST_LINE_CLAWBACK)
                        || iss_sle.is_flag(LSF_NO_FREEZE)
                    {
                        return TER::TecNoPermission;
                    }
                }
                Issue::Mpt { mpt_id } => {
                    let Ok(Some(iss_sle)) = ctx.view.read(&Keylet::mptoken_issuance(mpt_id)) else {
                        return TER::TecObjectNotFound;
                    };
                    if !iss_sle.is_flag(LSF_MPT_CAN_CLAWBACK) {
                        return TER::TecNoPermission;
                    }
                }
            }
        }

        let Some(amm_acct) = amm_sle.get_account(&sf::ACCOUNT) else {
            return TER::TecInternal;
        };
        let Some(lpt_bal) = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE) else {
            return TER::TecInternal;
        };
        if lpt_bal.is_zero() {
            return TER::TecAmmEmpty;
        }
        // Ignore freeze when reading holder's LP token balance
        let Ok(lp_holds) = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &holder, true)
        else {
            return TER::TefInternal;
        };
        if lp_holds.is_zero() {
            return TER::TecAmmBalance;
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let issuer = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let holder = ctx
            .tx
            .get_account(&sf::HOLDER)
            .ok_or(TxEngineError::MissingField("Holder"))?;
        let asset1 = ctx
            .tx
            .get_issue(&sf::ASSET)
            .ok_or(TxEngineError::MissingField("Asset"))?;
        let asset2 = ctx
            .tx
            .get_issue(&sf::ASSET2)
            .ok_or(TxEngineError::MissingField("Asset2"))?;
        let amm_kl = Keylet::amm(&asset1, &asset2);
        let mut amm_sle = ctx
            .view
            .peek(&amm_kl)?
            .ok_or(TxEngineError::MissingField("AMM"))?;
        let amm_acct = amm_sle
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let rules = ctx.view.rules().clone();

        let (bal1, bal2, lpt_bal_raw) = amm_holds(
            ctx.view,
            &amm_sle,
            &asset1,
            &asset2,
            FreezeHandling::IgnoreFreeze,
        )?;
        let lp_holds = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &holder, true)?;
        if lp_holds.is_zero() {
            return Ok(TER::TecAmmBalance);
        }
        let lpt_bal = match sync_sole_lp_token_balance(
            ctx.view,
            &lp_holds,
            &mut amm_sle,
            &amm_kl,
            &holder,
        )? {
            Ok(b) => b,
            Err(e) => return Ok(e),
        };
        let _ = lpt_bal_raw;

        let (w1, w2, lp_burn) = if let Some(claw_amt) = ctx.tx.get_amount(&sf::AMOUNT) {
            let mut frac = Number::from_amount(&claw_amt) / Number::from_amount(&bal1);
            let lp_est = (Number::from_amount(&lpt_bal) * frac)
                .to_stamount(lpt_bal.issue(), RoundingMode::ToNearest)?;
            let full_holder = if rules.enabled(&feature_ids::FIX_CLEANUP3_4_0) {
                lp_est >= lp_holds
            } else {
                lp_est > lp_holds
            };
            if full_holder {
                if lp_holds == lpt_bal {
                    (bal1, bal2, lp_holds)
                } else {
                    let f_full_st = lp_holds.div(&lpt_bal, Some(lpt_bal.issue()))?;
                    let f_full = Number::from_amount(&f_full_st);
                    (
                        get_rounded_asset(&rules, &bal1, f_full, IsDeposit::No)?,
                        get_rounded_asset(&rules, &bal2, f_full, IsDeposit::No)?,
                        lp_holds,
                    )
                }
            } else if rules.enabled(&feature_ids::FIX_AMM_CLAWBACK_ROUNDING) {
                let tok = get_rounded_lp_tokens(&rules, &lpt_bal, frac, IsDeposit::No)?;
                if tok.is_zero() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                frac = adjust_frac_by_tokens(&rules, &lpt_bal, &tok, frac);
                let a1 = get_rounded_asset(&rules, &bal1, frac, IsDeposit::No)?;
                let a2 = get_rounded_asset(&rules, &bal2, frac, IsDeposit::No)?;
                if rules.enabled(&feature_ids::FIX_CLEANUP3_4_0) && (a1.is_zero() || a2.is_zero()) {
                    return Ok(TER::TecAmmFailed);
                }
                (a1, a2, tok)
            } else {
                let a1 = (Number::from_amount(&bal1) * frac)
                    .to_stamount(bal1.issue(), RoundingMode::ToNearest)?;
                let a2 = (Number::from_amount(&bal2) * frac)
                    .to_stamount(bal2.issue(), RoundingMode::ToNearest)?;
                if lp_est.is_zero() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                (a1, a2, lp_est)
            }
        } else if lp_holds == lpt_bal {
            (bal1, bal2, lp_holds)
        } else {
            let frac_st = lp_holds.div(&lpt_bal, Some(lpt_bal.issue()))?;
            let frac = Number::from_amount(&frac_st);
            let a1 = get_rounded_asset(&rules, &bal1, frac, IsDeposit::No)?;
            let a2 = get_rounded_asset(&rules, &bal2, frac, IsDeposit::No)?;
            (a1, a2, lp_holds)
        };

        // Burn holder's LP tokens (holder -> AMM)
        let r_lp = account_send(
            ctx.view,
            &holder,
            &amm_acct,
            &lp_burn,
            &amm_acct,
            WaiveFee::Yes,
        )?;
        if r_lp != TER::TesSuccess {
            return Ok(r_lp);
        }

        let claw_two = (ctx.tx.flags() & TF_CLAW_TWO_ASSETS) != 0;
        let direct_mpt1 = matches!(w1.issue(), Issue::Mpt { .. });
        let direct_mpt2 = claw_two && matches!(w2.issue(), Issue::Mpt { .. });

        // Send withdrawn pool assets (directly AMM -> issuer for clawed-back MPTs to avoid
        // creating an empty MPToken on holder; otherwise AMM -> holder).
        let r1 = if direct_mpt1 {
            direct_send_no_fee(ctx.view, &amm_acct, &issuer, &w1)?
        } else {
            account_send(ctx.view, &amm_acct, &holder, &w1, &amm_acct, WaiveFee::Yes)?
        };
        if r1 != TER::TesSuccess {
            return Ok(r1);
        }
        let r2 = if direct_mpt2 {
            direct_send_no_fee(ctx.view, &amm_acct, &issuer, &w2)?
        } else {
            account_send(ctx.view, &amm_acct, &holder, &w2, &amm_acct, WaiveFee::Yes)?
        };
        if r2 != TER::TesSuccess {
            return Ok(r2);
        }

        let new_lpt = lpt_bal.sub(&lp_burn)?;

        if rules.enabled(&feature_ids::FIX_CLEANUP3_3_0)
            && rules.enabled(&feature_ids::FIX_AM_MV1_3)
            && !new_lpt.is_zero()
        {
            let nb1 = amm_pool_holds(ctx.view, &amm_acct, &asset1)?;
            let nb2 = amm_pool_holds(ctx.view, &amm_acct, &asset2)?;
            let pcheck = check_amm_precision_loss(&nb1, &nb2, &new_lpt);
            if pcheck != TER::TesSuccess {
                return Ok(pcheck);
            }
        }

        // Claw back asset1 (and asset2 if tfClawTwoAssets) from holder -> issuer via direct_send_no_fee
        if !direct_mpt1 {
            let c1 = direct_send_no_fee(ctx.view, &holder, &issuer, &w1)?;
            if c1 != TER::TesSuccess {
                return Ok(c1);
            }
        }
        if claw_two && !direct_mpt2 {
            let c2 = direct_send_no_fee(ctx.view, &holder, &issuer, &w2)?;
            if c2 != TER::TesSuccess {
                return Ok(c2);
            }
        }

        let mut update_balance = true;
        if new_lpt.is_zero() {
            let ter = delete_amm_account(ctx.view, &amm_sle, &amm_kl, &asset1, &asset2)?;
            if ter != TER::TesSuccess && ter != TER::TecIncomplete {
                return Ok(ter);
            }
            update_balance = ter == TER::TecIncomplete;
        }
        if update_balance {
            amm_sle.set_amount(sf::LP_TOKEN_BALANCE, new_lpt)?;
            ctx.view.update(amm_kl.key, amm_sle)?;
        }

        let _ = trust_delete;
        Ok(TER::TesSuccess)
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_helpers::*;
    use super::*;
    use xrpl_codec::{Currency, TransactionType};

    #[test]
    fn clawback_no_amm_and_no_clawback_flag_returns_ter_no_amm() {
        // MEDIUM #12: `AMMClawback::preclaim` checks AMM existence (`terNO_AMM`)
        // before checking `lsfAllowTrustLineClawback` (`tecNO_PERMISSION`).
        let gw = acct(141);
        let holder = acct(142);
        let usd = Currency::from_iso("USD").unwrap();
        let usd_issue = Issue::Iou {
            currency: usd,
            issuer: gw.id,
        };
        let mut view = setup_view(&[(&gw, 1_000 * XRP), (&holder, 1_000 * XRP)]);

        let mut tx = base_tx(
            TransactionType::AMMClawback,
            gw.id,
            next_seq(&view, &gw.id),
            10,
        );
        tx.set_account(sf::HOLDER, holder.id).unwrap();
        tx.set_issue(sf::ASSET, usd_issue).unwrap();
        tx.set_issue(sf::ASSET2, Issue::Xrp).unwrap();

        assert_eq!(sign_and_apply(&mut view, tx, &gw), TER::TerNoAmm);
    }
}
