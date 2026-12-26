use super::*;

// ---------------------------------------------------------------------------
// 3. AMMWithdraw (TransactionType = 37)
// ---------------------------------------------------------------------------

/// `AMMWithdraw` transactor (`tt = 37`) — supports all 7 XLS-30 withdrawal modes and empty pool deletion.
#[derive(Debug, Clone, Copy, Default)]
pub struct AMMWithdraw;

impl Transactor for AMMWithdraw {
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
        TF_AMM_WITHDRAW_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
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

        let sub_tx = ctx.tx.flags() & TF_WITHDRAW_SUB_TX;
        if sub_tx.count_ones() != 1 {
            return TER::TemMalformed;
        }

        let amount = ctx.tx.get_amount(&sf::AMOUNT);
        let amount2 = ctx.tx.get_amount(&sf::AMOUNT2);
        let lp_in = ctx.tx.get_amount(&sf::LP_TOKEN_IN);
        let eprice = ctx.tx.get_amount(&sf::E_PRICE);

        let pair = Some((&asset1, &asset2));
        let zero_amt_ok = matches!(
            sub_tx,
            TF_ONE_ASSET_WITHDRAW_ALL | TF_ONE_ASSET_LP_TOKEN | TF_LIMIT_LP_TOKEN
        );
        if let Some(a) = amount {
            if invalid_amm_amount(&a, zero_amt_ok)
                || invalid_amm_asset(&a.issue(), pair) != TER::TesSuccess
            {
                return TER::TemBadAmount;
            }
        }
        if let Some(a2) = amount2 {
            if invalid_amm_amount(&a2, false)
                || invalid_amm_asset(&a2.issue(), pair) != TER::TesSuccess
            {
                return TER::TemBadAmount;
            }
        }
        if let (Some(a1), Some(a2)) = (amount, amount2) {
            if a1.issue() == a2.issue() {
                return TER::TemBadAmmTokens;
            }
        }
        if let Some(lp) = lp_in {
            if invalid_amm_amount(&lp, false) {
                return TER::TemBadAmmTokens;
            }
        }
        if let Some(ep) = eprice {
            if invalid_amm_amount(&ep, false) {
                return TER::TemBadAmount;
            }
        }

        match sub_tx {
            TF_LP_TOKEN => {
                if lp_in.is_none() || amount.is_some() || amount2.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_WITHDRAW_ALL => {
                if lp_in.is_some() || amount.is_some() || amount2.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_ONE_ASSET_WITHDRAW_ALL => {
                if amount.is_none() || amount2.is_some() || lp_in.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_SINGLE_ASSET => {
                if amount.is_none() || amount2.is_some() || lp_in.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_TWO_ASSET => {
                if amount.is_none() || amount2.is_none() || lp_in.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_ONE_ASSET_LP_TOKEN => {
                if amount.is_none() || lp_in.is_none() || amount2.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_LIMIT_LP_TOKEN => {
                if amount.is_none() || eprice.is_none() || amount2.is_some() || lp_in.is_some() {
                    return TER::TemMalformed;
                }
            }
            _ => return TER::TemMalformed,
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TefInternal;
        };
        let Some(asset1) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(asset2) = ctx.tx.get_issue(&sf::ASSET2) else {
            return TER::TemMalformed;
        };
        let amm_kl = Keylet::amm(&asset1, &asset2);
        let Ok(Some(amm_sle)) = ctx.view.read(&amm_kl) else {
            return TER::TerNoAmm;
        };
        let Some(amm_acct) = amm_sle.get_account(&sf::ACCOUNT) else {
            return TER::TecInternal;
        };
        let Ok((bal1, bal2, lpt_bal)) = amm_holds(
            ctx.view,
            &amm_sle,
            &asset1,
            &asset2,
            FreezeHandling::IgnoreFreeze,
        ) else {
            return TER::TefInternal;
        };
        if lpt_bal.is_zero() {
            return TER::TecAmmEmpty;
        }
        if bal1.is_zero()
            || bal1.is_negative()
            || bal2.is_zero()
            || bal2.is_negative()
            || lpt_bal.is_negative()
        {
            return TER::TecInternal;
        }

        let check_amount = |amt_opt: Option<&STAmount>, bal: &STAmount| -> TER {
            let Some(amt) = amt_opt else {
                return TER::TesSuccess;
            };
            if amt > bal {
                return TER::TecAmmBalance;
            }
            let iss = amt.issue();
            // Auth check for recipient when withdrawing non-XRP asset
            match iss {
                Issue::Xrp => {}
                Issue::Iou { .. } => match require_auth_asset(ctx.view, &iss, &account) {
                    Ok(TER::TesSuccess) => {}
                    Ok(err) => return err,
                    Err(_) => return TER::TefInternal,
                },
                Issue::Mpt { mpt_id } => {
                    match is_mpt_authorized(ctx.view, &account, &mpt_id, false) {
                        Ok(TER::TesSuccess) => {}
                        Ok(err) => return err,
                        Err(_) => return TER::TefInternal,
                    }
                }
            }
            match check_freeze_for_withdraw(ctx.view, &iss, &account, &amm_acct) {
                Ok(TER::TesSuccess) => TER::TesSuccess,
                Ok(err) => err,
                Err(_) => TER::TefInternal,
            }
        };

        if let Some(amt) = ctx.tx.get_amount(&sf::AMOUNT) {
            let bal = if amt.issue() == bal1.issue() {
                &bal1
            } else {
                &bal2
            };
            let ter = check_amount(Some(&amt), bal);
            if ter != TER::TesSuccess {
                return ter;
            }
        }
        if let Some(amt2) = ctx.tx.get_amount(&sf::AMOUNT2) {
            let bal = if amt2.issue() == bal1.issue() {
                &bal1
            } else {
                &bal2
            };
            let ter = check_amount(Some(&amt2), bal);
            if ter != TER::TesSuccess {
                return ter;
            }
        }

        let Ok(lp_holds) = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &account, false)
        else {
            return TER::TefInternal;
        };
        if lp_holds.is_zero() || lp_holds.is_negative() {
            return TER::TecAmmBalance;
        }

        if let Some(lp) = ctx.tx.get_amount(&sf::LP_TOKEN_IN) {
            if lp.issue() != lp_holds.issue() {
                return TER::TemBadAmmTokens;
            }
            if lp > lp_holds {
                return TER::TecAmmInvalidTokens;
            }
        }
        if let Some(ep) = ctx.tx.get_amount(&sf::E_PRICE) {
            if ep.currency() != Some(lp_token_currency(&asset1, &asset2))
                || issue_issuer(&ep.issue()) != Some(amm_acct)
            {
                return TER::TemBadAmmTokens;
            }
        }

        let sub_tx = ctx.tx.flags() & TF_WITHDRAW_SUB_TX;
        if (sub_tx & (TF_LP_TOKEN | TF_WITHDRAW_ALL)) != 0 {
            let ter = check_amount(Some(&bal1), &bal1);
            if ter != TER::TesSuccess {
                return ter;
            }
            let ter = check_amount(Some(&bal2), &bal2);
            if ter != TER::TesSuccess {
                return ter;
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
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

        let amm_asset1 = amm_sle
            .get_issue(&sf::ASSET)
            .ok_or(TxEngineError::MissingField("Asset"))?;
        let amm_asset2 = amm_sle
            .get_issue(&sf::ASSET2)
            .ok_or(TxEngineError::MissingField("Asset2"))?;
        let (bal1, bal2, lpt_bal_raw) = amm_holds(
            ctx.view,
            &amm_sle,
            &amm_asset1,
            &amm_asset2,
            FreezeHandling::IgnoreFreeze,
        )?;
        let lp_holds = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &account, false)?;
        let lpt_bal =
            match sync_sole_lp_token_balance(ctx.view, &lp_holds, &mut amm_sle, &amm_kl, &account)?
            {
                Ok(b) => b,
                Err(e) => return Ok(e),
            };
        let _ = lpt_bal_raw;
        let tfee = get_trading_fee(ctx.view, &amm_sle, &account);
        let sub_tx = ctx.tx.flags() & TF_WITHDRAW_SUB_TX;
        let rules = ctx.view.rules().clone();

        let (w1, w2_opt, lp_burn): (STAmount, Option<STAmount>, STAmount) = match sub_tx {
            TF_WITHDRAW_ALL => {
                let tok = match verify_and_adjust_lp_token_balance(
                    &lp_holds, &lp_holds, &lpt_bal, true, &rules,
                )? {
                    Ok(t) => t,
                    Err(e) => return Ok(e),
                };
                if tok == lpt_bal {
                    (bal1, Some(bal2), tok)
                } else {
                    let frac_st = tok.div(&lpt_bal, Some(lpt_bal.issue()))?;
                    let frac = Number::from_amount(&frac_st);
                    let a1 = get_rounded_asset(&rules, &bal1, frac, IsDeposit::No)?;
                    let a2 = get_rounded_asset(&rules, &bal2, frac, IsDeposit::No)?;
                    if a1.is_zero() || a2.is_zero() {
                        return Ok(TER::TecAmmFailed);
                    }
                    (a1, Some(a2), tok)
                }
            }
            TF_LP_TOKEN => {
                let lp_in = ctx
                    .tx
                    .get_amount(&sf::LP_TOKEN_IN)
                    .ok_or(TxEngineError::MissingField("LPTokenIn"))?;
                let tok = match verify_and_adjust_lp_token_balance(
                    &lp_holds, &lp_in, &lpt_bal, false, &rules,
                )? {
                    Ok(t) => t,
                    Err(e) => return Ok(e),
                };
                if tok == lpt_bal {
                    (bal1, Some(bal2), tok)
                } else {
                    let tok_adj = if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                        adjust_lp_tokens(&lpt_bal, &tok, IsDeposit::No)?
                    } else {
                        tok
                    };
                    if rules.enabled(&feature_ids::FIX_AM_MV1_3) && tok_adj.is_zero() {
                        return Ok(TER::TecAmmInvalidTokens);
                    }
                    let frac_st = tok_adj.div(&lpt_bal, Some(lpt_bal.issue()))?;
                    let frac = Number::from_amount(&frac_st);
                    let a1 = get_rounded_asset(&rules, &bal1, frac, IsDeposit::No)?;
                    let a2 = get_rounded_asset(&rules, &bal2, frac, IsDeposit::No)?;
                    if a1.is_zero() || a2.is_zero() {
                        return Ok(TER::TecAmmFailed);
                    }
                    let (a1, a2, tok_f) = adjust_amounts_by_lp_tokens(
                        &a1,
                        &a2,
                        &lpt_bal,
                        &tok_adj,
                        IsDeposit::No,
                        &rules,
                    )?;
                    if tok_f.is_zero() {
                        return Ok(TER::TecAmmInvalidTokens);
                    }
                    (a1, Some(a2), tok_f)
                }
            }
            TF_TWO_ASSET => {
                let amt1 = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let amt2 = ctx
                    .tx
                    .get_amount(&sf::AMOUNT2)
                    .ok_or(TxEngineError::MissingField("Amount2"))?;
                let (b1, b2) = if amt1.issue() == bal1.issue() {
                    (bal1, bal2)
                } else {
                    (bal2, bal1)
                };
                if amt1 >= b1
                    && amt2 >= b2
                    && is_only_liquidity_provider(ctx.view, &lp_holds.issue(), &account)?
                {
                    (b1, Some(b2), lpt_bal)
                } else {
                    let mut frac = Number::from_amount(&amt1) / Number::from_amount(&b1);
                    let mut tok = get_rounded_lp_tokens(&rules, &lpt_bal, frac, IsDeposit::No)?;
                    if tok.is_zero() {
                        return Ok(TER::TecAmmInvalidTokens);
                    }
                    frac = adjust_frac_by_tokens(&rules, &lpt_bal, &tok, frac);
                    let a2_calc = get_rounded_asset(&rules, &b2, frac, IsDeposit::No)?;
                    if a2_calc <= amt2 {
                        if tok > lp_holds {
                            return Ok(TER::TecAmmInvalidTokens);
                        }
                        let (w1, w2, tok_f) = adjust_amounts_by_lp_tokens(
                            &amt1,
                            &a2_calc,
                            &lpt_bal,
                            &tok,
                            IsDeposit::No,
                            &rules,
                        )?;
                        if tok_f.is_zero() || tok_f > lp_holds {
                            return Ok(TER::TecAmmInvalidTokens);
                        }
                        (w1, Some(w2), tok_f)
                    } else {
                        let mut frac2 = Number::from_amount(&amt2) / Number::from_amount(&b2);
                        tok = get_rounded_lp_tokens(&rules, &lpt_bal, frac2, IsDeposit::No)?;
                        if tok.is_zero() || tok > lp_holds {
                            return Ok(TER::TecAmmInvalidTokens);
                        }
                        frac2 = adjust_frac_by_tokens(&rules, &lpt_bal, &tok, frac2);
                        let a1_calc = get_rounded_asset(&rules, &b1, frac2, IsDeposit::No)?;
                        if a1_calc > amt1 {
                            return Ok(TER::TecAmmFailed);
                        }
                        let (w1, w2, tok_f) = adjust_amounts_by_lp_tokens(
                            &a1_calc,
                            &amt2,
                            &lpt_bal,
                            &tok,
                            IsDeposit::No,
                            &rules,
                        )?;
                        if tok_f.is_zero() || tok_f > lp_holds {
                            return Ok(TER::TecAmmInvalidTokens);
                        }
                        (w1, Some(w2), tok_f)
                    }
                }
            }
            TF_ONE_ASSET_WITHDRAW_ALL => {
                let amt_min = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let bal = if amt_min.issue() == bal1.issue() {
                    bal1
                } else {
                    bal2
                };
                let tok = lp_holds;
                let a_out = if tok == lpt_bal {
                    // Cannot drain whole pool single-sided while other asset remains non-zero
                    let other_bal = if amt_min.issue() == bal1.issue() {
                        bal2
                    } else {
                        bal1
                    };
                    if !other_bal.is_zero() {
                        return Ok(TER::TecAmmBalance);
                    }
                    bal
                } else {
                    amm_asset_out(&bal, &lpt_bal, &tok, tfee, &rules)?
                };
                if !amt_min.is_zero() && a_out < amt_min {
                    return Ok(TER::TecAmmFailed);
                }
                (a_out, None, tok)
            }
            TF_SINGLE_ASSET => {
                let amt = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let bal = if amt.issue() == bal1.issue() {
                    bal1
                } else {
                    bal2
                };
                if amt > bal {
                    return Ok(TER::TecAmmBalance);
                }
                let raw_tokens = lp_tokens_in(&bal, &amt, &lpt_bal, tfee, &rules)?;
                let tokens = if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                    crate::tx::amm_math::adjust_lp_tokens(&lpt_bal, &raw_tokens, IsDeposit::No)?
                } else {
                    raw_tokens
                };
                if tokens.is_zero() {
                    return Ok(if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                        TER::TecAmmInvalidTokens
                    } else {
                        TER::TecAmmFailed
                    });
                }
                let (tokens_adj, amt_adj) =
                    adjust_asset_out_by_tokens(&rules, &bal, &amt, &lpt_bal, &tokens, tfee)?;
                let (amt_adj, tokens_adj) = adjust_single_amount_by_lp_tokens(
                    &bal,
                    &amt_adj,
                    &lpt_bal,
                    &tokens_adj,
                    tfee,
                    IsDeposit::No,
                    &rules,
                )?;
                if tokens_adj.is_zero() || tokens_adj.is_negative() || tokens_adj > lp_holds {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                if tokens_adj == lpt_bal {
                    let other_bal = if amt.issue() == bal1.issue() {
                        bal2
                    } else {
                        bal1
                    };
                    if !other_bal.is_zero() {
                        return Ok(TER::TecAmmBalance);
                    }
                }
                (amt_adj, None, tokens_adj)
            }
            TF_ONE_ASSET_LP_TOKEN => {
                let amt_min = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let lp_in = ctx
                    .tx
                    .get_amount(&sf::LP_TOKEN_IN)
                    .ok_or(TxEngineError::MissingField("LPTokenIn"))?;
                let tok = match verify_and_adjust_lp_token_balance(
                    &lp_holds, &lp_in, &lpt_bal, false, &rules,
                )? {
                    Ok(t) => t,
                    Err(e) => return Ok(e),
                };
                let bal = if amt_min.issue() == bal1.issue() {
                    bal1
                } else {
                    bal2
                };
                let tok_adj = if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                    adjust_lp_tokens(&lpt_bal, &tok, IsDeposit::No)?
                } else {
                    tok
                };
                if rules.enabled(&feature_ids::FIX_AM_MV1_3) && tok_adj.is_zero() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                if tok_adj == lpt_bal {
                    let other_bal = if amt_min.issue() == bal1.issue() {
                        bal2
                    } else {
                        bal1
                    };
                    if !other_bal.is_zero() {
                        return Ok(TER::TecAmmBalance);
                    }
                }
                let a_out = amm_asset_out(&bal, &lpt_bal, &tok_adj, tfee, &rules)?;
                if !amt_min.is_zero() && a_out < amt_min {
                    return Ok(TER::TecAmmFailed);
                }
                let (a_out, tok_adj) = adjust_single_amount_by_lp_tokens(
                    &bal,
                    &a_out,
                    &lpt_bal,
                    &tok_adj,
                    tfee,
                    IsDeposit::No,
                    &rules,
                )?;
                if tok_adj.is_zero() || tok_adj.is_negative() || tok_adj > lp_holds {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                (a_out, None, tok_adj)
            }
            TF_LIMIT_LP_TOKEN => {
                let amt_min = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let ep_max = ctx
                    .tx
                    .get_amount(&sf::E_PRICE)
                    .ok_or(TxEngineError::MissingField("EPrice"))?;
                let bal = if amt_min.issue() == bal1.issue() {
                    bal1
                } else {
                    bal2
                };
                let b_num = Number::from_amount(&bal);
                let lpt_num = Number::from_amount(&lpt_bal);
                let ep_num = Number::from_amount(&ep_max);
                let f = get_fee(tfee);
                let ae = b_num * ep_num;
                let denom = lpt_num * f - ae;
                if denom.is_zero() {
                    return Ok(TER::TecAmmFailed);
                }
                let num_factor = lpt_num + ae * (f - Number::TWO);
                let tok_calc = get_rounded_lp_tokens_cb(
                    &rules,
                    || Ok(lpt_num * num_factor / denom),
                    &lpt_bal,
                    |rm| lpt_num.mul_round(num_factor.div_round(denom, rm)?, rm),
                    IsDeposit::No,
                )?;
                if tok_calc.is_zero() || tok_calc.is_negative() {
                    return Ok(if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                        TER::TecAmmInvalidTokens
                    } else {
                        TER::TecAmmFailed
                    });
                }
                let a_out = get_rounded_asset_cb(
                    &rules,
                    || Ok(Number::from_amount(&tok_calc) / ep_num),
                    &amt_min,
                    |rm| Number::from_amount(&tok_calc).div_round(ep_num, rm),
                    IsDeposit::No,
                )?;
                if !amt_min.is_zero() && a_out < amt_min {
                    return Ok(TER::TecAmmFailed);
                }
                let (a_out, tok_calc) = adjust_single_amount_by_lp_tokens(
                    &bal,
                    &a_out,
                    &lpt_bal,
                    &tok_calc,
                    tfee,
                    IsDeposit::No,
                    &rules,
                )?;
                if tok_calc.is_zero() || tok_calc.is_negative() || tok_calc > lp_holds {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                (a_out, None, tok_calc)
            }
            _ => return Ok(TER::TemMalformed),
        };

        // Match `AMMWithdraw::withdraw` pool balance invariants before transferring assets:
        // reject draining one side, burning all LP tokens without draining both sides,
        // withdrawing more than pool balance, or leaving an inconsistent zero/non-zero state.
        if lp_burn > lpt_bal {
            return Ok(TER::TecInternal);
        }
        let (cur_bal1, cur_bal2) = if w1.issue() == bal1.issue() {
            (bal1, bal2)
        } else {
            (bal2, bal1)
        };
        if (w1 == cur_bal1 && w2_opt != Some(cur_bal2))
            || (w2_opt == Some(cur_bal2) && w1 != cur_bal1)
        {
            return Ok(TER::TecAmmBalance);
        }
        if lp_burn == lpt_bal && (w1 != cur_bal1 || w2_opt != Some(cur_bal2)) {
            return Ok(TER::TecAmmBalance);
        }
        if w1 > cur_bal1 || w2_opt.is_some_and(|w2| w2 > cur_bal2) {
            return Ok(TER::TecAmmBalance);
        }
        if rules.enabled(&feature_ids::MP_TOKENS_V2) {
            let new_bal1_zero = cur_bal1.sub(&w1)?.is_zero();
            let new_bal2_zero = match w2_opt {
                Some(w2) => cur_bal2.sub(&w2)?.is_zero(),
                None => cur_bal2.is_zero(),
            };
            let new_lpt_zero = lpt_bal.sub(&lp_burn)?.is_zero();
            let valid = if w2_opt.is_none() {
                new_bal1_zero == new_lpt_zero
            } else {
                new_bal1_zero == new_bal2_zero && new_bal2_zero == new_lpt_zero
            };
            if !valid {
                return Ok(TER::TecAmmBalance);
            }
        }

        // Match rippled `AMMWithdraw::withdraw`: check reserve per asset right before
        // sending it (so withdrawing XRP first increases the account's XRP balance
        // before creating a trustline/MPToken for asset2), then redeem LP tokens.
        let check_sufficient_reserve =
            |view: &dyn ApplyView, issue: &Issue| -> Result<TER, TxEngineError> {
                if !rules.enabled(&feature_ids::FIX_AM_MV1_2) || matches!(issue, Issue::Xrp) {
                    return Ok(TER::TesSuccess);
                }
                let missing = match issue {
                    Issue::Xrp => false,
                    Issue::Iou { currency, issuer } => {
                        account != *issuer
                            && view
                                .read(&Keylet::ripple_state(&account, issuer, currency))?
                                .is_none()
                    }
                    Issue::Mpt { mpt_id } => {
                        let issuer = mpt_issuer(mpt_id)?;
                        account != issuer
                            && view
                                .read(&Keylet::mptoken(
                                    &Keylet::mptoken_issuance(mpt_id).key,
                                    &account,
                                ))?
                                .is_none()
                    }
                };
                if missing {
                    let acct_sle = read_account(view, &account)?
                        .ok_or(TxEngineError::MissingField("Account"))?;
                    let owner_count = crate::tx::sponsor::effective_owner_count(&acct_sle);
                    let reserve = if owner_count < 2 {
                        0
                    } else {
                        account_reserve_apply(view, &acct_sle, 1)
                    };
                    let bal_drops = acct_sle
                        .get_amount(&sf::BALANCE)
                        .map_or(0u64, |a| a.mantissa());
                    let balance_adj = ctx.pre_fee_balance.max(bal_drops);
                    if balance_adj < reserve {
                        return Ok(TER::TecInsufficientReserve);
                    }
                }
                Ok(TER::TesSuccess)
            };

        // Send withdrawn assets (AMM -> account, waive transfer fee)
        let res1 = check_sufficient_reserve(ctx.view, &w1.issue())?;
        if res1 != TER::TesSuccess {
            return Ok(res1);
        }
        let r1 = account_send(ctx.view, &amm_acct, &account, &w1, &amm_acct, WaiveFee::Yes)?;
        if r1 != TER::TesSuccess {
            return Ok(r1);
        }
        if let Some(w2) = w2_opt {
            let res2 = check_sufficient_reserve(ctx.view, &w2.issue())?;
            if res2 != TER::TesSuccess {
                return Ok(res2);
            }
            let r2 = account_send(ctx.view, &amm_acct, &account, &w2, &amm_acct, WaiveFee::Yes)?;
            if r2 != TER::TesSuccess {
                return Ok(r2);
            }
        }

        // Burn LP tokens (account -> AMM)
        let r_lp = account_send(
            ctx.view,
            &account,
            &amm_acct,
            &lp_burn,
            &amm_acct,
            WaiveFee::Yes,
        )?;
        if r_lp != TER::TesSuccess {
            return Ok(r_lp);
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

        // Match `AMMWithdraw::deleteAMMAccountIfEmpty`: only update `sfLPTokenBalance`
        // when the AMM survives (non-zero LP tokens or partial `tecINCOMPLETE` deletion),
        // so a deleted AMM node keeps its pre-delete `LPTokenBalance` in metadata.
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

        Ok(TER::TesSuccess)
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_helpers::*;
    use super::*;
    use crate::flags::TF_FULLY_CANONICAL_SIG;
    use xrpl_codec::{Currency, TransactionType};

    #[test]
    fn non_lp_with_wrong_lp_token_returns_tec_amm_balance() {
        // MEDIUM #12: Non-LP submitting `AMMWithdraw` with wrong LP token currency
        // must get `tecAMM_BALANCE` (not `temBAD_AMM_TOKENS`); an actual LP with
        // wrong LP token currency still gets `temBAD_AMM_TOKENS`.
        let gw = acct(121);
        let alice = acct(122);
        let bob = acct(123);
        let (mut view, usd_issue, _lp_cur, amm_acct) =
            setup_xrp_usd_amm(&gw, &alice, &[(&bob, 1_000 * XRP)], 100 * XRP, 1_000, 0);
        let wrong_cur = Currency::from_bytes([
            0x03, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);

        let mut tx_non_lp = base_tx(
            TransactionType::AMMWithdraw,
            bob.id,
            next_seq(&view, &bob.id),
            10,
        );
        tx_non_lp
            .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
            .unwrap();
        tx_non_lp.set_issue(sf::ASSET, Issue::Xrp).unwrap();
        tx_non_lp.set_issue(sf::ASSET2, usd_issue).unwrap();
        tx_non_lp
            .set_amount(
                sf::LP_TOKEN_IN,
                STAmount::iou(10, 0, wrong_cur, amm_acct).unwrap(),
            )
            .unwrap();
        assert_eq!(
            sign_and_apply(&mut view, tx_non_lp, &bob),
            TER::TecAmmBalance
        );

        let mut tx_lp = base_tx(
            TransactionType::AMMWithdraw,
            alice.id,
            next_seq(&view, &alice.id),
            10,
        );
        tx_lp
            .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
            .unwrap();
        tx_lp.set_issue(sf::ASSET, Issue::Xrp).unwrap();
        tx_lp.set_issue(sf::ASSET2, usd_issue).unwrap();
        tx_lp
            .set_amount(
                sf::LP_TOKEN_IN,
                STAmount::iou(10, 0, wrong_cur, amm_acct).unwrap(),
            )
            .unwrap();
        assert_eq!(
            sign_and_apply(&mut view, tx_lp, &alice),
            TER::TemBadAmmTokens
        );
    }

    #[test]
    fn draining_one_side_returns_tec_amm_balance_and_precision_loss_returns_tec_precision_loss() {
        // MEDIUM #12: Draining one side of the pool while the other side remains non-zero
        // must return `tecAMM_BALANCE` (not `tecAMM_INVALID_TOKENS`).
        let gw = acct(124);
        let alice = acct(125);
        let (mut view, usd_issue, lp_cur, amm_acct) =
            setup_xrp_usd_amm(&gw, &alice, &[], 100 * XRP, 1_000, 0);

        let mut drain_one = base_tx(
            TransactionType::AMMWithdraw,
            alice.id,
            next_seq(&view, &alice.id),
            10,
        );
        drain_one
            .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
            .unwrap();
        drain_one.set_issue(sf::ASSET, Issue::Xrp).unwrap();
        drain_one.set_issue(sf::ASSET2, usd_issue).unwrap();
        drain_one
            .set_amount(sf::AMOUNT, STAmount::xrp(100 * XRP).unwrap())
            .unwrap();
        assert_eq!(
            sign_and_apply(&mut view, drain_one, &alice),
            TER::TecAmmBalance
        );

        // Also verify `check_amm_precision_loss` returns `tecPRECISION_LOSS` on invariant violation.
        let pcheck = check_amm_precision_loss(
            &STAmount::xrp(0).unwrap(),
            &STAmount::iou(1_000, 0, Currency::from_iso("USD").unwrap(), gw.id).unwrap(),
            &STAmount::iou(100, 0, lp_cur, amm_acct).unwrap(),
        );
        assert_eq!(pcheck, TER::TecPrecisionLoss);
    }

    #[test]
    fn withdraw_tiny_eprice_returns_tec_amm_invalid_tokens() {
        // MEDIUM #12: `AMMWithdraw` (`tfLimitLPToken`) with tiny `EPrice` and non-zero trading fee
        // computes `tokens > lp_holds` and `amount_out > bal`; `xrpld 3.5.0` checks `tokens > lp_holds`
        // first and returns `tecAMM_INVALID_TOKENS` (not `tecAMM_BALANCE`).
        let gw = acct(126);
        let alice = acct(127);
        let (mut view, usd_issue, lp_cur, amm_acct) =
            setup_xrp_usd_amm(&gw, &alice, &[], 100 * XRP, 1_000, 500);

        let mut tx = base_tx(
            TransactionType::AMMWithdraw,
            alice.id,
            next_seq(&view, &alice.id),
            10,
        );
        tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LIMIT_LP_TOKEN)
            .unwrap();
        tx.set_issue(sf::ASSET, Issue::Xrp).unwrap();
        tx.set_issue(sf::ASSET2, usd_issue).unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(0).unwrap())
            .unwrap();
        tx.set_amount(sf::E_PRICE, STAmount::iou(1, -6, lp_cur, amm_acct).unwrap())
            .unwrap();
        assert_eq!(
            sign_and_apply(&mut view, tx, &alice),
            TER::TecAmmInvalidTokens
        );
    }
}
