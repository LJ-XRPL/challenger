use super::*;

// ---------------------------------------------------------------------------
// 2. AMMDeposit (TransactionType = 36)
// ---------------------------------------------------------------------------

/// Pure reserve-check predicate for [`AMMDeposit::preclaim`]: when the depositor
/// currently holds zero LP tokens (`lp_holds_zero`), requires strictly positive
/// liquid XRP after adding `+1` owner-count reserve (`xrp_liquid_plus_one > 0`),
/// returning [`TER::TecInsufReserveLine`] otherwise.
#[must_use]
pub const fn amm_deposit_zero_holds_reserve_check(
    lp_holds_zero: bool,
    xrp_liquid_plus_one: u64,
) -> TER {
    if lp_holds_zero && xrp_liquid_plus_one == 0 {
        TER::TecInsufReserveLine
    } else {
        TER::TesSuccess
    }
}

/// `AMMDeposit` transactor (`tt = 36`) — supports all 6 XLS-30 deposit modes.
#[derive(Debug, Clone, Copy, Default)]
pub struct AMMDeposit;

impl Transactor for AMMDeposit {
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
        TF_AMM_DEPOSIT_MASK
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

        let sub_tx = ctx.tx.flags() & TF_DEPOSIT_SUB_TX;
        if sub_tx.count_ones() != 1 {
            return TER::TemMalformed;
        }

        let amount = ctx.tx.get_amount(&sf::AMOUNT);
        let amount2 = ctx.tx.get_amount(&sf::AMOUNT2);
        let lp_out = ctx.tx.get_amount(&sf::LP_TOKEN_OUT);
        let eprice = ctx.tx.get_amount(&sf::E_PRICE);
        let tfee = ctx.tx.get_u16(&sf::TRADING_FEE);

        if tfee.is_some() && sub_tx != TF_TWO_ASSET_IF_EMPTY {
            return TER::TemMalformed;
        }
        if let Some(f) = tfee {
            if f > TRADING_FEE_MAX {
                return TER::TemBadFee;
            }
        }

        let pair = Some((&asset1, &asset2));
        if let Some(a) = amount {
            if invalid_amm_amount(&a, sub_tx == TF_LIMIT_LP_TOKEN)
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
        if let Some(lp) = lp_out {
            if invalid_amm_amount(&lp, false) {
                return TER::TemBadAmmTokens;
            }
            let expected_cur = lp_token_currency(&asset1, &asset2);
            if lp.currency() != Some(expected_cur) {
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
                // If included, both Amount and Amount2 are minimum deposit bounds (`AMMDeposit.cpp`).
                if lp_out.is_none() || eprice.is_some() || amount.is_some() != amount2.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_SINGLE_ASSET => {
                // Optional LPTokenOut is minimum LP tokens to receive.
                if amount.is_none() || amount2.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_TWO_ASSET => {
                // Optional LPTokenOut is minimum LP tokens to receive.
                if amount.is_none() || amount2.is_none() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_ONE_ASSET_LP_TOKEN => {
                if amount.is_none() || lp_out.is_none() || amount2.is_some() || eprice.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_LIMIT_LP_TOKEN => {
                if amount.is_none() || eprice.is_none() || amount2.is_some() || lp_out.is_some() {
                    return TER::TemMalformed;
                }
            }
            TF_TWO_ASSET_IF_EMPTY => {
                if amount.is_none() || amount2.is_none() || lp_out.is_some() || eprice.is_some() {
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
        let Some(lpt_bal) = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE) else {
            return TER::TecInternal;
        };

        let sub_tx = ctx.tx.flags() & TF_DEPOSIT_SUB_TX;
        if sub_tx == TF_TWO_ASSET_IF_EMPTY {
            if !lpt_bal.is_zero() {
                return TER::TecAmmNotEmpty;
            }
        } else if lpt_bal.is_zero() {
            return TER::TecAmmEmpty;
        }

        if let Some(lp) = ctx.tx.get_amount(&sf::LP_TOKEN_OUT) {
            if issue_issuer(&lp.issue()) != Some(amm_acct) {
                return TER::TemBadAmmTokens;
            }
        }
        if let Some(ep) = ctx.tx.get_amount(&sf::E_PRICE) {
            if let Some(amt) = ctx.tx.get_amount(&sf::AMOUNT) {
                if ep.issue() != amt.issue() {
                    return TER::TemBadAmount;
                }
            }
        }

        // Check auth & freeze on deposited assets. With `featureAMMClawback` or
        // `fixCleanup3_3_0`, `AMMDeposit` is disallowed if either pool asset is
        // frozen or unauthorized, even for single-asset deposits (`AMMDeposit.cpp`).
        let deposited_assets: Vec<Issue> = match sub_tx {
            TF_LP_TOKEN | TF_TWO_ASSET | TF_TWO_ASSET_IF_EMPTY => vec![asset1, asset2],
            _ => {
                if let Some(amt) = ctx.tx.get_amount(&sf::AMOUNT) {
                    vec![amt.issue()]
                } else {
                    vec![asset1, asset2]
                }
            }
        };
        let assets_to_check: Vec<Issue> = if ctx.view.rules().enabled(&feature_ids::AMM_CLAWBACK)
            || ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_3_0)
        {
            vec![asset1, asset2]
        } else {
            deposited_assets.clone()
        };
        for iss in &assets_to_check {
            let is_deposited = deposited_assets.contains(iss);
            match check_asset_auth_for_deposit(ctx.view, iss, &account, &amm_acct, is_deposited) {
                Ok(TER::TesSuccess) => {}
                Ok(err) => return err,
                Err(_) => return TER::TefInternal,
            }
            match check_freeze_for_deposit(ctx.view, iss, &account, Some(&amm_acct)) {
                Ok(TER::TesSuccess) => {}
                Ok(err) => return err,
                Err(_) => return TER::TefInternal,
            }
        }

        // Check LP token trustline freeze
        let lp_cur = lp_token_currency(&asset1, &asset2);
        match is_frozen(ctx.view, &account, &lp_cur, &amm_acct) {
            Ok(true) => return TER::TecFrozen,
            Ok(false) => {}
            Err(_) => return TER::TefInternal,
        }

        // Check depositor balance for explicit deposit amounts (`AMMDeposit.cpp::preclaim`).
        // Under `tfLPToken`, `Amount`/`Amount2` are minimum bounds rather than exact deposits.
        if (ctx.tx.flags() & TF_LP_TOKEN) == 0 {
            let check_balance = |deposit: &STAmount| -> TER {
                match deposit.issue() {
                    Issue::Xrp => {
                        let has_lp_line = matches!(
                            ctx.view
                                .read(&Keylet::ripple_state(&account, &amm_acct, &lp_cur)),
                            Ok(Some(_))
                        );
                        let extra_owners = i32::from(!has_lp_line);
                        let Ok(liq) = xrp_liquid(ctx.view, &account, extra_owners) else {
                            return TER::TefInternal;
                        };
                        if liq >= deposit.mantissa() {
                            TER::TesSuccess
                        } else if has_lp_line {
                            TER::TecUnfundedAmm
                        } else {
                            TER::TecInsufReserveLine
                        }
                    }
                    issue => {
                        if issue_issuer(&issue) == Some(account) {
                            return TER::TesSuccess;
                        }
                        let Ok(funds) = amm_pool_holds(ctx.view, &account, &issue) else {
                            return TER::TefInternal;
                        };
                        if funds >= *deposit {
                            TER::TesSuccess
                        } else {
                            TER::TecUnfundedAmm
                        }
                    }
                }
            };
            if let Some(amt) = ctx.tx.get_amount(&sf::AMOUNT) {
                let ter = check_balance(&amt);
                if ter != TER::TesSuccess {
                    return ter;
                }
            }
            if let Some(amt2) = ctx.tx.get_amount(&sf::AMOUNT2) {
                let ter = check_balance(&amt2);
                if ter != TER::TesSuccess {
                    return ter;
                }
            }
        }

        // Check the reserve for LPToken trustline if not currently an LP
        // (`AMMDeposit.cpp::preclaim`). Even if a zero-balance LP trustline
        // already exists, rippled requires positive liquid XRP for +1 owner
        // reserve whenever `ammLPHolds == 0` (e.g. IOU-only or `tfLPToken`
        // deposits).
        let Ok(lp_holds) = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &account, false)
        else {
            return TER::TefInternal;
        };
        if lp_holds.is_zero() {
            let Ok(xrp_bal) = xrp_liquid(ctx.view, &account, 1) else {
                return TER::TefInternal;
            };
            let reserve_ter = amm_deposit_zero_holds_reserve_check(true, xrp_bal);
            if !reserve_ter.is_tes_success() {
                return reserve_ter;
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

        let (bal1, bal2, lpt_bal) = amm_holds(
            ctx.view,
            &amm_sle,
            &asset1,
            &asset2,
            FreezeHandling::IgnoreFreeze,
        )?;
        let tfee = get_trading_fee(ctx.view, &amm_sle, &account);
        let sub_tx = ctx.tx.flags() & TF_DEPOSIT_SUB_TX;
        let rules = ctx.view.rules().clone();

        let (dep1, dep2, lp_minted, is_empty_reinit) = match sub_tx {
            TF_TWO_ASSET_IF_EMPTY => {
                if !lpt_bal.is_zero() {
                    return Ok(TER::TecAmmNotEmpty);
                }
                let amt1 = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let amt2 = ctx
                    .tx
                    .get_amount(&sf::AMOUNT2)
                    .ok_or(TxEngineError::MissingField("Amount2"))?;
                let lp_issue = lp_token_issue(&asset1, &asset2, amm_acct);
                let tokens = amm_lp_tokens(&amt1, &amt2, lp_issue, &rules)?;
                if tokens.is_zero() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                let new_fee = ctx.tx.get_u16(&sf::TRADING_FEE).unwrap_or(0);
                set_amm_trading_fee(&mut amm_sle, new_fee)?;
                initialize_fee_auction_vote(ctx.view, &mut amm_sle, &account, lp_issue, new_fee)?;
                (amt1, Some(amt2), tokens, true)
            }
            TF_LP_TOKEN => {
                let lp_out = ctx
                    .tx
                    .get_amount(&sf::LP_TOKEN_OUT)
                    .ok_or(TxEngineError::MissingField("LPTokenOut"))?;
                let tokens_adj = if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                    adjust_lp_tokens(&lpt_bal, &lp_out, IsDeposit::Yes)?
                } else {
                    lp_out
                };
                if tokens_adj.is_zero() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                let frac_st = tokens_adj.div(&lpt_bal, Some(lpt_bal.issue()))?;
                let frac = Number::from_amount(&frac_st);
                let a1 = get_rounded_asset(&rules, &bal1, frac, IsDeposit::Yes)?;
                let a2 = get_rounded_asset(&rules, &bal2, frac, IsDeposit::Yes)?;
                let (a1, a2, tok) = adjust_amounts_by_lp_tokens(
                    &a1,
                    &a2,
                    &lpt_bal,
                    &tokens_adj,
                    IsDeposit::Yes,
                    &rules,
                )?;
                if tok.is_zero() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                if let (Some(m1), Some(m2)) = (
                    ctx.tx.get_amount(&sf::AMOUNT),
                    ctx.tx.get_amount(&sf::AMOUNT2),
                ) {
                    let (min1, min2) = if m1.issue() == a1.issue() {
                        (m1, m2)
                    } else {
                        (m2, m1)
                    };
                    if a1 < min1 || a2 < min2 {
                        return Ok(TER::TecAmmFailed);
                    }
                }
                (a1, Some(a2), tok, false)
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
                let lp_min = ctx.tx.get_amount(&sf::LP_TOKEN_OUT);
                let (b1, b2) = if amt1.issue() == bal1.issue() {
                    (bal1, bal2)
                } else {
                    (bal2, bal1)
                };
                // Try matching on amt1 first
                let mut frac = Number::from_amount(&amt1) / Number::from_amount(&b1);
                let mut tok = get_rounded_lp_tokens(&rules, &lpt_bal, frac, IsDeposit::Yes)?;
                if tok.is_zero() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                frac = adjust_frac_by_tokens(&rules, &lpt_bal, &tok, frac);
                let a2_calc = get_rounded_asset(&rules, &b2, frac, IsDeposit::Yes)?;
                let (d1, d2, tok_f) = if a2_calc <= amt2 {
                    adjust_amounts_by_lp_tokens(
                        &amt1,
                        &a2_calc,
                        &lpt_bal,
                        &tok,
                        IsDeposit::Yes,
                        &rules,
                    )?
                } else {
                    // Match on amt2
                    let mut frac2 = Number::from_amount(&amt2) / Number::from_amount(&b2);
                    tok = get_rounded_lp_tokens(&rules, &lpt_bal, frac2, IsDeposit::Yes)?;
                    if tok.is_zero() {
                        return Ok(TER::TecAmmInvalidTokens);
                    }
                    frac2 = adjust_frac_by_tokens(&rules, &lpt_bal, &tok, frac2);
                    let a1_calc = get_rounded_asset(&rules, &b1, frac2, IsDeposit::Yes)?;
                    if a1_calc > amt1 {
                        return Ok(TER::TecAmmFailed);
                    }
                    adjust_amounts_by_lp_tokens(
                        &a1_calc,
                        &amt2,
                        &lpt_bal,
                        &tok,
                        IsDeposit::Yes,
                        &rules,
                    )?
                };
                if tok_f.is_zero() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                if lp_min.is_some_and(|min| tok_f < min) {
                    return Ok(TER::TecAmmFailed);
                }
                (d1, Some(d2), tok_f, false)
            }
            TF_SINGLE_ASSET => {
                let amt = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let lp_min = ctx.tx.get_amount(&sf::LP_TOKEN_OUT);
                let bal = if amt.issue() == bal1.issue() {
                    bal1
                } else {
                    bal2
                };
                let raw_tokens = lp_tokens_out(&bal, &amt, &lpt_bal, tfee, &rules)?;
                let tokens = if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                    crate::tx::amm_math::adjust_lp_tokens(&lpt_bal, &raw_tokens, IsDeposit::Yes)?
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
                    adjust_asset_in_by_tokens(&rules, &bal, &amt, &lpt_bal, &tokens, tfee)?;
                let (amt_adj, tokens_adj) = adjust_single_amount_by_lp_tokens(
                    &bal,
                    &amt_adj,
                    &lpt_bal,
                    &tokens_adj,
                    tfee,
                    IsDeposit::Yes,
                    &rules,
                )?;
                if tokens_adj.is_zero() || tokens_adj.is_negative() {
                    return Ok(TER::TecAmmInvalidTokens);
                }
                if lp_min.is_some_and(|min| tokens_adj < min) {
                    return Ok(TER::TecAmmFailed);
                }
                (amt_adj, None, tokens_adj, false)
            }
            TF_ONE_ASSET_LP_TOKEN => {
                let amt = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let lp_out = ctx
                    .tx
                    .get_amount(&sf::LP_TOKEN_OUT)
                    .ok_or(TxEngineError::MissingField("LPTokenOut"))?;
                let bal = if amt.issue() == bal1.issue() {
                    bal1
                } else {
                    bal2
                };
                if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                    // Match `AMMDeposit::singleDepositTokens` (`AMMDeposit.cpp:920-926`):
                    // adjust `lp_out` via `adjustLPTokensOut` first under `fixAMMv1_3`.
                    let tokens_adj = adjust_lp_tokens(&lpt_bal, &lp_out, IsDeposit::Yes)?;
                    if tokens_adj.is_zero() {
                        return Ok(TER::TecAmmInvalidTokens);
                    }
                    let dep_amt = amm_asset_in(&bal, &lpt_bal, &tokens_adj, tfee, &rules)?;
                    if dep_amt > amt {
                        return Ok(TER::TecAmmFailed);
                    }
                    (dep_amt, None, tokens_adj, false)
                } else {
                    let dep_amt = amm_asset_in(&bal, &lpt_bal, &lp_out, tfee, &rules)?;
                    if dep_amt > amt {
                        return Ok(TER::TecAmmFailed);
                    }
                    let (amt_adj, tokens_adj) = adjust_single_amount_by_lp_tokens(
                        &bal,
                        &dep_amt,
                        &lpt_bal,
                        &lp_out,
                        tfee,
                        IsDeposit::Yes,
                        &rules,
                    )?;
                    if tokens_adj.is_zero() || tokens_adj.is_negative() {
                        return Ok(TER::TecAmmInvalidTokens);
                    }
                    (amt_adj, None, tokens_adj, false)
                }
            }
            TF_LIMIT_LP_TOKEN => {
                let amt = ctx
                    .tx
                    .get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?;
                let ep_max = ctx
                    .tx
                    .get_amount(&sf::E_PRICE)
                    .ok_or(TxEngineError::MissingField("EPrice"))?;
                let bal = if amt.issue() == bal1.issue() {
                    bal1
                } else {
                    bal2
                };
                if !amt.is_zero() {
                    let raw_tokens = lp_tokens_out(&bal, &amt, &lpt_bal, tfee, &rules)?;
                    let tokens = if rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                        crate::tx::amm_math::adjust_lp_tokens(
                            &lpt_bal,
                            &raw_tokens,
                            IsDeposit::Yes,
                        )?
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
                        adjust_asset_in_by_tokens(&rules, &bal, &amt, &lpt_bal, &tokens, tfee)?;
                    if tokens_adj.is_zero() || tokens_adj.is_negative() {
                        return Ok(TER::TecAmmInvalidTokens);
                    }
                    let ep = Number::from_amount(&amt_adj) / Number::from_amount(&tokens_adj);
                    if ep <= Number::from_amount(&ep_max) {
                        let (amt_adj, tokens_adj) = adjust_single_amount_by_lp_tokens(
                            &bal,
                            &amt_adj,
                            &lpt_bal,
                            &tokens_adj,
                            tfee,
                            IsDeposit::Yes,
                            &rules,
                        )?;
                        if tokens_adj.is_zero() || tokens_adj.is_negative() {
                            return Ok(TER::TecAmmInvalidTokens);
                        }
                        (amt_adj, None, tokens_adj, false)
                    } else {
                        // Solve quadratic for max deposit satisfying assetIn / lpTokensOut <= ePrice
                        let (a, t) =
                            match solve_deposit_eprice(&bal, &lpt_bal, &ep_max, tfee, &rules)? {
                                Ok(pair) => pair,
                                Err(ter) => return Ok(ter),
                            };
                        if a > amt {
                            return Ok(TER::TecAmmFailed);
                        }
                        (a, None, t, false)
                    }
                } else {
                    let (a, t) = match solve_deposit_eprice(&bal, &lpt_bal, &ep_max, tfee, &rules)?
                    {
                        Ok(pair) => pair,
                        Err(ter) => return Ok(ter),
                    };
                    (a, None, t, false)
                }
            }
            _ => return Ok(TER::TemMalformed),
        };

        // Check depositor funds for dep1 and dep2 (matches `AMMDeposit::deposit` `checkBalance`:
        // rejects zero/negative post-adjustment deposit amounts with `temBAD_AMOUNT`, and checks
        // `xrpLiquid(view, account, !has_lp_line) >= dep` returning `tecUNFUNDED_AMM` if short).
        let lp_cur = lp_token_currency(&asset1, &asset2);
        let has_lp_line = ctx
            .view
            .read(&Keylet::ripple_state(&account, &amm_acct, &lp_cur))?
            .is_some();
        let extra_owners = i32::from(!has_lp_line);
        for amt_dep in [Some(dep1), dep2].into_iter().flatten() {
            if amt_dep.is_zero() || amt_dep.is_negative() {
                return Ok(TER::TemBadAmount);
            }
            let funds = match amt_dep.issue() {
                Issue::Xrp => {
                    let liq = xrp_liquid_apply(ctx.view, &account, extra_owners)?;
                    STAmount::xrp(liq)?
                }
                Issue::Mpt { mpt_id } => account_holds_mpt(
                    ctx.view,
                    &account,
                    &mpt_id,
                    FreezeHandling::ZeroIfFrozen,
                    true,
                    SpendableHandling::FullBalance,
                )?,
                Issue::Iou { .. } => {
                    account_funds(ctx.view, &account, &amt_dep, FreezeHandling::ZeroIfFrozen)?
                }
            };
            if funds < amt_dep {
                return Ok(TER::TecUnfundedAmm);
            }
        }

        // Transfer assets depositor -> AMM (waive transfer fee)
        let r1 = account_send(
            ctx.view,
            &account,
            &amm_acct,
            &dep1,
            &amm_acct,
            WaiveFee::Yes,
        )?;
        if r1 != TER::TesSuccess {
            return Ok(r1);
        }
        if let Some(d2) = dep2 {
            let r2 = account_send(ctx.view, &account, &amm_acct, &d2, &amm_acct, WaiveFee::Yes)?;
            if r2 != TER::TesSuccess {
                return Ok(r2);
            }
        }

        // Issue LP tokens AMM -> depositor
        let r_lp = account_send(
            ctx.view,
            &amm_acct,
            &account,
            &lp_minted,
            &amm_acct,
            WaiveFee::Yes,
        )?;
        if r_lp != TER::TesSuccess {
            return Ok(r_lp);
        }

        let new_lpt = lpt_bal.add(&lp_minted)?;
        amm_sle.set_amount(sf::LP_TOKEN_BALANCE, new_lpt)?;
        ctx.view.update(amm_kl.key, amm_sle)?;

        if !is_empty_reinit
            && rules.enabled(&feature_ids::FIX_CLEANUP3_3_0)
            && rules.enabled(&feature_ids::FIX_AM_MV1_3)
        {
            let nb1 = amm_pool_holds(ctx.view, &amm_acct, &asset1)?;
            let nb2 = amm_pool_holds(ctx.view, &amm_acct, &asset2)?;
            let pcheck = check_amm_precision_loss(&nb1, &nb2, &new_lpt);
            if pcheck != TER::TesSuccess {
                return Ok(pcheck);
            }
        }

        Ok(TER::TesSuccess)
    }
}

fn solve_deposit_eprice(
    bal: &STAmount,
    lpt_bal: &STAmount,
    ep_max: &STAmount,
    tfee: u16,
    rules: &Rules,
) -> Result<Result<(STAmount, STAmount), TER>, TxEngineError> {
    let f1 = fee_mult(tfee);
    let f2 = fee_mult_half(tfee) / f1;
    let b_num = Number::from_amount(bal);
    let lpt_num = Number::from_amount(lpt_bal);
    let ep_num = Number::from_amount(ep_max);
    let c = f1 * b_num / (ep_num * lpt_num);
    let d = f1 + c * f2 - c;
    let a1 = c * c;
    let b1 = c * c * f2 * f2 + Number::TWO * c - d * d;
    let c1 = Number::TWO * c * f2 * f2 + Number::ONE - Number::TWO * d * f2;
    let amt_dep = get_rounded_asset_cb(
        rules,
        || Ok(f1 * b_num * solve_quadratic_eq(a1, b1, c1, RoundingMode::ToNearest)?),
        bal,
        |rm| {
            let q = solve_quadratic_eq(a1, b1, c1, RoundingMode::ToNearest)?;
            let frac = f1 * q;
            b_num.mul_round(frac, rm)
        },
        IsDeposit::Yes,
    )?;
    if amt_dep.is_zero() || amt_dep.is_negative() {
        return Ok(Err(TER::TecAmmFailed));
    }
    let dep_num = Number::from_amount(&amt_dep);
    let tokens = get_rounded_lp_tokens_cb(
        rules,
        || Ok(dep_num / ep_num),
        lpt_bal,
        |rm| dep_num.div_round(ep_num, rm),
        IsDeposit::Yes,
    )?;
    let (tokens_adj, amt_adj) =
        adjust_asset_in_by_tokens(rules, bal, &amt_dep, lpt_bal, &tokens, tfee)?;
    if rules.enabled(&feature_ids::FIX_AM_MV1_3) && tokens_adj.is_zero() {
        return Ok(Err(TER::TecAmmInvalidTokens));
    }
    let (amt_adj, tokens_adj) = adjust_single_amount_by_lp_tokens(
        bal,
        &amt_adj,
        lpt_bal,
        &tokens_adj,
        tfee,
        IsDeposit::Yes,
        rules,
    )?;
    if tokens_adj.is_zero() || tokens_adj.is_negative() {
        return Ok(Err(TER::TecAmmInvalidTokens));
    }
    Ok(Ok((amt_adj, tokens_adj)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::amm_math::{MantissaScale, NumberScaleGuard};
    use xrpl_codec::Currency;

    #[test]
    fn single_asset_deposit_pre_ammv1_3_adjusts_lp_tokens_downward() {
        // Reproduces diff-fuzz-rippled#13/tx000/AMMDeposit/30F0F5C1E22B:
        // Pre-fixAMMv1_3 (`MantissaScale::Small`), `AMMDeposit::deposit` calls
        // `adjustAmountsByLPTokens(..., IsDeposit::Yes)` which calls
        // `adjustLPTokens(..., IsDeposit::Yes)` with Downward rounding,
        // preventing a 3-ULP LP token over-mint on the depositor trustline.
        let _guard = NumberScaleGuard::set_scale(MantissaScale::Small);
        let rules = Rules::from_ids([feature_ids::AMM, feature_ids::FIX_UNIVERSAL_NUMBER]);
        let amm_acct = AccountId::from_bytes([0x4Au8; 20]);
        let lpt_cur = Currency::from_bytes([0x03u8; 20]);
        let bal = STAmount::xrp(72_000_000).unwrap();
        let amt = STAmount::xrp(5_000_000).unwrap();
        let lpt_bal = STAmount::iou(7_273_098_320_775_917, -11, lpt_cur, amm_acct).unwrap();
        let tfee = 500;

        let raw_tokens = lp_tokens_out(&bal, &amt, &lpt_bal, tfee, &rules).unwrap();
        assert_eq!(raw_tokens.mantissa(), 2_476_774_461_631_983);
        assert_eq!(raw_tokens.exponent(), -12);

        let (amt_adj, tokens_adj) = adjust_single_amount_by_lp_tokens(
            &bal,
            &amt,
            &lpt_bal,
            &raw_tokens,
            tfee,
            IsDeposit::Yes,
            &rules,
        )
        .unwrap();

        assert_eq!(amt_adj, amt);
        assert_eq!(tokens_adj.mantissa(), 2_476_774_461_631_980);
        assert_eq!(tokens_adj.exponent(), -12);

        // With fixAMMv1_3 enabled, adjust_single_amount_by_lp_tokens is a no-op.
        let rules_v13 = Rules::from_ids([
            feature_ids::AMM,
            feature_ids::FIX_UNIVERSAL_NUMBER,
            feature_ids::FIX_AM_MV1_3,
        ]);
        let (amt_v13, tok_v13) = adjust_single_amount_by_lp_tokens(
            &bal,
            &amt,
            &lpt_bal,
            &raw_tokens,
            tfee,
            IsDeposit::Yes,
            &rules_v13,
        )
        .unwrap();
        assert_eq!(amt_v13, amt);
        assert_eq!(tok_v13, raw_tokens);
    }

    #[test]
    fn solve_deposit_eprice_uses_deposit_div_eprice_matching_xrpld() {
        // HIGH #10: `AMMDeposit::singleDepositEPrice` computes LP tokens as
        // `getRoundedLPTokens(..., amountDeposit / ePrice, IsDeposit::Yes)` rather than
        // `lp_tokens_out(bal, &amt_dep, ...)`, matching `xrpld 3.5.0` exact ULP rounding.
        let rules = super::super::test_helpers::amm_rules();
        let amm_acct = AccountId::from_bytes([0x5Bu8; 20]);
        let gw_acct = AccountId::from_bytes([0x6Cu8; 20]);
        let usd = Currency::from_iso("USD").unwrap();
        let lpt_cur = Currency::from_bytes([0x03u8; 20]);

        let bal = STAmount::iou(1_000, 0, usd, gw_acct).unwrap();
        let lpt_bal = STAmount::iou(1_000, 0, lpt_cur, amm_acct).unwrap();
        let ep_max = STAmount::iou(2_100_000_000_000_000, -15, usd, gw_acct).unwrap(); // 2.1 USD/LP
        let tfee = 500;

        let (dep_actual, tok_actual) = solve_deposit_eprice(&bal, &lpt_bal, &ep_max, tfee, &rules)
            .unwrap()
            .unwrap();

        // Compute the exact xrpld `deposit / ePrice` LP token count with Downward rounding
        // and verify `solve_deposit_eprice` matches it.
        let dep_num = Number::from_amount(&dep_actual);
        let ep_num = Number::from_amount(&ep_max);
        let expected_tok = get_rounded_lp_tokens_cb(
            &rules,
            || Ok(dep_num / ep_num),
            &lpt_bal,
            |rm| dep_num.div_round(ep_num, rm),
            IsDeposit::Yes,
        )
        .unwrap();
        let (expected_tok_adj, expected_dep_adj) =
            adjust_asset_in_by_tokens(&rules, &bal, &dep_actual, &lpt_bal, &expected_tok, tfee)
                .unwrap();
        assert_eq!(dep_actual, expected_dep_adj);
        assert_eq!(tok_actual, expected_tok_adj);

        // Effective price of the resulting deposit must respect `ep_max`.
        let realized_ep = Number::from_amount(&dep_actual) / Number::from_amount(&tok_actual);
        assert!(realized_ep <= ep_num);
    }

    #[test]
    fn amm_deposit_short_on_reserve_in_apply_returns_tec_unfunded_amm() {
        // MEDIUM #12: When a depositor passes `preclaim` (e.g. `tfLPToken` with positive
        // `xrpLiquid(1)`), but in `do_apply` does not have enough XRP to cover both the
        // computed XRP deposit and the +1 reserve for a new LP trust line, `xrpld 3.5.0`
        // returns `tecUNFUNDED_AMM` (not `tecINSUF_RESERVE_LINE`).
        use super::super::test_helpers::*;
        use crate::flags::TF_FULLY_CANONICAL_SIG;
        use xrpl_codec::TransactionType;

        let gw = acct(111);
        let alice = acct(112);
        let bob = acct(113);
        let usd = Currency::from_iso("USD").unwrap();
        let (mut view, usd_issue, lp_cur, amm_acct) =
            setup_xrp_usd_amm(&gw, &alice, &[(&bob, 1_000 * XRP)], 100 * XRP, 1_000, 0);
        trust_and_fund(&mut view, &bob, &gw, usd, 10_000, 1_000);

        // Set Bob's XRP balance so `xrp_liquid(1) == 1 XRP` (passes `preclaim`),
        // `xrp_liquid(0) == 1 XRP + inc_reserve`, and deposit needs 2 XRP.
        let bob_sle = read_account(&view, &bob.id).unwrap().unwrap();
        let owner_count = bob_sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0);
        let reserve_plus_one = view.fees().account_reserve(owner_count + 1, 1);
        let mut bob_updated = bob_sle;
        bob_updated
            .set_amount(sf::BALANCE, STAmount::xrp(reserve_plus_one + XRP).unwrap())
            .unwrap();
        view.raw_replace(Keylet::account(&bob.id).key, &bob_updated)
            .unwrap();

        // Request 2% of pool LP tokens -> requires ~2 XRP (> 1 XRP liquid after +1 reserve,
        // but < 1 XRP + 2 XRP reserve increment so `xrp_liquid(0) >= 2 XRP`).
        let amm_sle = view
            .read(&Keylet::amm(&Issue::Xrp, &usd_issue))
            .unwrap()
            .unwrap();
        let lpt_bal = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE).unwrap();
        let req_lp = (Number::from_amount(&lpt_bal) / Number::from_u64(50))
            .to_stamount(
                Issue::Iou {
                    currency: lp_cur,
                    issuer: amm_acct,
                },
                RoundingMode::ToNearest,
            )
            .unwrap();

        let mut dep = base_tx(
            TransactionType::AMMDeposit,
            bob.id,
            next_seq(&view, &bob.id),
            10,
        );
        dep.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
            .unwrap();
        dep.set_issue(sf::ASSET, Issue::Xrp).unwrap();
        dep.set_issue(sf::ASSET2, usd_issue).unwrap();
        dep.set_amount(sf::LP_TOKEN_OUT, req_lp).unwrap();

        assert_eq!(sign_and_apply(&mut view, dep, &bob), TER::TecUnfundedAmm);
    }
}
