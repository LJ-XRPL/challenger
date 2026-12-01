use super::*;

// ---------------------------------------------------------------------------
// 4. AMMVote (TransactionType = 38)
// ---------------------------------------------------------------------------

/// `AMMVote` transactor (`tt = 38`) — manages up to 8 weighted LP fee votes.
#[derive(Debug, Clone, Copy, Default)]
pub struct AMMVote;

impl Transactor for AMMVote {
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
        let err = invalid_amm_asset_pair(&asset1, &asset2, None);
        if err != TER::TesSuccess {
            return err;
        }
        let Some(tfee) = ctx.tx.get_u16(&sf::TRADING_FEE) else {
            return TER::TemBadFee;
        };
        if tfee > TRADING_FEE_MAX {
            return TER::TemBadFee;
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
        let Ok(Some(amm_sle)) = ctx.view.read(&Keylet::amm(&asset1, &asset2)) else {
            return TER::TerNoAmm;
        };
        let Some(amm_acct) = amm_sle.get_account(&sf::ACCOUNT) else {
            return TER::TecInternal;
        };
        let Some(lpt_bal) = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE) else {
            return TER::TecInternal;
        };
        if lpt_bal.is_zero() {
            return TER::TecAmmEmpty;
        }
        let Ok(lp_holds) = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &account, false)
        else {
            return TER::TefInternal;
        };
        if lp_holds.is_zero() {
            return TER::TecAmmInvalidTokens;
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
        let fee_val = ctx
            .tx
            .get_u16(&sf::TRADING_FEE)
            .ok_or(TxEngineError::MissingField("TradingFee"))?;

        let amm_kl = Keylet::amm(&asset1, &asset2);
        let mut amm_sle = ctx
            .view
            .peek(&amm_kl)?
            .ok_or(TxEngineError::MissingField("AMM"))?;
        let amm_acct = amm_sle
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let lpt_bal = amm_sle
            .get_amount(&sf::LP_TOKEN_BALANCE)
            .ok_or(TxEngineError::MissingField("LPTokenBalance"))?;
        let lp_holds = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &account, false)?;
        if lp_holds.is_zero() {
            return Ok(TER::TecAmmInvalidTokens);
        }

        let my_weight_num = (Number::from_amount(&lp_holds)
            * Number::from_u64(u64::from(VOTE_WEIGHT_TOTAL)))
            / Number::from_amount(&lpt_bal);
        let my_weight = u32::try_from(my_weight_num.to_int128(RoundingMode::ToNearest)?.max(0))
            .unwrap_or(VOTE_WEIGHT_TOTAL)
            .min(VOTE_WEIGHT_TOTAL);

        // Rebuild vote slots, pruning holders with 0 LP tokens and updating weights
        let existing = amm_sle
            .get_array(&sf::VOTE_SLOTS)
            .cloned()
            .unwrap_or_default();
        let mut active: Vec<(AccountId, u16, u32, STAmount)> = Vec::with_capacity(MAX_VOTE_SLOTS);
        let mut found_self = false;
        for (_, entry) in existing.iter() {
            let Some(voter) = entry.get_account(&sf::ACCOUNT) else {
                continue;
            };
            let v_fee = entry.get_u16(&sf::TRADING_FEE).unwrap_or(0);
            if voter == account {
                found_self = true;
                active.push((voter, fee_val, my_weight, lp_holds));
                continue;
            }
            let holds = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &voter, false)?;
            if holds.is_zero() {
                continue;
            }
            let w_num = (Number::from_amount(&holds)
                * Number::from_u64(u64::from(VOTE_WEIGHT_TOTAL)))
                / Number::from_amount(&lpt_bal);
            let w = u32::try_from(w_num.to_int128(RoundingMode::ToNearest)?.max(0))
                .unwrap_or(VOTE_WEIGHT_TOTAL)
                .min(VOTE_WEIGHT_TOTAL);
            active.push((voter, v_fee, w, holds));
        }

        if !found_self {
            if active.len() < MAX_VOTE_SLOTS {
                active.push((account, fee_val, my_weight, lp_holds));
            } else if let Some((min_idx, &(_, min_fee, _, min_holds))) =
                active.iter().enumerate().min_by(|(_, a), (_, b)| {
                    a.3.partial_cmp(&b.3)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| (a.1, a.0).cmp(&(b.1, b.0)))
                })
            {
                if lp_holds > min_holds || (lp_holds == min_holds && fee_val > min_fee) {
                    active[min_idx] = (account, fee_val, my_weight, lp_holds);
                }
            }
        }

        // Compute weighted average TradingFee = round_to_nearest(sum(fee_i * lp_holds_i) / sum(lp_holds_i))
        let mut num_sum = Number::ZERO;
        let mut den_sum = Number::ZERO;
        let mut new_slots = STArray::new();
        for (voter, v_fee, v_weight, v_holds) in active {
            let lp_n = Number::from_amount(&v_holds);
            num_sum = num_sum + (Number::from_u16(v_fee) * lp_n);
            den_sum = den_sum + lp_n;
            let mut ve = STObject::new();
            ve.set_account(sf::ACCOUNT, voter)?;
            if v_fee != 0 {
                ve.set_u16(sf::TRADING_FEE, v_fee)?;
            }
            ve.set_u32(sf::VOTE_WEIGHT, v_weight)?;
            new_slots.push(sf::VOTE_ENTRY, ve)?;
        }
        amm_sle.set_array(sf::VOTE_SLOTS, new_slots)?;

        let new_trading_fee = if den_sum.is_zero() {
            0
        } else {
            (num_sum / den_sum)
                .to_int128(RoundingMode::ToNearest)?
                .clamp(0, i128::from(TRADING_FEE_MAX)) as u16
        };
        set_amm_trading_fee(&mut amm_sle, new_trading_fee)?;

        if let Some(mut slot) = amm_sle.get_object(&sf::AUCTION_SLOT).cloned() {
            let discounted = new_trading_fee / 10;
            if discounted > 0 {
                slot.set_u16(sf::DISCOUNTED_FEE, discounted)?;
            } else {
                let _ = slot.remove(&sf::DISCOUNTED_FEE);
            }
            amm_sle.set_object(sf::AUCTION_SLOT, slot)?;
        }

        ctx.view.update(amm_kl.key, amm_sle)?;
        Ok(TER::TesSuccess)
    }
}

// ---------------------------------------------------------------------------
// 5. AMMBid (TransactionType = 39)
// ---------------------------------------------------------------------------

/// `AMMBid` transactor (`tt = 39`) — 24h continuous auction for discounted trading fee.
#[derive(Debug, Clone, Copy, Default)]
pub struct AMMBid;

impl Transactor for AMMBid {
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
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemMalformed;
        };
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

        let bid_min = ctx.tx.get_amount(&sf::BID_MIN);
        let bid_max = ctx.tx.get_amount(&sf::BID_MAX);
        if let Some(bm) = bid_min {
            if invalid_amm_amount(&bm, false) {
                return TER::TemBadAmount;
            }
        }
        if let Some(bx) = bid_max {
            if invalid_amm_amount(&bx, false) {
                return TER::TemBadAmount;
            }
        }

        if let Some(auth) = ctx.tx.get_array(&sf::AUTH_ACCOUNTS) {
            if auth.len() > MAX_AUTH_ACCOUNTS {
                return TER::TemMalformed;
            }
            if ctx.rules.enabled(&feature_ids::FIX_AM_MV1_3) {
                let mut seen = BTreeSet::new();
                for (_, obj) in auth.iter() {
                    let Some(a) = obj.get_account(&sf::ACCOUNT) else {
                        return TER::TemMalformed;
                    };
                    if a == account || !seen.insert(a) {
                        return TER::TemMalformed;
                    }
                }
            }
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
        let Ok(Some(amm_sle)) = ctx.view.read(&Keylet::amm(&asset1, &asset2)) else {
            return TER::TerNoAmm;
        };
        let Some(amm_acct) = amm_sle.get_account(&sf::ACCOUNT) else {
            return TER::TecInternal;
        };
        let Some(lpt_bal) = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE) else {
            return TER::TecInternal;
        };
        if lpt_bal.is_zero() {
            return TER::TecAmmEmpty;
        }
        if let Some(auth) = ctx.tx.get_array(&sf::AUTH_ACCOUNTS) {
            for (_, obj) in auth.iter() {
                let Some(a) = obj.get_account(&sf::ACCOUNT) else {
                    return TER::TemMalformed;
                };
                match read_account(ctx.view, &a) {
                    Ok(Some(_)) => {}
                    Ok(None) => return TER::TerNoAccount,
                    Err(_) => return TER::TefInternal,
                }
            }
        }
        let Ok(lp_holds) = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &account, false)
        else {
            return TER::TefInternal;
        };
        if lp_holds.is_zero() {
            return TER::TecAmmInvalidTokens;
        }
        let lp_issue = lp_holds.issue();
        let bid_min = ctx.tx.get_amount(&sf::BID_MIN);
        if let Some(bm) = bid_min {
            if bm.issue() != lp_issue {
                return TER::TemBadAmmTokens;
            }
            if bm > lp_holds || bm >= lpt_bal {
                return TER::TecAmmInvalidTokens;
            }
        }
        let bid_max = ctx.tx.get_amount(&sf::BID_MAX);
        if let Some(bx) = bid_max {
            if bx.issue() != lp_issue {
                return TER::TemBadAmmTokens;
            }
            if bx > lp_holds || bx >= lpt_bal {
                return TER::TecAmmInvalidTokens;
            }
        }
        if let (Some(bm), Some(bx)) = (bid_min, bid_max) {
            if bm > bx {
                return TER::TecAmmInvalidTokens;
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
        let lpt_bal = amm_sle
            .get_amount(&sf::LP_TOKEN_BALANCE)
            .ok_or(TxEngineError::MissingField("LPTokenBalance"))?;
        let trading_fee = amm_sle.get_u16(&sf::TRADING_FEE).unwrap_or(0);
        let lp_holds = amm_lp_holds(ctx.view, &asset1, &asset2, &amm_acct, &account, false)?;

        let lp_issue = lp_token_issue(&asset1, &asset2, amm_acct);
        let mut auction_slot = amm_sle
            .get_object(&sf::AUCTION_SLOT)
            .cloned()
            .unwrap_or_default();
        let prev_exp = auction_slot.get_u32(&sf::EXPIRATION).unwrap_or(0);
        let prev_owner = auction_slot.get_account(&sf::ACCOUNT);
        let prev_price = auction_slot
            .get_amount(&sf::PRICE)
            .unwrap_or_else(|| STAmount::zero_for_issue(lp_issue));

        let parent_close_time = ctx.view.parent_close_time();
        let time_slot = amm_auction_time_slot(parent_close_time, prev_exp);
        let prev_owner_valid =
            prev_owner.is_some_and(|o| read_account(ctx.view, &o).ok().flatten().is_some());
        let active_slot = if prev_owner_valid {
            time_slot.filter(|&s| s < AUCTION_TIME_SLOTS - 1)
        } else {
            None
        };

        let effective_num = amm_auction_effective_bid_price(
            &lpt_bal,
            trading_fee,
            &prev_price,
            active_slot,
            ctx.view.rules(),
        )?;

        let bid_min_n = ctx
            .tx
            .get_amount(&sf::BID_MIN)
            .map(|a| Number::from_amount(&a));
        let bid_max_n = ctx
            .tx
            .get_amount(&sf::BID_MAX)
            .map(|a| Number::from_amount(&a));
        let pay_price_num = match (bid_min_n, bid_max_n) {
            (Some(bm), Some(bx)) => {
                if effective_num > bx {
                    return Ok(TER::TecAmmFailed);
                }
                if effective_num > bm {
                    effective_num
                } else {
                    bm
                }
            }
            (Some(bm), None) => {
                if effective_num > bm {
                    effective_num
                } else {
                    bm
                }
            }
            (None, Some(bx)) => {
                if effective_num > bx {
                    return Ok(TER::TecAmmFailed);
                }
                effective_num
            }
            (None, None) => effective_num,
        };
        if pay_price_num > Number::from_amount(&lp_holds) {
            return Ok(TER::TecAmmInvalidTokens);
        }
        let pay_price = pay_price_num.to_stamount(lp_issue, RoundingMode::ToNearest)?;

        // Compute refund to previous slot owner if still active (time_slot < 19)
        let (refund_owner, refund_num, r_amt) =
            if let (Some(slot), Some(owner)) = (active_slot, prev_owner) {
                let frac_used = Number::from_u64(u64::from(slot) + 1)
                    / Number::from_u64(u64::from(AUCTION_TIME_SLOTS));
                let frac_rem = Number::ONE - frac_used;
                let ref_n = frac_rem * Number::from_amount(&prev_price);
                if ref_n > pay_price_num {
                    return Ok(TER::TecInternal);
                }
                let r_st = ref_n.to_stamount(lp_issue, RoundingMode::ToNearest)?;
                (Some(owner), ref_n, r_st)
            } else {
                (None, Number::ZERO, STAmount::zero_for_issue(lp_issue))
            };

        let burn_num = pay_price_num - refund_num;
        let burn_amt = burn_num.to_stamount(lp_issue, RoundingMode::ToNearest)?;
        let burn_adj = adjust_lp_tokens(&lpt_bal, &burn_amt, IsDeposit::No)?;
        if burn_adj >= lpt_bal {
            return Ok(TER::TecAmmInvalidTokens);
        }

        // Send refund LP tokens to prior owner if applicable
        if let Some(owner) = refund_owner {
            if !r_amt.is_zero() && owner != account {
                let r_ref =
                    account_send(ctx.view, &account, &owner, &r_amt, &amm_acct, WaiveFee::Yes)?;
                if r_ref != TER::TesSuccess {
                    return Ok(r_ref);
                }
            }
        }

        // Burn remaining bid LP tokens
        if !burn_adj.is_zero() {
            let r_burn = account_send(
                ctx.view,
                &account,
                &amm_acct,
                &burn_adj,
                &amm_acct,
                WaiveFee::Yes,
            )?;
            if r_burn != TER::TesSuccess {
                return Ok(r_burn);
            }
            let new_lpt = lpt_bal.sub(&burn_adj)?;
            amm_sle.set_amount(sf::LP_TOKEN_BALANCE, new_lpt)?;
        }

        // Update AuctionSlot
        auction_slot.set_account(sf::ACCOUNT, account)?;
        auction_slot.set_u32(
            sf::EXPIRATION,
            parent_close_time.saturating_add(AUCTION_TOTAL_TIME_SECS),
        )?;
        auction_slot.set_amount(sf::PRICE, pay_price)?;
        let discounted = trading_fee / 10;
        if discounted > 0 {
            auction_slot.set_u16(sf::DISCOUNTED_FEE, discounted)?;
        } else {
            let _ = auction_slot.remove(&sf::DISCOUNTED_FEE);
        }
        if let Some(auth) = ctx.tx.get_array(&sf::AUTH_ACCOUNTS).cloned() {
            auction_slot.set_array(sf::AUTH_ACCOUNTS, auth)?;
        } else {
            let _ = auction_slot.remove(&sf::AUTH_ACCOUNTS);
        }
        amm_sle.set_object(sf::AUCTION_SLOT, auction_slot)?;
        ctx.view.update(amm_kl.key, amm_sle)?;

        Ok(TER::TesSuccess)
    }
}
