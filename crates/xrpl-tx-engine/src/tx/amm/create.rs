use super::*;

// ---------------------------------------------------------------------------
// 1. AMMCreate (TransactionType = 35)
// ---------------------------------------------------------------------------

/// `AMMCreate` transactor (`tt = 35`) — creates an AMM pool, pseudo-account, initial votes & auction slot.
#[derive(Debug, Clone, Copy, Default)]
pub struct AMMCreate;

impl Transactor for AMMCreate {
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
        let Some(amt1) = ctx.tx.get_amount(&sf::AMOUNT) else {
            return TER::TemBadAmount;
        };
        let Some(amt2) = ctx.tx.get_amount(&sf::AMOUNT2) else {
            return TER::TemBadAmount;
        };
        if invalid_amm_amount(&amt1, false) || invalid_amm_amount(&amt2, false) {
            return TER::TemBadAmount;
        }
        if amt1.issue() == amt2.issue() {
            return TER::TemBadAmmTokens;
        }
        let Some(tfee) = ctx.tx.get_u16(&sf::TRADING_FEE) else {
            return TER::TemBadFee;
        };
        if tfee > TRADING_FEE_MAX {
            return TER::TemBadFee;
        }
        TER::TesSuccess
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        ctx.view.fees().reserve_increment_drops
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TefInternal;
        };
        let Some(amt1) = ctx.tx.get_amount(&sf::AMOUNT) else {
            return TER::TemBadAmount;
        };
        let Some(amt2) = ctx.tx.get_amount(&sf::AMOUNT2) else {
            return TER::TemBadAmount;
        };
        let a1 = amt1.issue();
        let a2 = amt2.issue();

        let amm_kl = Keylet::amm(&a1, &a2);
        match ctx.view.read(&amm_kl) {
            Ok(Some(_)) => return TER::TecDuplicate,
            Ok(None) => {}
            Err(_) => return TER::TefInternal,
        }

        // Verify reserve for new LP trustline (+1 OwnerCount)
        let Ok(Some(acct_sle)) = read_account(ctx.view, &account) else {
            return TER::TerNoAccount;
        };
        let mut xrp_needed = 0u64;
        if let STAmount::Xrp { drops, .. } = amt1 {
            xrp_needed = xrp_needed.saturating_add(drops);
        }
        if let STAmount::Xrp { drops, .. } = amt2 {
            xrp_needed = xrp_needed.saturating_add(drops);
        }
        let Ok(liq_after_line) = xrp_liquid(ctx.view, &account, 1) else {
            return TER::TefInternal;
        };
        if liq_after_line == 0 && xrp_needed == 0 {
            let bal_drops = acct_sle
                .get_amount(&sf::BALANCE)
                .map_or(0u64, |a| a.mantissa());
            if bal_drops < account_reserve_read(ctx.view, &acct_sle, 1) {
                return TER::TecInsufReserveLine;
            }
        }
        if liq_after_line < xrp_needed {
            let Ok(liq_0) = xrp_liquid(ctx.view, &account, 0) else {
                return TER::TefInternal;
            };
            if liq_0 < xrp_needed {
                return TER::TecUnfundedAmm;
            }
            return TER::TecInsufReserveLine;
        }

        for (issue, amt) in [(&a1, &amt1), (&a2, &amt2)] {
            match issue {
                Issue::Xrp => {}
                Issue::Iou { currency, issuer } => {
                    let Ok(Some(iss_sle)) = read_account(ctx.view, issuer) else {
                        return TER::TerNoAccount;
                    };
                    if !iss_sle.is_flag(LSF_DEFAULT_RIPPLE) {
                        return TER::TerNoRipple;
                    }
                    if account != *issuer && iss_sle.is_flag(LSF_REQUIRE_AUTH) {
                        // AMM pseudo-account cannot be pre-authorized when RequireAuth is enabled on issuer
                        return TER::TecNoAuth;
                    }
                    match require_auth_asset(ctx.view, issue, &account) {
                        Ok(TER::TesSuccess) => {}
                        Ok(err) => return err,
                        Err(_) => return TER::TefInternal,
                    }
                    match is_global_frozen(ctx.view, issuer) {
                        Ok(true) => return TER::TecFrozen,
                        Ok(false) => {}
                        Err(_) => return TER::TefInternal,
                    }
                    if account != *issuer {
                        match is_individual_frozen(ctx.view, &account, currency, issuer) {
                            Ok(true) => return TER::TecFrozen,
                            Ok(false) => {}
                            Err(_) => return TER::TefInternal,
                        }
                        match is_deep_frozen(ctx.view, &account, currency, issuer) {
                            Ok(true) => return TER::TecFrozen,
                            Ok(false) => {}
                            Err(_) => return TER::TefInternal,
                        }
                    }
                    if account != *issuer {
                        if let Ok(funds) = amm_pool_holds(ctx.view, &account, issue) {
                            if funds < *amt {
                                return TER::TecUnfundedAmm;
                            }
                        } else {
                            return TER::TefInternal;
                        }
                    }
                    if iss_sle.contains(&sf::AMMID) {
                        return TER::TecAmmInvalidTokens;
                    }
                    if !ctx.view.rules().enabled(&feature_ids::AMM_CLAWBACK)
                        && iss_sle.is_flag(LSF_ALLOW_TRUST_LINE_CLAWBACK)
                    {
                        return TER::TecNoPermission;
                    }
                }
                Issue::Mpt { mpt_id } => {
                    match can_mpt_trade(ctx.view, mpt_id) {
                        Ok(TER::TesSuccess) => {}
                        Ok(err) => return err,
                        Err(_) => return TER::TefInternal,
                    }
                    let Ok(issuer) = mpt_issuer(mpt_id) else {
                        return TER::TemBadMpt;
                    };
                    let iss_k = Keylet::mptoken_issuance(mpt_id);
                    let iss_sle = ctx.view.read(&iss_k).ok().flatten();
                    if let Some(ref iss_obj) = iss_sle {
                        if iss_obj.is_flag(crate::flags::LSF_MPT_REQUIRE_AUTH) {
                            return TER::TecNoAuth;
                        }
                    }
                    if let Ok(TER::TesSuccess) =
                        is_mpt_authorized(ctx.view, &account, mpt_id, false)
                    {
                    } else {
                        return TER::TecNoAuth;
                    }
                    match is_mpt_frozen(ctx.view, &account, mpt_id) {
                        Ok(true) => return TER::TecLocked,
                        Ok(false) => {}
                        Err(_) => return TER::TefInternal,
                    }
                    if let Ok(funds) = account_holds_mpt(
                        ctx.view,
                        &account,
                        mpt_id,
                        FreezeHandling::ZeroIfFrozen,
                        true,
                        SpendableHandling::FullBalance,
                    ) {
                        if funds < *amt {
                            return TER::TecUnfundedAmm;
                        }
                    } else {
                        return TER::TefInternal;
                    }
                    if ctx.view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT) {
                        if pseudo_account_address(ctx.view, &amm_kl.key)
                            .ok()
                            .flatten()
                            .is_none()
                        {
                            return TER::TerAddressCollision;
                        }
                        if read_account(ctx.view, &issuer)
                            .ok()
                            .flatten()
                            .is_some_and(|s| is_pseudo_account(&s))
                        {
                            return TER::TecWrongAsset;
                        }
                    }
                    if !ctx.view.rules().enabled(&feature_ids::AMM_CLAWBACK)
                        && iss_sle
                            .as_ref()
                            .is_some_and(|s| s.is_flag(LSF_MPT_CAN_CLAWBACK))
                    {
                        return TER::TecNoPermission;
                    }
                }
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let amt1 = ctx
            .tx
            .get_amount(&sf::AMOUNT)
            .ok_or(TxEngineError::MissingField("Amount"))?;
        let amt2 = ctx
            .tx
            .get_amount(&sf::AMOUNT2)
            .ok_or(TxEngineError::MissingField("Amount2"))?;
        let tfee = ctx
            .tx
            .get_u16(&sf::TRADING_FEE)
            .ok_or(TxEngineError::MissingField("TradingFee"))?;

        let a1 = amt1.issue();
        let a2 = amt2.issue();
        let amm_kl = Keylet::amm(&a1, &a2);
        if ctx.view.read(&amm_kl)?.is_some() {
            return Ok(TER::TecDuplicate);
        }

        let Some(amm_acct) = pseudo_account_address(ctx.view, &amm_kl.key)? else {
            return Ok(TER::TecDuplicate);
        };

        // Insert pseudo-account AccountRoot
        let mut amm_root = STObject::new();
        amm_root.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())?;
        amm_root.set_account(sf::ACCOUNT, amm_acct)?;
        amm_root.set_amount(sf::BALANCE, STAmount::zero_xrp())?;
        let seqno = if ctx.view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT)
            || ctx.view.rules().enabled(&feature_ids::LENDING_PROTOCOL)
        {
            0
        } else {
            ctx.view.seq()
        };
        amm_root.set_u32(sf::SEQUENCE, seqno)?;
        amm_root.set_u32(
            sf::FLAGS,
            LSF_DISABLE_MASTER | LSF_DEFAULT_RIPPLE | LSF_DEPOSIT_AUTH,
        )?;
        amm_root.set_u32(sf::OWNER_COUNT, 0)?;
        amm_root.set_h256(sf::AMMID, amm_kl.key)?;
        ctx.view.insert(Keylet::account(&amm_acct).key, amm_root)?;

        // Calculate LP tokens
        let lp_issue = lp_token_issue(&a1, &a2, amm_acct);
        let lp_tokens = amm_lp_tokens(&amt1, &amt2, lp_issue, ctx.view.rules())?;
        if lp_tokens.is_zero() {
            return Ok(TER::TecAmmInvalidTokens);
        }

        // Transfer pool assets from creator -> AMM pseudo-account (waiving transfer fees)
        let t1 = account_send(
            ctx.view,
            &account,
            &amm_acct,
            &amt1,
            &amm_acct,
            WaiveFee::Yes,
        )?;
        if t1 != TER::TesSuccess {
            return Ok(t1);
        }
        let t2 = account_send(
            ctx.view,
            &account,
            &amm_acct,
            &amt2,
            &amm_acct,
            WaiveFee::Yes,
        )?;
        if t2 != TER::TesSuccess {
            return Ok(t2);
        }

        // Verify creator still meets XRP reserve after creating LP trustline
        let ok_res =
            create_new_lp_trustline_reserve_ok(ctx.view, &account, &a1, &a2, &amm_acct, 0)?;
        if !ok_res {
            return Ok(TER::TecInsufReserveLine);
        }

        // Issue LP tokens from AMM pseudo-account -> creator
        let t_lp = account_send(
            ctx.view,
            &amm_acct,
            &account,
            &lp_tokens,
            &amm_acct,
            WaiveFee::Yes,
        )?;
        if t_lp != TER::TesSuccess {
            return Ok(t_lp);
        }

        // Insert ltAMM SLE
        let mut amm_sle = STObject::new();
        amm_sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Amm.as_u16())?;
        amm_sle.set_u32(sf::FLAGS, 0)?;
        amm_sle.set_account(sf::ACCOUNT, amm_acct)?;
        let (ord1, ord2) =
            if crate::tx::amm_math::asset_cmp(&a1, &a2) != std::cmp::Ordering::Greater {
                (a1, a2)
            } else {
                (a2, a1)
            };
        amm_sle.set_issue(sf::ASSET, ord1)?;
        amm_sle.set_issue(sf::ASSET2, ord2)?;
        amm_sle.set_amount(sf::LP_TOKEN_BALANCE, lp_tokens)?;
        set_amm_trading_fee(&mut amm_sle, tfee)?;
        initialize_fee_auction_vote(ctx.view, &mut amm_sle, &account, lp_issue, tfee)?;

        let Some(owner_node) = owner_dir_add(ctx.view, &amm_acct, amm_kl.key)? else {
            return Ok(TER::TecDirFull);
        };
        amm_sle.set_u64(sf::OWNER_NODE, owner_node)?;
        ctx.view.insert(amm_kl.key, amm_sle)?;

        Ok(TER::TesSuccess)
    }
}
