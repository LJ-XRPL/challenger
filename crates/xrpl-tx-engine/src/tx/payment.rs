//! `Payment` (`ttPAYMENT = 0`) transactor implementation.
//!
//! Matches `rippled`'s `Payment.h/.cpp` and `RippleCalc.cpp`.

use xrpl_codec::{sf, Currency, Issue, STAmount};
use xrpl_crypto::AccountId;

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::flags::{
    ApplyFlags, LSF_PASSWORD_SPENT, TF_LIMIT_QUALITY, TF_NO_RIPPLE_DIRECT, TF_PARTIAL_PAYMENT,
    TF_PAYMENT_MASK, TF_SPONSOR_CREATED_ACCOUNT,
};
use crate::helpers::{
    account_reserve_read, can_mpt_transfer, check_destination_and_tag, create_account_root,
    credentials_check_fields, credentials_valid, is_mpt_authorized, is_mpt_frozen,
    is_pseudo_account, read_account, verify_deposit_preauth,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::flow::{account_in_domain, flow, OfferCrossing, Quality};
use crate::view::{ApplyView, PaymentSandbox, ReadView};

/// Maximum number of paths in `sfPaths` (`Protocol.h::kMaxPathSize = 6`).
pub const K_MAX_PATH_SIZE: usize = 6;

/// Maximum number of steps in a single path (`Protocol.h::kMaxPathLength = 8`).
pub const K_MAX_PATH_LENGTH: usize = 8;

pub use crate::helpers::K_MAX_CREDENTIALS_ARRAY_SIZE;

/// `Payment` (`ttPAYMENT = 0`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct Payment;

fn equal_tokens(a: &STAmount, b: &STAmount) -> bool {
    match (a.issue(), b.issue()) {
        (Issue::Xrp, Issue::Xrp) => true,
        (Issue::Iou { currency: c1, .. }, Issue::Iou { currency: c2, .. }) => c1 == c2,
        (Issue::Mpt { mpt_id: m1 }, Issue::Mpt { mpt_id: m2 }) => m1 == m2,
        _ => false,
    }
}

fn get_max_source_amount(
    account: AccountId,
    dst_amount: STAmount,
    send_max: Option<STAmount>,
) -> STAmount {
    if let Some(sm) = send_max {
        return sm;
    }
    match dst_amount {
        STAmount::Xrp { .. } | STAmount::Mpt { .. } => dst_amount,
        STAmount::Iou {
            value, currency, ..
        } => STAmount::Iou {
            value,
            currency,
            issuer: account,
        },
    }
}

impl Transactor for Payment {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.contains(&sf::CREDENTIAL_IDS) && !ctx.rules.enabled(&feature_ids::CREDENTIALS) {
            return TER::TemDisabled;
        }
        if ctx.tx.contains(&sf::DOMAIN_ID) && !ctx.rules.enabled(&feature_ids::PERMISSIONED_DEX) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, ctx: &PreflightContext<'_>) -> u32 {
        if matches!(ctx.tx.get_amount(&sf::AMOUNT), Some(STAmount::Mpt { .. }))
            && !ctx.rules.enabled(&feature_ids::MP_TOKENS_V2)
            && ctx.tx.is_flag(TF_SPONSOR_CREATED_ACCOUNT)
        {
            TF_PAYMENT_MASK | TF_SPONSOR_CREATED_ACCOUNT
        } else {
            TF_PAYMENT_MASK
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;

        if tx.is_flag(TF_SPONSOR_CREATED_ACCOUNT) {
            if !ctx.rules.enabled(&feature_ids::SPONSOR) {
                return TER::TemDisabled;
            }
            if tx.flags() & (TF_NO_RIPPLE_DIRECT | TF_PARTIAL_PAYMENT | TF_LIMIT_QUALITY) != 0 {
                return TER::TemInvalidFlag;
            }
            if tx.contains(&sf::SEND_MAX) || tx.contains(&sf::PATHS) {
                return TER::TemInvalid;
            }
            if !tx
                .get_amount(&sf::AMOUNT)
                .is_some_and(|amt| amt.is_native())
            {
                return TER::TemBadAmount;
            }
        }

        if let Some(dom) = tx.get_h256(&sf::DOMAIN_ID) {
            if ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_2_0) && dom.is_zero() {
                return TER::TemMalformed;
            }
        }

        let partial_payment = tx.is_flag(TF_PARTIAL_PAYMENT);
        let limit_quality = tx.is_flag(TF_LIMIT_QUALITY);
        let default_paths_allowed = !tx.is_flag(TF_NO_RIPPLE_DIRECT);
        let has_paths = tx.contains(&sf::PATHS);
        let send_max = tx.get_amount(&sf::SEND_MAX);
        let has_max = send_max.is_some();

        let Some(dst_amount) = tx.get_amount(&sf::AMOUNT) else {
            return TER::TemBadAmount;
        };
        let Some(account) = tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let max_source_amount = get_max_source_amount(account, dst_amount, send_max);

        if !dst_amount.is_legal_net() || !max_source_amount.is_legal_net() {
            return TER::TemBadAmount;
        }

        let Some(dst_account) = tx.get_account(&sf::DESTINATION) else {
            return TER::TemDstNeeded;
        };
        if dst_account.is_zero() {
            return TER::TemDstNeeded;
        }

        if has_max && (max_source_amount.is_zero() || max_source_amount.is_negative()) {
            return TER::TemBadAmount;
        }
        if dst_amount.is_zero() || dst_amount.is_negative() {
            return TER::TemBadAmount;
        }

        if max_source_amount
            .currency()
            .is_some_and(|c| c.is_bad_currency() || c == Currency::NO_CURRENCY)
            || dst_amount
                .currency()
                .is_some_and(|c| c.is_bad_currency() || c == Currency::NO_CURRENCY)
        {
            return TER::TemBadCurrency;
        }

        if account == dst_account && equal_tokens(&max_source_amount, &dst_amount) && !has_paths {
            return TER::TemRedundant;
        }

        let xrp_direct = max_source_amount.is_native() && dst_amount.is_native();
        if xrp_direct {
            if has_max {
                return TER::TemBadSendXrpMax;
            }
            if has_paths {
                return TER::TemBadSendXrpPaths;
            }
            if partial_payment {
                return TER::TemBadSendXrpPartial;
            }
            if limit_quality {
                return TER::TemBadSendXrpLimit;
            }
            if !default_paths_allowed {
                return TER::TemBadSendXrpNoDirect;
            }
        }

        if let Some(d_min) = tx.get_amount(&sf::DELIVER_MIN) {
            if !partial_payment {
                return TER::TemBadAmount;
            }
            if !d_min.is_legal_net() || d_min.is_zero() || d_min.is_negative() {
                return TER::TemBadAmount;
            }
            if d_min.issue() != dst_amount.issue() {
                return TER::TemBadAmount;
            }
            if d_min > dst_amount {
                return TER::TemBadAmount;
            }
        }

        credentials_check_fields(tx, ctx.rules)
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(dst_acct) = ctx.tx.get_account(&sf::DESTINATION) else {
            return TER::TemDstNeeded;
        };
        let Some(dst_amount) = ctx.tx.get_amount(&sf::AMOUNT) else {
            return TER::TemBadAmount;
        };

        let partial_payment = ctx.tx.is_flag(TF_PARTIAL_PAYMENT);
        let has_paths = ctx.tx.contains(&sf::PATHS);
        let has_send_max = ctx.tx.contains(&sf::SEND_MAX);

        let Ok(sle_dst_opt) = read_account(ctx.view, &dst_acct) else {
            return TER::TefInternal;
        };

        // Enforce granular PaymentMint (65545) / PaymentBurn (65546) delegation semantics
        // when `Delegate` is present without full tx-level `Payment` permission.
        if let Some(delegate) = ctx.tx.get_account(&sf::DELEGATE) {
            let tx_perm = u32::from(xrpl_codec::TransactionType::Payment.as_u16()) + 1;
            let perms = ctx
                .view
                .read(&Keylet::delegate(&acct, &delegate))
                .ok()
                .flatten()
                .and_then(|d| d.get_array(&sf::PERMISSIONS).cloned())
                .unwrap_or_default();
            let has_perm = |p: u32| {
                perms
                    .iter()
                    .any(|(_, entry)| entry.get_u32(&sf::PERMISSION_VALUE) == Some(p))
            };
            if !has_perm(tx_perm) {
                let dst_issuer = match dst_amount {
                    STAmount::Iou { issuer, .. } => Some(issuer),
                    STAmount::Mpt { mpt_id, .. } => AccountId::from_slice(&mpt_id[4..24]).ok(),
                    STAmount::Xrp { .. } => None,
                };
                let send_max_ok = ctx
                    .tx
                    .get_amount(&sf::SEND_MAX)
                    .is_none_or(|sm| sm.issue() == dst_amount.issue());
                let mint_ok =
                    has_perm(65545) && dst_issuer == Some(acct) && dst_acct != acct && send_max_ok;
                let burn_ok = has_perm(65546) && dst_issuer == Some(dst_acct) && send_max_ok;
                if !mint_ok && !burn_ok {
                    return TER::TerNoDelegatePermission;
                }
            }
        }

        let sponsor_created_account = ctx.tx.is_flag(TF_SPONSOR_CREATED_ACCOUNT);
        match sle_dst_opt {
            None => {
                let STAmount::Xrp { drops, negative } = dst_amount else {
                    return TER::TecNoDst;
                };
                if negative {
                    return TER::TemBadAmount;
                }
                if partial_payment {
                    if ctx.view.is_open() {
                        return TER::TelNoDstPartial;
                    }
                    if ctx.flags.contains(ApplyFlags::BATCH)
                        && ctx.view.rules().enabled(&feature_ids::BATCH_V1_1)
                    {
                        return TER::TefNoDstPartial;
                    }
                }
                if !sponsor_created_account && drops < ctx.view.fees().reserve_base_drops {
                    return TER::TecNoDstInsufXrp;
                }
            }
            Some(_) if sponsor_created_account => return TER::TecNoSponsorPermission,
            Some(sle_dst) => {
                let tag_ter =
                    check_destination_and_tag(&sle_dst, ctx.tx.contains(&sf::DESTINATION_TAG));
                if !tag_ter.is_tes_success() {
                    return tag_ter;
                }
            }
        }

        if has_paths || has_send_max || !dst_amount.is_native() {
            if let Some(paths) = ctx.tx.get_pathset(&sf::PATHS) {
                if paths.0.len() > K_MAX_PATH_SIZE
                    || paths.0.iter().any(|p| p.len() > K_MAX_PATH_LENGTH)
                {
                    if ctx.view.is_open() {
                        return TER::TelBadPathCount;
                    }
                    if ctx.flags.contains(ApplyFlags::BATCH)
                        && ctx.view.rules().enabled(&feature_ids::BATCH_V1_1)
                    {
                        return TER::TefBadPathCount;
                    }
                }
            }
        }

        match credentials_valid(ctx.view, ctx.tx, &acct) {
            Ok(ter) if !ter.is_tes_success() => return ter,
            Err(_) => return TER::TefInternal,
            Ok(_) => {}
        }

        if let Some(dom) = ctx.tx.get_h256(&sf::DOMAIN_ID) {
            match account_in_domain(ctx.view, &acct, dom) {
                Ok(true) => {}
                Ok(false) => return TER::TecNoPermission,
                Err(_) => return TER::TefInternal,
            }
            match account_in_domain(ctx.view, &dst_acct, dom) {
                Ok(true) => {}
                Ok(false) => return TER::TecNoPermission,
                Err(_) => return TER::TefInternal,
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let dst_acct = ctx
            .tx
            .get_account(&sf::DESTINATION)
            .ok_or(TxEngineError::MissingField("Destination"))?;
        let dst_amount = ctx
            .tx
            .get_amount(&sf::AMOUNT)
            .ok_or(TxEngineError::MissingField("Amount"))?;

        let deliver_min = ctx.tx.get_amount(&sf::DELIVER_MIN);
        let partial_payment = ctx.tx.is_flag(TF_PARTIAL_PAYMENT);
        let limit_quality_flag = ctx.tx.is_flag(TF_LIMIT_QUALITY);
        let default_paths = !ctx.tx.is_flag(TF_NO_RIPPLE_DIRECT);
        let has_paths = ctx.tx.contains(&sf::PATHS);
        let send_max = ctx.tx.get_amount(&sf::SEND_MAX);
        let max_source_amount = get_max_source_amount(acct, dst_amount, send_max);
        let domain_id = ctx.tx.get_h256(&sf::DOMAIN_ID);

        let dst_k = Keylet::account(&dst_acct);
        let (mut sle_dst, dst_created) = match ctx.view.peek(&dst_k)? {
            Some(sle) => {
                ctx.view.update(dst_k.key, sle.clone())?;
                (sle, false)
            }
            None => {
                if !dst_amount.is_native() {
                    return Ok(TER::TecNoDst);
                }
                let mut sle = create_account_root(dst_acct, 0, ctx.view.seq())?;
                if ctx.tx.is_flag(TF_SPONSOR_CREATED_ACCOUNT) {
                    // Account, not a fee sponsor, funds the destination's base reserve.
                    // Record the extra reserve before checking the source's spendable XRP.
                    let source = Keylet::account(&acct);
                    let Some(mut sponsor) = ctx.view.peek(&source)? else {
                        return Ok(TER::TefInternal);
                    };
                    let count = sponsor.get_u32(&sf::SPONSORING_ACCOUNT_COUNT).unwrap_or(0);
                    let Some(next) = count.checked_add(1) else {
                        return Ok(TER::TecInternal);
                    };
                    sponsor.set_u32(sf::SPONSORING_ACCOUNT_COUNT, next)?;
                    ctx.view.update(source.key, sponsor)?;
                    sle.set_account(sf::SPONSOR, acct)?;
                }
                ctx.view.insert(dst_k.key, sle.clone())?;
                (sle, true)
            }
        };

        let ripple = has_paths || send_max.is_some() || !dst_amount.is_native();

        if ripple {
            if let STAmount::Mpt { mpt_id, .. } = dst_amount {
                if !ctx.view.rules().enabled(&feature_ids::MP_TOKENS_V2) {
                    // Direct MPT payment pre-checks matching rippled Payment.cpp:679-715
                    // (before MPTokensV2 routes direct MPT payments through RippleCalc/flow).
                    let ter = is_mpt_authorized(ctx.view, &acct, &mpt_id, false)?;
                    if !ter.is_tes_success() {
                        return Ok(ter);
                    }
                    let ter = is_mpt_authorized(ctx.view, &dst_acct, &mpt_id, false)?;
                    if !ter.is_tes_success() {
                        return Ok(ter);
                    }
                    let ter = can_mpt_transfer(ctx.view, &mpt_id, &acct, &dst_acct)?;
                    if !ter.is_tes_success() {
                        return Ok(ter);
                    }
                    let auth_ter =
                        verify_deposit_preauth(ctx.tx, ctx.view, &acct, &dst_acct, &sle_dst)?;
                    if !auth_ter.is_tes_success() {
                        return Ok(auth_ter);
                    }
                    let issuer = AccountId::from_slice(&mpt_id[4..24])?;
                    if acct != issuer
                        && dst_acct != issuer
                        && (is_mpt_frozen(ctx.view, &acct, &mpt_id)?
                            || is_mpt_frozen(ctx.view, &dst_acct, &mpt_id)?)
                    {
                        return Ok(TER::TecLocked);
                    }
                }
            }

            let auth_ter = verify_deposit_preauth(ctx.tx, ctx.view, &acct, &dst_acct, &sle_dst)?;
            if !auth_ter.is_tes_success() {
                return Ok(auth_ter);
            }

            let limit_quality = if limit_quality_flag
                && !max_source_amount.is_zero()
                && !max_source_amount.is_negative()
            {
                Some(Quality::from_amounts(&dst_amount, &max_source_amount))
            } else {
                None
            };

            let flow_send_max = Some(max_source_amount);

            let paths = ctx.tx.get_pathset(&sf::PATHS).cloned();
            let mut psb = PaymentSandbox::new(ctx.view);
            let rc = flow(
                &mut psb,
                dst_amount,
                acct,
                dst_acct,
                paths.as_ref(),
                default_paths,
                partial_payment,
                false,
                OfferCrossing::No,
                limit_quality,
                flow_send_max,
                domain_id,
            )?;
            if !rc.ter.is_tes_success() && !rc.ter.is_tec_claim() && !rc.ter.is_ter_retry() {
                drop(psb);
                return Ok(rc.ter);
            }
            if rc.ter.is_tes_success()
                && dst_created
                && !ctx.tx.is_flag(TF_SPONSOR_CREATED_ACCOUNT)
                && rc.actual_out < STAmount::xrp(ctx.view.fees().reserve_base_drops)?
            {
                drop(psb);
                return Ok(TER::TecNoDstInsufXrp);
            }
            psb.into_commit().apply_to_parent(ctx.view)?;

            let mut ter_result = rc.ter;
            if ter_result.is_tes_success() && rc.actual_out != dst_amount {
                if let Some(d_min) = deliver_min {
                    if rc.actual_out < d_min {
                        ter_result = TER::TecPathPartial;
                    } else {
                        ctx.view.set_delivered_amount(Some(rc.actual_out));
                    }
                } else {
                    ctx.view.set_delivered_amount(Some(rc.actual_out));
                }
            }

            if ter_result.is_ter_retry() {
                ter_result = TER::TecPathDry;
            }
            if matches!(dst_amount, STAmount::Mpt { .. })
                && !ctx.view.rules().enabled(&feature_ids::MP_TOKENS_V2)
                && matches!(ter_result, TER::TecPathDry | TER::TecInsufficientFunds)
            {
                ter_result = TER::TecPathPartial;
            }
            return Ok(ter_result);
        }

        // Direct XRP-to-XRP payment.
        let STAmount::Xrp {
            drops: dst_drops,
            negative: false,
        } = dst_amount
        else {
            return Ok(TER::TemBadAmount);
        };

        let src_k = Keylet::account(&acct);
        let mut sle_src = ctx
            .view
            .peek(&src_k)?
            .ok_or(TxEngineError::MissingField("AccountRoot"))?;

        let reserve = account_reserve_read(ctx.view, &sle_src, 0);
        let fee_drops = match ctx.tx.get_amount(&sf::FEE) {
            Some(STAmount::Xrp {
                drops,
                negative: false,
            }) => drops,
            _ => 0,
        };
        let account_is_payer = crate::transactor::get_initiator(ctx.tx) == Some(acct)
            && !crate::transactor::is_fee_sponsored(ctx.tx);
        let min_required_funds = if account_is_payer {
            reserve.max(fee_drops)
        } else {
            reserve
        };
        if ctx.pre_fee_balance < dst_drops.saturating_add(min_required_funds) {
            return Ok(TER::TecUnfundedPayment);
        }

        if is_pseudo_account(&sle_dst) {
            return Ok(TER::TecNoPermission);
        }

        let base_reserve = ctx.view.fees().reserve_base_drops;
        let dst_bal = match sle_dst.get_amount(&sf::BALANCE) {
            Some(STAmount::Xrp {
                drops,
                negative: false,
            }) => drops,
            _ => 0,
        };
        if dst_drops > base_reserve || dst_bal > base_reserve {
            let auth_ter = verify_deposit_preauth(ctx.tx, ctx.view, &acct, &dst_acct, &sle_dst)?;
            if !auth_ter.is_tes_success() {
                return Ok(auth_ter);
            }
        }

        let src_bal = match sle_src.get_amount(&sf::BALANCE) {
            Some(STAmount::Xrp {
                drops,
                negative: false,
            }) => drops,
            _ => return Err(TxEngineError::MissingField("Balance")),
        };
        if src_bal < dst_drops {
            return Ok(TER::TecUnfundedPayment);
        }

        sle_src.set_amount(sf::BALANCE, STAmount::xrp(src_bal - dst_drops)?)?;
        sle_dst.set_amount(sf::BALANCE, STAmount::xrp(dst_bal + dst_drops)?)?;
        if sle_dst.is_flag(LSF_PASSWORD_SPENT) {
            sle_dst.clear_flag(LSF_PASSWORD_SPENT);
        }

        ctx.view.update(src_k.key, sle_src)?;
        ctx.view.update(dst_k.key, sle_dst)?;

        Ok(TER::TesSuccess)
    }
}
