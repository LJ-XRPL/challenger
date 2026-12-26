//! `Payment` (`ttPAYMENT = 0`) transactor implementation.
//!
//! Matches `rippled`'s `Payment.h/.cpp` and `RippleCalc.cpp`.

use xrpl_codec::{sf, Issue, STAmount};
use xrpl_crypto::AccountId;

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::flags::{
    ApplyFlags, LSF_PASSWORD_SPENT, TF_LIMIT_QUALITY, TF_NO_RIPPLE_DIRECT, TF_PARTIAL_PAYMENT,
    TF_PAYMENT_MASK, TF_SPONSOR_CREATED_ACCOUNT, TF_UNIVERSAL,
};
use crate::helpers::{
    account_reserve_read, can_mpt_transfer, check_destination_and_tag, create_account_root,
    credentials_check_fields, credentials_valid, is_mpt_authorized, is_mpt_frozen,
    is_pseudo_account, mpt_send_with_opts, mpt_transfer_rate, rate_to_amount, read_account,
    verify_deposit_preauth, QUALITY_ONE,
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

fn try_mul_ratio_u64(val: u64, num: u32, den: u32, round_up: bool) -> Option<u64> {
    if den == 0 {
        return None;
    }
    let prod = u128::from(val) * u128::from(num);
    let d = u128::from(den);
    let q = if round_up { prod.div_ceil(d) } else { prod / d };
    if q > u128::from(xrpl_codec::K_MAX_MP_TOKEN_AMOUNT) {
        None
    } else {
        u64::try_from(q).ok()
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
        let is_dst_mpt = matches!(ctx.tx.get_amount(&sf::AMOUNT), Some(STAmount::Mpt { .. }));
        let mp_tokens_v2 = ctx.rules.enabled(&feature_ids::MP_TOKENS_V2);
        if is_dst_mpt && !mp_tokens_v2 {
            !(TF_UNIVERSAL | TF_PARTIAL_PAYMENT)
        } else {
            TF_PAYMENT_MASK
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;

        let Some(dst_amount) = tx.get_amount(&sf::AMOUNT) else {
            return TER::TemBadAmount;
        };
        let is_dst_mpt = matches!(dst_amount, STAmount::Mpt { .. });
        let mp_tokens_v2 = ctx.rules.enabled(&feature_ids::MP_TOKENS_V2);

        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V1) && is_dst_mpt {
            return TER::TemDisabled;
        }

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
            if !dst_amount.is_native() {
                return TER::TemBadAmount;
            }
        }

        if !mp_tokens_v2 && is_dst_mpt && tx.contains(&sf::PATHS) {
            return TER::TemMalformed;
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

        let Some(account) = tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let max_source_amount = get_max_source_amount(account, dst_amount, send_max);

        if !mp_tokens_v2
            && ((is_dst_mpt && dst_amount.issue() != max_source_amount.issue())
                || (!is_dst_mpt && matches!(max_source_amount, STAmount::Mpt { .. })))
        {
            return TER::TemMalformed;
        }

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

        let is_bad_asset = |amt: &STAmount| match amt.issue() {
            Issue::Xrp => false,
            Issue::Iou { currency, .. } => currency.is_bad_currency(),
            Issue::Mpt { mpt_id } => mp_tokens_v2 && mpt_id[4..24] == [0u8; 20],
        };
        if is_bad_asset(&max_source_amount) || is_bad_asset(&dst_amount) {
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
                if ctx
                    .tx
                    .get_amount(&sf::SEND_MAX)
                    .is_some_and(|sm| sm.issue() != dst_amount.issue())
                {
                    return TER::TerNoDelegatePermission;
                }
                match dst_amount {
                    STAmount::Xrp { .. } => return TER::TerNoDelegatePermission,
                    STAmount::Mpt { mpt_id, .. } => {
                        let Ok(mpt_issuer) = AccountId::from_slice(&mpt_id[4..24]) else {
                            return TER::TerNoDelegatePermission;
                        };
                        let allowed = (has_perm(65545) && mpt_issuer == acct)
                            || (has_perm(65546) && mpt_issuer == dst_acct);
                        if !allowed {
                            return TER::TerNoDelegatePermission;
                        }
                    }
                    STAmount::Iou {
                        currency, issuer, ..
                    } => {
                        if issuer != acct && issuer != dst_acct {
                            return TER::TerNoDelegatePermission;
                        }
                        let Ok(Some(sle_line)) = ctx
                            .view
                            .read(&Keylet::ripple_state(&acct, &dst_acct, &currency))
                        else {
                            return TER::TerNoDelegatePermission;
                        };
                        let account_is_low = acct < dst_acct;
                        let Some(dest_limit) = sle_line.get_amount(if account_is_low {
                            &sf::HIGH_LIMIT
                        } else {
                            &sf::LOW_LIMIT
                        }) else {
                            return TER::TerNoDelegatePermission;
                        };
                        let Some(raw_balance) = sle_line.get_amount(&sf::BALANCE) else {
                            return TER::TerNoDelegatePermission;
                        };
                        let account_is_holder = if account_is_low {
                            !raw_balance.is_zero() && !raw_balance.is_negative()
                        } else {
                            raw_balance.is_negative()
                        };
                        let may_issue =
                            has_perm(65545) && !dest_limit.is_zero() && !dest_limit.is_negative();
                        let allowed = if may_issue && !account_is_holder {
                            true
                        } else if has_perm(65546) && account_is_holder {
                            if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0) {
                                let held = if account_is_low {
                                    raw_balance
                                } else {
                                    raw_balance.neg()
                                };
                                dst_amount <= held || may_issue
                            } else {
                                true
                            }
                        } else {
                            false
                        };
                        if !allowed {
                            return TER::TerNoDelegatePermission;
                        }
                    }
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

        let is_dst_mpt = matches!(dst_amount, STAmount::Mpt { .. });
        let mp_tokens_v2 = ctx.view.rules().enabled(&feature_ids::MP_TOKENS_V2);
        let ripple = (has_paths || send_max.is_some() || !dst_amount.is_native())
            && (!is_dst_mpt || mp_tokens_v2);

        if ripple {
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
            return Ok(ter_result);
        }

        if let STAmount::Mpt {
            value: dst_val,
            negative: false,
            mpt_id,
        } = dst_amount
        {
            // Direct pre-MPTokensV2 MPT payment path (`Payment.cpp:678-779`).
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
            let auth_ter = verify_deposit_preauth(ctx.tx, ctx.view, &acct, &dst_acct, &sle_dst)?;
            if !auth_ter.is_tes_success() {
                return Ok(auth_ter);
            }

            let issuer = AccountId::from_slice(&mpt_id[4..24])?;
            let mut rate = QUALITY_ONE;
            if acct != issuer && dst_acct != issuer {
                if is_mpt_frozen(ctx.view, &acct, &mpt_id)?
                    || is_mpt_frozen(ctx.view, &dst_acct, &mpt_id)?
                {
                    return Ok(TER::TecLocked);
                }
                rate = u32::try_from(mpt_transfer_rate(ctx.view, &mpt_id)?).unwrap_or(u32::MAX);
            }

            let STAmount::Mpt {
                value: max_src_val,
                negative: false,
                ..
            } = max_source_amount
            else {
                return Ok(TER::TemMalformed);
            };

            let mut amount_deliver = dst_amount;
            let mut exceeds_send_max;
            let fix_3_5_0 = ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_5_0);

            if fix_3_5_0 {
                let required_max = try_mul_ratio_u64(dst_val, rate, QUALITY_ONE, true);
                exceeds_send_max = required_max.is_none_or(|req| max_src_val < req);
                if partial_payment && exceeds_send_max {
                    let delivered =
                        try_mul_ratio_u64(max_src_val, QUALITY_ONE, rate, false).unwrap_or(0);
                    amount_deliver = STAmount::mpt(delivered, false, mpt_id)?;
                    if amount_deliver.is_zero() || amount_deliver.is_negative() {
                        return Ok(TER::TecPathPartial);
                    }
                    exceeds_send_max = false;
                }
            } else {
                let mut required_max = if rate == QUALITY_ONE {
                    dst_amount
                } else {
                    dst_amount.mul(&rate_to_amount(rate)?, Some(dst_amount.issue()))?
                };
                if partial_payment && required_max > max_source_amount {
                    required_max = max_source_amount;
                    amount_deliver = if rate == QUALITY_ONE {
                        max_source_amount
                    } else {
                        max_source_amount
                            .div(&rate_to_amount(rate)?, Some(max_source_amount.issue()))?
                    };
                }
                exceeds_send_max = required_max > max_source_amount;
            }

            if exceeds_send_max || deliver_min.is_some_and(|dm| amount_deliver < dm) {
                return Ok(TER::TecPathPartial);
            }

            let STAmount::Mpt {
                value: deliver_val,
                negative: false,
                ..
            } = amount_deliver
            else {
                return Ok(TER::TecPathPartial);
            };

            let mut psb = PaymentSandbox::new(ctx.view);
            let mut res = if deliver_val == 0 || acct == dst_acct {
                TER::TesSuccess
            } else if acct == issuer || dst_acct == issuer {
                mpt_send_with_opts(
                    &mut psb,
                    &acct,
                    &dst_acct,
                    &mpt_id,
                    deliver_val,
                    false,
                    false,
                )?
            } else {
                let cost_val = if rate == QUALITY_ONE {
                    deliver_val
                } else if fix_3_5_0 {
                    let Some(c) = try_mul_ratio_u64(deliver_val, rate, QUALITY_ONE, true) else {
                        return Ok(TER::TecInternal);
                    };
                    c
                } else {
                    amount_deliver
                        .mul(&rate_to_amount(rate)?, Some(amount_deliver.issue()))?
                        .mantissa()
                };
                let r1 = mpt_send_with_opts(
                    &mut psb,
                    &issuer,
                    &dst_acct,
                    &mpt_id,
                    deliver_val,
                    true,
                    false,
                )?;
                if r1.is_tes_success() {
                    mpt_send_with_opts(&mut psb, &acct, &issuer, &mpt_id, cost_val, false, false)?
                } else {
                    r1
                }
            };

            if res.is_tes_success() {
                psb.into_commit().apply_to_parent(ctx.view)?;
                if ctx
                    .view
                    .rules()
                    .enabled(&feature_ids::FIX_MPT_DELIVERED_AMOUNT)
                    && amount_deliver != dst_amount
                {
                    ctx.view.set_delivered_amount(Some(amount_deliver));
                }
            } else if matches!(res, TER::TecInsufficientFunds | TER::TecPathDry) {
                res = TER::TecPathPartial;
            }
            return Ok(res);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amendments::Rules;
    use crate::fees::FeeSettings;
    use crate::flags::{lsf_mptoken_issuance::LSF_MPT_CAN_TRANSFER, ASF_DEFAULT_RIPPLE};
    use crate::helpers::{account_holds_mpt, FreezeHandling, SpendableHandling};
    use crate::tx::TransactionEngine;
    use crate::view::OpenView;
    use xrpl_codec::{Currency, Hash192, LedgerEntryType, STObject, TransactionType};
    use xrpl_crypto::{Hash256, KeyType, PublicKey, Seed};

    fn acct_kp(byte: u8) -> (PublicKey, AccountId) {
        let seed = Seed::from_bytes([byte; 16]);
        let (apk, _) = seed.derive_account_keypair(KeyType::Ed25519).unwrap();
        let id = apk.account_id();
        (apk.0, id)
    }

    fn add_account(view: &mut OpenView, acct: AccountId, drops: u64, seq: u32, flags: u32) {
        let mut sle = create_account_root(acct, drops, seq).unwrap();
        sle.set_u32(sf::FLAGS, flags).unwrap();
        view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
    }

    fn add_delegate(view: &mut OpenView, account: AccountId, authorize: AccountId, perm: u32) {
        let mut entry = STObject::new();
        entry.set_u32(sf::PERMISSION_VALUE, perm).unwrap();
        let mut sle = STObject::new();
        sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Delegate.as_u16())
            .unwrap();
        sle.set_u32(sf::FLAGS, 0).unwrap();
        sle.set_account(sf::ACCOUNT, account).unwrap();
        sle.set_account(sf::AUTHORIZE, authorize).unwrap();
        sle.set_array(
            sf::PERMISSIONS,
            xrpl_codec::STArray(vec![(sf::PERMISSION, entry)]),
        )
        .unwrap();
        sle.set_u64(sf::OWNER_NODE, 0).unwrap();
        view.raw_insert(Keylet::delegate(&account, &authorize).key, &sle)
            .unwrap();
    }

    fn add_trustline(
        view: &mut OpenView,
        a: AccountId,
        b: AccountId,
        cur: Currency,
        bal_low_perspective: i128,
        low_limit: i128,
        high_limit: i128,
    ) {
        let (low, high) = if a < b { (a, b) } else { (b, a) };
        let mut sle = STObject::new();
        sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        sle.set_u32(sf::FLAGS, 0).unwrap();
        sle.set_amount(
            sf::BALANCE,
            STAmount::iou(bal_low_perspective, 0, cur, AccountId::NO_ACCOUNT).unwrap(),
        )
        .unwrap();
        sle.set_amount(
            sf::LOW_LIMIT,
            STAmount::iou(low_limit, 0, cur, low).unwrap(),
        )
        .unwrap();
        sle.set_amount(
            sf::HIGH_LIMIT,
            STAmount::iou(high_limit, 0, cur, high).unwrap(),
        )
        .unwrap();
        sle.set_u64(sf::LOW_NODE, 0).unwrap();
        sle.set_u64(sf::HIGH_NODE, 0).unwrap();
        view.raw_insert(Keylet::ripple_state(&low, &high, &cur).key, &sle)
            .unwrap();
    }

    fn make_payment_tx(
        pk: &PublicKey,
        acct: AccountId,
        dst: AccountId,
        seq: u32,
        amt: STAmount,
        flags: u32,
    ) -> STObject {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_account(sf::DESTINATION, dst).unwrap();
        tx.set_amount(sf::AMOUNT, amt).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        tx.set_u32(sf::FLAGS, flags).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        tx
    }

    /// HIGH #5: Mint-only delegates cannot burn, and burn-only delegates cannot mint,
    /// even when `Amount.issuer` is aliased to the opposite endpoint.
    #[test]
    fn delegated_payment_mint_only_and_burn_only_direction_enforced() {
        let (_, issuer) = acct_kp(10);
        let (_, holder) = acct_kp(11);
        let (d_mint_pk, d_mint) = acct_kp(12);
        let (d_burn_pk, d_burn) = acct_kp(13);
        let usd = Currency::from_iso("USD").unwrap();

        let mut rules = Rules::empty();
        rules.enable(feature_ids::PERMISSION_DELEGATION_V1_1);
        rules.enable(feature_ids::FIX_CLEANUP3_4_0);
        let mut view = OpenView::genesis(rules, FeeSettings::default(), false);

        add_account(&mut view, issuer, 100_000_000, 1, ASF_DEFAULT_RIPPLE);
        add_account(&mut view, holder, 100_000_000, 1, 0);
        add_account(&mut view, d_mint, 100_000_000, 1, 0);
        add_account(&mut view, d_burn, 100_000_000, 1, 0);

        // holder trusts issuer for 1000 USD; issuer limit = 0; initial balance = 0.
        let (low_lim, high_lim) = if holder < issuer {
            (1000, 0)
        } else {
            (0, 1000)
        };
        add_trustline(&mut view, issuer, holder, usd, 0, low_lim, high_lim);

        // Give d_mint PaymentMint (65545) on both issuer and holder;
        // give d_burn PaymentBurn (65546) on both issuer and holder.
        add_delegate(&mut view, issuer, d_mint, 65545);
        add_delegate(&mut view, holder, d_mint, 65545);
        add_delegate(&mut view, issuer, d_burn, 65546);
        add_delegate(&mut view, holder, d_burn, 65546);

        let engine = TransactionEngine::new();

        // 1) Burn-only delegate on issuer CANNOT mint to holder, even with Amount.issuer = holder.
        let mut tx_burn_mint = make_payment_tx(
            &d_burn_pk,
            issuer,
            holder,
            1,
            STAmount::iou(50, 0, usd, holder).unwrap(),
            0,
        );
        tx_burn_mint.set_account(sf::DELEGATE, d_burn).unwrap();
        let res = engine
            .apply(&mut view, &tx_burn_mint, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res.ter, TER::TerNoDelegatePermission);

        // 2) Mint-only delegate on issuer CAN mint 100 USD to holder (even with Amount.issuer = holder).
        let mut tx_mint = make_payment_tx(
            &d_mint_pk,
            issuer,
            holder,
            1,
            STAmount::iou(100, 0, usd, holder).unwrap(),
            0,
        );
        tx_mint.set_account(sf::DELEGATE, d_mint).unwrap();
        let res = engine
            .apply(&mut view, &tx_mint, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);

        // 3) Mint-only delegate on holder CANNOT burn back to issuer, even with Amount.issuer = holder.
        let mut tx_mint_burn = make_payment_tx(
            &d_mint_pk,
            holder,
            issuer,
            1,
            STAmount::iou(40, 0, usd, holder).unwrap(),
            0,
        );
        tx_mint_burn.set_account(sf::DELEGATE, d_mint).unwrap();
        let res = engine
            .apply(&mut view, &tx_mint_burn, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res.ter, TER::TerNoDelegatePermission);

        // 4) Burn-only delegate on holder CAN burn 40 USD (<= 100 held).
        let mut tx_burn = make_payment_tx(
            &d_burn_pk,
            holder,
            issuer,
            1,
            STAmount::iou(40, 0, usd, issuer).unwrap(),
            0,
        );
        tx_burn.set_account(sf::DELEGATE, d_burn).unwrap();
        let res = engine
            .apply(&mut view, &tx_burn, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);

        // 5) Under fixCleanup3_4_0, burn-only delegate on holder CANNOT exceed remaining 60 USD held.
        let mut tx_overburn = make_payment_tx(
            &d_burn_pk,
            holder,
            issuer,
            2,
            STAmount::iou(70, 0, usd, issuer).unwrap(),
            0,
        );
        tx_overburn.set_account(sf::DELEGATE, d_burn).unwrap();
        let res = engine
            .apply(&mut view, &tx_overburn, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res.ter, TER::TerNoDelegatePermission);
    }

    /// HIGH #6: Pre-MPTokensV2 direct MPT payments use the direct path (100/100 partial payment
    /// with 10% transfer fee delivers 91 pre-fixCleanup3_5_0, vs 90 under fixCleanup3_5_0).
    #[test]
    fn direct_mpt_payment_pre_v2_uses_direct_path() {
        let (_, issuer) = acct_kp(20);
        let (alice_pk, alice) = acct_kp(21);
        let (_, bob) = acct_kp(22);

        let mut mpt_id = [0u8; 24];
        mpt_id[0..4].copy_from_slice(&1u32.to_be_bytes());
        mpt_id[4..24].copy_from_slice(issuer.as_bytes());

        let setup = |fix_3_5_0: bool| {
            let mut rules = Rules::empty();
            rules.enable(feature_ids::MP_TOKENS_V1);
            rules.enable(feature_ids::FIX_MPT_DELIVERED_AMOUNT);
            if fix_3_5_0 {
                rules.enable(feature_ids::FIX_CLEANUP3_5_0);
            }
            let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
            add_account(&mut view, issuer, 100_000_000, 2, 0);
            add_account(&mut view, alice, 100_000_000, 1, 0);
            add_account(&mut view, bob, 100_000_000, 1, 0);

            let iss_k = Keylet::mptoken_issuance(&mpt_id);
            let mut iss = STObject::new();
            iss.set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::MPTokenIssuance.as_u16(),
            )
            .unwrap();
            iss.set_u32(sf::FLAGS, LSF_MPT_CAN_TRANSFER).unwrap();
            iss.set_account(sf::ISSUER, issuer).unwrap();
            iss.set_u32(sf::SEQUENCE, 1).unwrap();
            iss.set_u16(sf::TRANSFER_FEE, 10_000).unwrap(); // 10%
            iss.set_u64(sf::OUTSTANDING_AMOUNT, 100).unwrap();
            iss.set_u64(sf::OWNER_NODE, 0).unwrap();
            view.raw_insert(iss_k.key, &iss).unwrap();

            for (holder, bal) in [(alice, 100u64), (bob, 0u64)] {
                let mut tok = STObject::new();
                tok.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())
                    .unwrap();
                tok.set_u32(sf::FLAGS, 0).unwrap();
                tok.set_account(sf::ACCOUNT, holder).unwrap();
                tok.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
                    .unwrap();
                if bal > 0 {
                    tok.set_u64(sf::MPT_AMOUNT, bal).unwrap();
                }
                tok.set_u64(sf::OWNER_NODE, 0).unwrap();
                view.raw_insert(Keylet::mptoken(&iss_k.key, &holder).key, &tok)
                    .unwrap();
            }

            let amt = STAmount::mpt(100, false, mpt_id).unwrap();
            let mut tx = make_payment_tx(&alice_pk, alice, bob, 1, amt, TF_PARTIAL_PAYMENT);
            tx.set_amount(sf::SEND_MAX, amt).unwrap();
            let res = TransactionEngine::new()
                .apply(&mut view, &tx, ApplyFlags::PREVERIFIED_SIG)
                .unwrap();
            assert_eq!(res.ter, TER::TesSuccess);
            let bob_bal = account_holds_mpt(
                &view,
                &bob,
                &mpt_id,
                FreezeHandling::IgnoreFreeze,
                false,
                SpendableHandling::OnlyBalance,
            )
            .unwrap();
            let alice_bal = account_holds_mpt(
                &view,
                &alice,
                &mpt_id,
                FreezeHandling::IgnoreFreeze,
                false,
                SpendableHandling::OnlyBalance,
            )
            .unwrap();
            (bob_bal.mantissa(), alice_bal.mantissa())
        };

        // Pre-fixCleanup3_5_0: 100 / 1.1 rounds to 91, cost mul(91, 1.1) = 100.
        assert_eq!(setup(false), (91, 0));
        // Under fixCleanup3_5_0: floor(100 / 1.1) = 90, cost ceil(90 * 1.1) = 99.
        assert_eq!(setup(true), (90, 1));
    }

    /// MEDIUM #12: Pre-V2 MPT flags (`tfLimitQuality` -> `temINVALID_FLAG`), cross-asset
    /// `SendMax` (`temMALFORMED`), and `NO_CURRENCY` vs `badAsset()` preflight parity.
    #[test]
    fn payment_mpt_pre_v2_flags_sendmax_and_bad_asset_parity() {
        let (alice_pk, alice) = acct_kp(30);
        let (_, bob) = acct_kp(31);
        let (_, issuer) = acct_kp(32);

        let mut mpt_id = [0u8; 24];
        mpt_id[0..4].copy_from_slice(&1u32.to_be_bytes());
        mpt_id[4..24].copy_from_slice(issuer.as_bytes());
        let mpt_amt = STAmount::mpt(10, false, mpt_id).unwrap();

        let rules_v1 = Rules::from_ids([feature_ids::MP_TOKENS_V1]);
        let mut view = OpenView::genesis(rules_v1.clone(), FeeSettings::default(), false);
        add_account(&mut view, alice, 100_000_000, 1, 0);
        add_account(&mut view, bob, 100_000_000, 1, 0);

        let engine = TransactionEngine::new();

        // MPT with tfLimitQuality pre-V2 -> TemInvalidFlag.
        let tx_flag = make_payment_tx(&alice_pk, alice, bob, 1, mpt_amt, TF_LIMIT_QUALITY);
        assert_eq!(
            engine
                .apply(&mut view, &tx_flag, ApplyFlags::PREVERIFIED_SIG)
                .unwrap()
                .ter,
            TER::TemInvalidFlag
        );

        // MPT with different SendMax asset pre-V2 -> TemMalformed.
        let mut tx_sm = make_payment_tx(&alice_pk, alice, bob, 1, mpt_amt, 0);
        tx_sm
            .set_amount(sf::SEND_MAX, STAmount::xrp(100).unwrap())
            .unwrap();
        assert_eq!(
            engine
                .apply(&mut view, &tx_sm, ApplyFlags::PREVERIFIED_SIG)
                .unwrap()
                .ter,
            TER::TemMalformed
        );

        // Currency::NO_CURRENCY is allowed by preflight (not TemBadCurrency).
        let tx_no_cur = make_payment_tx(
            &alice_pk,
            alice,
            bob,
            1,
            STAmount::iou(10, 0, Currency::NO_CURRENCY, issuer).unwrap(),
            0,
        );
        let pf_ctx = PreflightContext {
            tx: &tx_no_cur,
            tx_id: Hash256::ZERO,
            rules: &rules_v1,
            flags: ApplyFlags::NONE,
            network_id: None,
            parent_batch_id: None,
        };
        assert_eq!(Payment.preflight(&pf_ctx), TER::TesSuccess);

        // Currency::BAD_CURRENCY is rejected with TemBadCurrency.
        let bad_cur_amt =
            match STAmount::iou(10, 0, Currency::from_iso("USD").unwrap(), issuer).unwrap() {
                STAmount::Iou { value, .. } => STAmount::Iou {
                    value,
                    currency: Currency::BAD_CURRENCY,
                    issuer,
                },
                _ => unreachable!(),
            };
        let tx_bad_cur = make_payment_tx(&alice_pk, alice, bob, 1, bad_cur_amt, 0);
        let pf_ctx = PreflightContext {
            tx: &tx_bad_cur,
            tx_id: Hash256::ZERO,
            rules: &rules_v1,
            flags: ApplyFlags::NONE,
            network_id: None,
            parent_batch_id: None,
        };
        assert_eq!(Payment.preflight(&pf_ctx), TER::TemBadCurrency);

        // Zero-issuer MPT is rejected with TemBadCurrency under MPTokensV2.
        let rules_v2 = Rules::from_ids([feature_ids::MP_TOKENS_V1, feature_ids::MP_TOKENS_V2]);
        let zero_mpt = STAmount::mpt(10, false, [0u8; 24]).unwrap();
        let tx_zero_mpt = make_payment_tx(&alice_pk, alice, bob, 1, zero_mpt, 0);
        let pf_ctx = PreflightContext {
            tx: &tx_zero_mpt,
            tx_id: Hash256::ZERO,
            rules: &rules_v2,
            flags: ApplyFlags::NONE,
            network_id: None,
            parent_batch_id: None,
        };
        assert_eq!(Payment.preflight(&pf_ctx), TER::TemBadCurrency);
    }

    /// Parity with `xrpld 3.5.0` (`Payment.cpp:678-779`): pre-`MPTokensV2` direct MPT partial
    /// payments do not cap delivery by sender balance or issuer `MaximumAmount`; exceeding either
    /// returns `TecPathPartial` without modifying balances.
    #[test]
    fn direct_mpt_partial_payment_pre_v2_insufficient_balance_or_cap_returns_tec_path_partial() {
        let (issuer_pk, issuer) = acct_kp(40);
        let (alice_pk, alice) = acct_kp(41);
        let (_, bob) = acct_kp(42);

        let mut mpt_id = [0u8; 24];
        mpt_id[0..4].copy_from_slice(&1u32.to_be_bytes());
        mpt_id[4..24].copy_from_slice(issuer.as_bytes());

        let mut rules = Rules::empty();
        rules.enable(feature_ids::MP_TOKENS_V1);
        rules.enable(feature_ids::FIX_CLEANUP3_5_0);
        let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
        add_account(&mut view, issuer, 100_000_000, 1, 0);
        add_account(&mut view, alice, 100_000_000, 1, 0);
        add_account(&mut view, bob, 100_000_000, 1, 0);

        let iss_k = Keylet::mptoken_issuance(&mpt_id);
        let mut iss = STObject::new();
        iss.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::MPTokenIssuance.as_u16(),
        )
        .unwrap();
        iss.set_u32(sf::FLAGS, LSF_MPT_CAN_TRANSFER).unwrap();
        iss.set_account(sf::ISSUER, issuer).unwrap();
        iss.set_u32(sf::SEQUENCE, 1).unwrap();
        iss.set_u64(sf::MAXIMUM_AMOUNT, 100).unwrap();
        iss.set_u64(sf::OUTSTANDING_AMOUNT, 60).unwrap();
        iss.set_u64(sf::OWNER_NODE, 0).unwrap();
        view.raw_insert(iss_k.key, &iss).unwrap();

        for (holder, bal) in [(alice, 60u64), (bob, 0u64)] {
            let mut tok = STObject::new();
            tok.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())
                .unwrap();
            tok.set_u32(sf::FLAGS, 0).unwrap();
            tok.set_account(sf::ACCOUNT, holder).unwrap();
            tok.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
                .unwrap();
            if bal > 0 {
                tok.set_u64(sf::MPT_AMOUNT, bal).unwrap();
            }
            tok.set_u64(sf::OWNER_NODE, 0).unwrap();
            view.raw_insert(Keylet::mptoken(&iss_k.key, &holder).key, &tok)
                .unwrap();
        }

        let engine = TransactionEngine::new();
        let amt = STAmount::mpt(100, false, mpt_id).unwrap();

        // Holder with 60 MPT attempting partial payment of 100 -> TecPathPartial.
        let tx_holder = make_payment_tx(&alice_pk, alice, bob, 1, amt, TF_PARTIAL_PAYMENT);
        let res = engine
            .apply(&mut view, &tx_holder, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res.ter, TER::TecPathPartial);

        // Issuer with 40 remaining mint capacity attempting partial payment of 100 -> TecPathPartial.
        let tx_issuer = make_payment_tx(&issuer_pk, issuer, bob, 1, amt, TF_PARTIAL_PAYMENT);
        let res = engine
            .apply(&mut view, &tx_issuer, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res.ter, TER::TecPathPartial);
    }
}
