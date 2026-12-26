//! Check transactors (`CheckCreate`, `CheckCash`, `CheckCancel`).
//!
//! Matches `rippled`'s `CheckCreate.cpp`, `CheckCash.cpp`, and `CheckCancel.cpp`.

use xrpl_codec::{
    sf, Hash192, Issue, LedgerEntryType, STAmount, STObject, MAX_IOU_EXP, MAX_IOU_MANTISSA,
};
use xrpl_crypto::AccountId;

use crate::amendments::feature_ids;
use crate::directory::{owner_dir_add, owner_dir_remove};
use crate::error::TxEngineError;
use crate::flags::{
    LSF_DEFAULT_RIPPLE, LSF_DISALLOW_INCOMING_CHECK, LSF_HIGH_AUTH, LSF_HIGH_FREEZE, LSF_LOW_AUTH,
    LSF_LOW_FREEZE, LSF_REQUIRE_AUTH,
};
use crate::helpers::{
    account_funds, account_reserve_apply, can_mpt_transfer, check_destination_and_tag,
    direct_send_no_fee, has_expired, is_frozen, is_global_frozen, is_mpt_authorized, is_mpt_frozen,
    is_mpt_global_frozen, is_pseudo_account, mpt_transfer_rate, read_account,
    trust_create_sponsored, xrp_liquid_apply, FreezeHandling, TrustCreateParams, QUALITY_ONE,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::flow::{flow, OfferCrossing};
use crate::tx::sponsor::{
    adjust_owner_count_sponsored, check_new_object_reserve, check_new_object_reserve_in_view,
    decrease_owner_count_for_object, effective_tx_reserve_sponsor, object_reserve_sponsor,
};
use crate::view::{ApplyView, PaymentSandbox, ReadView};

fn equal_tokens(a: &STAmount, b: &STAmount) -> bool {
    match (a.issue(), b.issue()) {
        (Issue::Xrp, Issue::Xrp) => true,
        (Issue::Iou { currency: c1, .. }, Issue::Iou { currency: c2, .. }) => c1 == c2,
        (Issue::Mpt { mpt_id: m1 }, Issue::Mpt { mpt_id: m2 }) => m1 == m2,
        _ => false,
    }
}

fn amount_issuer(amt: &STAmount) -> Result<AccountId, TxEngineError> {
    match amt.issue() {
        Issue::Xrp => Ok(AccountId::ZERO),
        Issue::Iou { issuer, .. } => Ok(issuer),
        Issue::Mpt { mpt_id } => Ok(AccountId::from_slice(&mpt_id[4..24])?),
    }
}

fn has_bad_currency(amt: &STAmount) -> bool {
    match amt.issue() {
        Issue::Xrp => false,
        Issue::Iou { currency, .. } => currency.is_bad_currency(),
        Issue::Mpt { mpt_id } => mpt_id[4..24] == [0u8; 20],
    }
}

fn create_mpt_for_check_cash(
    view: &mut dyn ApplyView,
    mpt_id: &[u8; 24],
    holder: &AccountId,
    sponsor: Option<AccountId>,
) -> Result<TER, TxEngineError> {
    let iss_k = Keylet::mptoken_issuance(mpt_id);
    if view.read(&iss_k)?.is_none() {
        return Ok(TER::TecObjectNotFound);
    }
    let tok_k = Keylet::mptoken(&iss_k.key, holder);
    let Some(owner_node) = owner_dir_add(view, holder, tok_k.key)? else {
        return Ok(TER::TecDirFull);
    };
    let mut sle = STObject::new();
    sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())?;
    sle.set_u32(sf::FLAGS, 0)?;
    sle.set_account(sf::ACCOUNT, *holder)?;
    sle.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(*mpt_id))?;
    sle.set_u64(sf::OWNER_NODE, owner_node)?;
    if let Some(s) = sponsor {
        sle.set_account(sf::SPONSOR, s)?;
    }
    view.insert(tok_k.key, sle)?;
    adjust_owner_count_sponsored(view, holder, sponsor.as_ref(), 1)?;
    Ok(TER::TesSuccess)
}

// ============================================================================
// CheckCreate (ttCHECK_CREATE = 16)
// ============================================================================

/// `CheckCreate` (`ttCHECK_CREATE = 16`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct CheckCreate;

impl Transactor for CheckCreate {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V2)
            && matches!(ctx.tx.get_amount(&sf::SEND_MAX), Some(STAmount::Mpt { .. }))
        {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(dst) = ctx.tx.get_account(&sf::DESTINATION) else {
            return TER::TemMalformed;
        };
        if acct == dst {
            return TER::TemRedundant;
        }

        let Some(send_max) = ctx.tx.get_amount(&sf::SEND_MAX) else {
            return TER::TemBadAmount;
        };
        if !send_max.is_legal_net() || send_max.signum() <= 0 {
            return TER::TemBadAmount;
        }
        if has_bad_currency(&send_max) {
            return TER::TemBadCurrency;
        }

        if ctx.tx.get_u32(&sf::EXPIRATION) == Some(0) {
            return TER::TemBadExpiration;
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(src_id) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(dst_id) = ctx.tx.get_account(&sf::DESTINATION) else {
            return TER::TemMalformed;
        };
        let Ok(Some(sle_dst)) = read_account(ctx.view, &dst_id) else {
            return TER::TecNoDst;
        };
        if sle_dst.is_flag(LSF_DISALLOW_INCOMING_CHECK) || is_pseudo_account(&sle_dst) {
            return TER::TecNoPermission;
        }
        let tag_ter = check_destination_and_tag(&sle_dst, ctx.tx.contains(&sf::DESTINATION_TAG));
        if !tag_ter.is_tes_success() {
            return tag_ter;
        }

        let Some(send_max) = ctx.tx.get_amount(&sf::SEND_MAX) else {
            return TER::TemBadAmount;
        };
        if !send_max.is_native() {
            match send_max.issue() {
                Issue::Xrp => {}
                Issue::Iou { currency, issuer } => {
                    match is_global_frozen(ctx.view, &issuer) {
                        Ok(true) => return TER::TecFrozen,
                        Ok(false) => {}
                        Err(_) => return TER::TefInternal,
                    }
                    if issuer != src_id {
                        match ctx
                            .view
                            .read(&Keylet::ripple_state(&src_id, &issuer, &currency))
                        {
                            Ok(Some(sle_trust)) => {
                                let flag = if issuer > src_id {
                                    LSF_HIGH_FREEZE
                                } else {
                                    LSF_LOW_FREEZE
                                };
                                if sle_trust.is_flag(flag) {
                                    return TER::TecFrozen;
                                }
                            }
                            Ok(None) => {}
                            Err(_) => return TER::TefInternal,
                        }
                    }
                    if issuer != dst_id {
                        match ctx
                            .view
                            .read(&Keylet::ripple_state(&issuer, &dst_id, &currency))
                        {
                            Ok(Some(sle_trust)) => {
                                let flag = if dst_id > issuer {
                                    LSF_HIGH_FREEZE
                                } else {
                                    LSF_LOW_FREEZE
                                };
                                if sle_trust.is_flag(flag) {
                                    return TER::TecFrozen;
                                }
                            }
                            Ok(None) => {}
                            Err(_) => return TER::TefInternal,
                        }
                    }
                }
                Issue::Mpt { mpt_id } => {
                    let Ok(issuer) = AccountId::from_slice(&mpt_id[4..24]) else {
                        return TER::TemBadMpt;
                    };
                    match is_mpt_global_frozen(ctx.view, &mpt_id) {
                        Ok(true) => return TER::TecLocked,
                        Ok(false) => {}
                        Err(_) => return TER::TefInternal,
                    }
                    if src_id != issuer {
                        match is_mpt_frozen(ctx.view, &src_id, &mpt_id) {
                            Ok(true) => return TER::TecLocked,
                            Ok(false) => {}
                            Err(_) => return TER::TefInternal,
                        }
                    }
                    if dst_id != issuer {
                        match is_mpt_frozen(ctx.view, &dst_id, &mpt_id) {
                            Ok(true) => return TER::TecLocked,
                            Ok(false) => {}
                            Err(_) => return TER::TefInternal,
                        }
                    }
                    match can_mpt_transfer(ctx.view, &mpt_id, &src_id, &dst_id) {
                        Ok(ter) if !ter.is_tes_success() => return ter,
                        Ok(_) => {}
                        Err(_) => return TER::TefInternal,
                    }
                }
            }
        }

        if has_expired(ctx.view, ctx.tx.get_u32(&sf::EXPIRATION)) {
            return TER::TecExpired;
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let dst = ctx
            .tx
            .get_account(&sf::DESTINATION)
            .ok_or(TxEngineError::MissingField("Destination"))?;
        let send_max = ctx
            .tx
            .get_amount(&sf::SEND_MAX)
            .ok_or(TxEngineError::MissingField("SendMax"))?;

        let Some(sle_src) = ctx.view.peek(&Keylet::account(&acct))? else {
            return Ok(TER::TefInternal);
        };

        let sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle_src);
        let ter = check_new_object_reserve(ctx, &sle_src, sponsor.as_ref())?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }

        let seq = ctx
            .tx
            .get_u32(&sf::SEQUENCE)
            .filter(|&s| s != 0)
            .or_else(|| ctx.tx.get_u32(&sf::TICKET_SEQUENCE))
            .unwrap_or(0);
        let check_k = Keylet::check_entry(&acct, seq);

        let mut sle_check = STObject::new();
        sle_check.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Check.as_u16())?;
        sle_check.set_u32(sf::FLAGS, 0)?;
        sle_check.set_account(sf::ACCOUNT, acct)?;
        sle_check.set_account(sf::DESTINATION, dst)?;
        sle_check.set_u32(sf::SEQUENCE, seq)?;
        sle_check.set_amount(sf::SEND_MAX, send_max)?;
        if let Some(src_tag) = ctx.tx.get_u32(&sf::SOURCE_TAG) {
            sle_check.set_u32(sf::SOURCE_TAG, src_tag)?;
        }
        if let Some(dst_tag) = ctx.tx.get_u32(&sf::DESTINATION_TAG) {
            sle_check.set_u32(sf::DESTINATION_TAG, dst_tag)?;
        }
        if let Some(inv_id) = ctx.tx.get_h256(&sf::INVOICE_ID) {
            sle_check.set_h256(sf::INVOICE_ID, inv_id)?;
        }
        if let Some(exp) = ctx.tx.get_u32(&sf::EXPIRATION) {
            sle_check.set_u32(sf::EXPIRATION, exp)?;
        }

        if dst != acct {
            let Some(dst_node) = owner_dir_add(ctx.view, &dst, check_k.key)? else {
                return Ok(TER::TecDirFull);
            };
            sle_check.set_u64(sf::DESTINATION_NODE, dst_node)?;
        }

        let Some(owner_node) = owner_dir_add(ctx.view, &acct, check_k.key)? else {
            return Ok(TER::TecDirFull);
        };
        sle_check.set_u64(sf::OWNER_NODE, owner_node)?;

        if let Some(sponsor) = sponsor {
            sle_check.set_account(sf::SPONSOR, sponsor)?;
        }
        ctx.view.insert(check_k.key, sle_check)?;
        adjust_owner_count_sponsored(ctx.view, &acct, sponsor.as_ref(), 1)?;

        Ok(TER::TesSuccess)
    }
}

// ============================================================================
// CheckCash (ttCHECK_CASH = 17)
// ============================================================================

/// `CheckCash` (`ttCHECK_CASH = 17`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct CheckCash;

impl Transactor for CheckCash {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V2)
            && (matches!(ctx.tx.get_amount(&sf::AMOUNT), Some(STAmount::Mpt { .. }))
                || matches!(
                    ctx.tx.get_amount(&sf::DELIVER_MIN),
                    Some(STAmount::Mpt { .. })
                ))
        {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(check_id) = ctx.tx.get_h256(&sf::CHECK_ID) else {
            return TER::TemMalformed;
        };
        if ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_3_0) && check_id.is_zero() {
            return TER::TemMalformed;
        }

        let opt_amount = ctx.tx.get_amount(&sf::AMOUNT);
        let opt_deliver_min = ctx.tx.get_amount(&sf::DELIVER_MIN);
        if opt_amount.is_some() == opt_deliver_min.is_some() {
            return TER::TemMalformed;
        }

        let value = opt_amount.or(opt_deliver_min).expect("checked");
        if !value.is_legal_net() || value.signum() <= 0 {
            return TER::TemBadAmount;
        }
        if has_bad_currency(&value) {
            return TER::TemBadCurrency;
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(check_id) = ctx.tx.get_h256(&sf::CHECK_ID) else {
            return TER::TemMalformed;
        };
        let Ok(Some(sle_check)) = ctx
            .view
            .read(&Keylet::new(check_id, LedgerEntryType::Check))
        else {
            return TER::TecNoEntry;
        };

        let Some(dst_id) = sle_check.get_account(&sf::DESTINATION) else {
            return TER::TefBadLedger;
        };
        if ctx.tx.get_account(&sf::ACCOUNT) != Some(dst_id) {
            return TER::TecNoPermission;
        }
        let Some(src_id) = sle_check.get_account(&sf::ACCOUNT) else {
            return TER::TefBadLedger;
        };
        if src_id == dst_id {
            return TER::TecInternal;
        }

        let (Ok(Some(_sle_src)), Ok(Some(sle_dst))) = (
            read_account(ctx.view, &src_id),
            read_account(ctx.view, &dst_id),
        ) else {
            return TER::TecNoEntry;
        };

        let tag_ter = check_destination_and_tag(&sle_dst, sle_check.contains(&sf::DESTINATION_TAG));
        if !tag_ter.is_tes_success() {
            return tag_ter;
        }

        if has_expired(ctx.view, sle_check.get_u32(&sf::EXPIRATION)) {
            return TER::TecExpired;
        }

        let Some(value) = ctx
            .tx
            .get_amount(&sf::AMOUNT)
            .or_else(|| ctx.tx.get_amount(&sf::DELIVER_MIN))
        else {
            return TER::TemMalformed;
        };
        let Some(send_max) = sle_check.get_amount(&sf::SEND_MAX) else {
            return TER::TefBadLedger;
        };
        if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0) && !send_max.is_legal_mpt() {
            return TER::TefBadLedger;
        }

        if !equal_tokens(&value, &send_max) {
            return TER::TemMalformed;
        }
        let Ok(val_issuer) = amount_issuer(&value) else {
            return TER::TemMalformed;
        };
        let Ok(sm_issuer) = amount_issuer(&send_max) else {
            return TER::TefBadLedger;
        };
        if val_issuer != sm_issuer {
            return TER::TemMalformed;
        }
        if value > send_max {
            return TER::TecPathPartial;
        }

        let sb = PaymentSandbox::from_read_view(ctx.view, ctx.flags);
        let Ok(mut available) = account_funds(&sb, &src_id, &value, FreezeHandling::ZeroIfFrozen)
        else {
            return TER::TefInternal;
        };
        if value.is_native() && !sle_check.contains(&sf::SPONSOR) {
            let Ok(inc) = STAmount::xrp(ctx.view.fees().reserve_increment_drops) else {
                return TER::TefInternal;
            };
            let Ok(sum) = available.add(&inc) else {
                return TER::TefInternal;
            };
            available = sum;
        }
        if value > available {
            return TER::TecPathPartial;
        }

        if !value.is_native() && val_issuer != dst_id {
            match value.issue() {
                Issue::Xrp => {}
                Issue::Iou { currency, issuer } => {
                    let Ok(Some(sle_issuer)) = read_account(ctx.view, &issuer) else {
                        return TER::TecNoIssuer;
                    };
                    let Ok(sle_tl) = ctx
                        .view
                        .read(&Keylet::ripple_state(&dst_id, &issuer, &currency))
                    else {
                        return TER::TefInternal;
                    };
                    if sle_issuer.is_flag(LSF_REQUIRE_AUTH) {
                        let Some(tl) = sle_tl else {
                            return TER::TecNoAuth;
                        };
                        let auth_flag = if dst_id > issuer {
                            LSF_LOW_AUTH
                        } else {
                            LSF_HIGH_AUTH
                        };
                        if !tl.is_flag(auth_flag) {
                            return TER::TecNoAuth;
                        }
                    }
                    match is_frozen(ctx.view, &dst_id, &currency, &issuer) {
                        Ok(true) => return TER::TecFrozen,
                        Ok(false) => {}
                        Err(_) => return TER::TefInternal,
                    }
                }
                Issue::Mpt { mpt_id } => {
                    if !matches!(read_account(ctx.view, &val_issuer), Ok(Some(_))) {
                        return TER::TecNoIssuer;
                    }
                    match is_mpt_authorized(ctx.view, &dst_id, &mpt_id, true) {
                        Ok(ter) if !ter.is_tes_success() => return ter,
                        Ok(_) => {}
                        Err(_) => return TER::TefInternal,
                    }
                    match is_mpt_frozen(ctx.view, &dst_id, &mpt_id) {
                        Ok(true) => return TER::TecLocked,
                        Ok(false) => {}
                        Err(_) => return TER::TefInternal,
                    }
                    match can_mpt_transfer(ctx.view, &mpt_id, &src_id, &dst_id) {
                        Ok(ter) if !ter.is_tes_success() => return ter,
                        Ok(_) => {}
                        Err(_) => return TER::TefInternal,
                    }
                }
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let check_id = ctx
            .tx
            .get_h256(&sf::CHECK_ID)
            .ok_or(TxEngineError::MissingField("CheckID"))?;
        let check_k = Keylet::new(check_id, LedgerEntryType::Check);

        let mut psb = PaymentSandbox::new(ctx.view);

        let Some(mut sle_check) = psb.peek(&check_k)? else {
            return Ok(TER::TecFailedProcessing);
        };
        let Some(src_id) = sle_check.get_account(&sf::ACCOUNT) else {
            return Ok(TER::TecFailedProcessing);
        };
        if !psb.exists(&Keylet::account(&src_id))? || !psb.exists(&Keylet::account(&acct))? {
            return Ok(TER::TecFailedProcessing);
        }

        let sponsored = object_reserve_sponsor(&psb, &sle_check)?.is_some();
        let opt_deliver_min = ctx.tx.get_amount(&sf::DELIVER_MIN);

        if src_id != acct {
            let send_max = sle_check
                .get_amount(&sf::SEND_MAX)
                .ok_or(TxEngineError::MissingField("SendMax"))?;

            if send_max.is_native() {
                let src_liquid_drops =
                    xrp_liquid_apply(&psb, &src_id, if sponsored { 0 } else { -1 })?;
                let src_liquid = STAmount::xrp(src_liquid_drops)?;
                let xrp_deliver = if let Some(dm) = opt_deliver_min {
                    let capped = if send_max < src_liquid {
                        send_max
                    } else {
                        src_liquid
                    };
                    if dm > capped {
                        dm
                    } else {
                        capped
                    }
                } else {
                    ctx.tx
                        .get_amount(&sf::AMOUNT)
                        .ok_or(TxEngineError::MissingField("Amount"))?
                };

                if src_liquid < xrp_deliver {
                    return Ok(TER::TecUnfundedPayment);
                }
                if opt_deliver_min.is_some() {
                    psb.set_delivered_amount(Some(xrp_deliver));
                }
                let ter = direct_send_no_fee(&mut psb, &src_id, &acct, &xrp_deliver)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            } else {
                let flow_deliver = if let Some(dm) = opt_deliver_min {
                    match dm.issue() {
                        Issue::Xrp => unreachable!("non-native check"),
                        Issue::Iou { currency, issuer } => STAmount::iou_from_u64(
                            MAX_IOU_MANTISSA / 2,
                            i32::from(MAX_IOU_EXP),
                            false,
                            currency,
                            issuer,
                        )?,
                        Issue::Mpt { mpt_id } => {
                            let issuer = AccountId::from_slice(&mpt_id[4..24])?;
                            let mut max_deliver = send_max.mantissa();
                            if src_id != issuer && acct != issuer {
                                let rate = mpt_transfer_rate(&psb, &mpt_id)?;
                                max_deliver = ((u128::from(max_deliver) * u128::from(QUALITY_ONE))
                                    / u128::from(rate))
                                    as u64;
                            }
                            STAmount::mpt(max_deliver, false, mpt_id)?
                        }
                    }
                } else {
                    ctx.tx
                        .get_amount(&sf::AMOUNT)
                        .ok_or(TxEngineError::MissingField("Amount"))?
                };

                let deliver_issuer = amount_issuer(&flow_deliver)?;
                let mut saved_limit_info: Option<(Keylet, bool, STAmount)> = None;

                match flow_deliver.issue() {
                    Issue::Xrp => {}
                    Issue::Iou { currency, .. } => {
                        if !(deliver_issuer == acct
                            && psb.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0))
                        {
                            let truster = if deliver_issuer == acct { src_id } else { acct };
                            let tl_k = Keylet::ripple_state(&truster, &deliver_issuer, &currency);
                            let dest_low = deliver_issuer > acct;

                            if !psb.exists(&tl_k)? {
                                let Some(sle_dst) = psb.peek(&Keylet::account(&acct))? else {
                                    return Ok(TER::TecFailedProcessing);
                                };
                                let sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle_dst);
                                if sponsor.is_some() {
                                    let ter = check_new_object_reserve_in_view(
                                        &psb,
                                        ctx.tx,
                                        ctx.pre_fee_balance,
                                        &sle_dst,
                                        sponsor.as_ref(),
                                        1,
                                    )?;
                                    if !ter.is_tes_success() {
                                        return Ok(if ter == TER::TecInsufficientReserve {
                                            TER::TecNoLineInsufReserve
                                        } else {
                                            ter
                                        });
                                    }
                                } else {
                                    let reserve = account_reserve_apply(&psb, &sle_dst, 1);
                                    if ctx.pre_fee_balance < reserve {
                                        return Ok(TER::TecNoLineInsufReserve);
                                    }
                                }
                                let zero_bal = STAmount::zero_iou(currency, AccountId::NO_ACCOUNT)?;
                                let zero_lim = STAmount::zero_iou(currency, acct)?;
                                let no_ripple = !sle_dst.is_flag(LSF_DEFAULT_RIPPLE);
                                let ter = trust_create_sponsored(
                                    &mut psb,
                                    &TrustCreateParams {
                                        src: deliver_issuer,
                                        dst: acct,
                                        currency,
                                        balance: zero_bal,
                                        limit: zero_lim,
                                        auth: false,
                                        no_ripple,
                                        freeze: false,
                                        deep_freeze: false,
                                        quality_in: 0,
                                        quality_out: 0,
                                    },
                                    sponsor.as_ref(),
                                )?;
                                if !ter.is_tes_success() {
                                    return Ok(ter);
                                }
                            }

                            let Some(mut sle_tl) = psb.peek(&tl_k)? else {
                                return Ok(TER::TecNoLine);
                            };
                            let limit_field = if dest_low {
                                &sf::LOW_LIMIT
                            } else {
                                &sf::HIGH_LIMIT
                            };
                            let saved_limit = sle_tl
                                .get_amount(limit_field)
                                .ok_or(TxEngineError::MissingField(limit_field.name))?;
                            let limit_iss = match saved_limit.issue() {
                                Issue::Iou { issuer, .. } => issuer,
                                _ => AccountId::ZERO,
                            };
                            let big_limit = STAmount::iou_from_u64(
                                MAX_IOU_MANTISSA,
                                i32::from(MAX_IOU_EXP),
                                false,
                                currency,
                                limit_iss,
                            )?;
                            sle_tl.set_amount(*limit_field, big_limit)?;
                            psb.update(tl_k.key, sle_tl)?;
                            saved_limit_info = Some((tl_k, dest_low, saved_limit));
                        }
                    }
                    Issue::Mpt { mpt_id } => {
                        if acct != deliver_issuer {
                            let iss_k = Keylet::mptoken_issuance(&mpt_id);
                            let tok_k = Keylet::mptoken(&iss_k.key, &acct);
                            if !psb.exists(&tok_k)? {
                                let Some(sle_dst) = psb.peek(&Keylet::account(&acct))? else {
                                    return Ok(TER::TecFailedProcessing);
                                };
                                let sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle_dst);
                                if sponsor.is_some() {
                                    let ter = check_new_object_reserve_in_view(
                                        &psb,
                                        ctx.tx,
                                        ctx.pre_fee_balance,
                                        &sle_dst,
                                        sponsor.as_ref(),
                                        1,
                                    )?;
                                    if !ter.is_tes_success() {
                                        return Ok(ter);
                                    }
                                } else {
                                    let reserve = account_reserve_apply(&psb, &sle_dst, 1);
                                    if ctx.pre_fee_balance < reserve {
                                        return Ok(TER::TecInsufficientReserve);
                                    }
                                }
                                let ter =
                                    create_mpt_for_check_cash(&mut psb, &mpt_id, &acct, sponsor)?;
                                if !ter.is_tes_success() {
                                    return Ok(ter);
                                }
                            }
                        }
                    }
                }

                let rc = flow(
                    &mut psb,
                    flow_deliver,
                    src_id,
                    acct,
                    None,
                    true,
                    opt_deliver_min.is_some(),
                    true,
                    OfferCrossing::No,
                    None,
                    Some(send_max),
                    None,
                )?;

                if let Some((tl_k, dest_low, saved_limit)) = saved_limit_info {
                    if let Some(mut sle_tl) = psb.peek(&tl_k)? {
                        let limit_field = if dest_low {
                            sf::LOW_LIMIT
                        } else {
                            sf::HIGH_LIMIT
                        };
                        sle_tl.set_amount(limit_field, saved_limit)?;
                        psb.update(tl_k.key, sle_tl)?;
                    }
                }

                if !rc.ter.is_tes_success() {
                    return Ok(rc.ter);
                }

                if let Some(dm) = opt_deliver_min {
                    if rc.actual_out < dm {
                        return Ok(TER::TecPathPartial);
                    }
                }
                psb.set_delivered_amount(Some(rc.actual_out));

                sle_check = psb
                    .peek(&check_k)?
                    .ok_or(TxEngineError::MissingField("Check"))?;
            }
        }

        if src_id != acct {
            let dst_node = sle_check.get_u64(&sf::DESTINATION_NODE).unwrap_or(0);
            if !owner_dir_remove(&mut psb, &acct, dst_node, &check_k.key, true)? {
                return Ok(TER::TefBadLedger);
            }
        }

        let owner_node = sle_check.get_u64(&sf::OWNER_NODE).unwrap_or(0);
        if !owner_dir_remove(&mut psb, &src_id, owner_node, &check_k.key, true)? {
            return Ok(TER::TefBadLedger);
        }

        decrease_owner_count_for_object(&mut psb, &src_id, &sle_check, 1)?;
        psb.erase(check_k.key, sle_check)?;
        psb.into_commit().apply_to_parent(ctx.view)?;

        Ok(TER::TesSuccess)
    }
}

// ============================================================================
// CheckCancel (ttCHECK_CANCEL = 18)
// ============================================================================

/// `CheckCancel` (`ttCHECK_CANCEL = 18`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct CheckCancel;

impl Transactor for CheckCancel {
    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(check_id) = ctx.tx.get_h256(&sf::CHECK_ID) else {
            return TER::TemMalformed;
        };
        if ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_3_0) && check_id.is_zero() {
            return TER::TemMalformed;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(check_id) = ctx.tx.get_h256(&sf::CHECK_ID) else {
            return TER::TemMalformed;
        };
        let Ok(Some(sle_check)) = ctx
            .view
            .read(&Keylet::new(check_id, LedgerEntryType::Check))
        else {
            return TER::TecNoEntry;
        };

        if !has_expired(ctx.view, sle_check.get_u32(&sf::EXPIRATION)) {
            let acct = ctx.tx.get_account(&sf::ACCOUNT);
            if acct != sle_check.get_account(&sf::ACCOUNT)
                && acct != sle_check.get_account(&sf::DESTINATION)
            {
                return TER::TecNoPermission;
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let check_id = ctx
            .tx
            .get_h256(&sf::CHECK_ID)
            .ok_or(TxEngineError::MissingField("CheckID"))?;
        let check_k = Keylet::new(check_id, LedgerEntryType::Check);
        let Some(sle_check) = ctx.view.peek(&check_k)? else {
            return Ok(TER::TecNoEntry);
        };

        let src_id = sle_check
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let dst_id = sle_check
            .get_account(&sf::DESTINATION)
            .ok_or(TxEngineError::MissingField("Destination"))?;

        if src_id != dst_id {
            let dst_node = sle_check.get_u64(&sf::DESTINATION_NODE).unwrap_or(0);
            if !owner_dir_remove(ctx.view, &dst_id, dst_node, &check_k.key, true)? {
                return Ok(TER::TefBadLedger);
            }
        }

        let owner_node = sle_check.get_u64(&sf::OWNER_NODE).unwrap_or(0);
        if !owner_dir_remove(ctx.view, &src_id, owner_node, &check_k.key, true)? {
            return Ok(TER::TefBadLedger);
        }

        decrease_owner_count_for_object(ctx.view, &src_id, &sle_check, 1)?;
        ctx.view.erase(check_k.key, sle_check)?;

        Ok(TER::TesSuccess)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amendments::Rules;
    use crate::apply_transaction;
    use crate::fees::FeeSettings;
    use crate::flags::ApplyFlags;
    use crate::helpers::create_account_root;
    use crate::transactor::SPF_SPONSOR_RESERVE;
    use crate::view::OpenView;
    use xrpl_codec::{sign_transaction, Currency, TransactionType};
    use xrpl_crypto::{KeyType, PublicKey, SecretKey, Seed};

    fn acct(tag: u8) -> (PublicKey, SecretKey, AccountId) {
        let seed = Seed::from_passphrase(&format!("check-spon-{tag}"));
        let (apk, ask) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
        let id = apk.account_id();
        (apk.0, ask.as_secret_key().clone(), id)
    }

    fn apply_tx(
        view: &mut OpenView,
        sender: AccountId,
        pk: &PublicKey,
        sk: &SecretKey,
        mut tx: STObject,
    ) -> TER {
        let seq = read_account(view, &sender)
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE)
            .unwrap();
        tx.set_account(sf::ACCOUNT, sender).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        sign_transaction(&mut tx, pk, sk).unwrap();
        apply_transaction(view, tx, ApplyFlags::NONE).unwrap().ter
    }

    #[test]
    fn sponsored_check_cash_iou_sets_side_sponsor_and_adjusts_counts() {
        let (issuer_pk, issuer_sk, issuer) = acct(1);
        let (sender_pk, sender_sk, sender) = acct(2);
        let (recip_pk, recip_sk, recip) = acct(3);
        let (sponsor_pk, sponsor_sk, sponsor) = acct(4);

        let rules = Rules::from_ids([feature_ids::SPONSOR]);
        let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
        view.header_mut().ledger_seq = 2;
        let start = 200_000_000u64;
        for id in [issuer, sender, recip, sponsor] {
            view.raw_insert(
                Keylet::account(&id).key,
                &create_account_root(id, start, 1).unwrap(),
            )
            .unwrap();
        }
        // Enable DefaultRipple on issuer so sender -> issuer -> recip IOU check payment can ripple.
        let mut issuer_sle = read_account(&view, &issuer).unwrap().unwrap();
        issuer_sle.set_u32(sf::FLAGS, LSF_DEFAULT_RIPPLE).unwrap();
        view.raw_replace(Keylet::account(&issuer).key, &issuer_sle)
            .unwrap();

        let usd = Currency::from_iso("USD").unwrap();
        // Sender sets trustline to issuer and receives 100 USD.
        let mut ts = STObject::new();
        ts.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet.as_u16())
            .unwrap();
        ts.set_amount(
            sf::LIMIT_AMOUNT,
            STAmount::iou_from_u64(1_000, 0, false, usd, issuer).unwrap(),
        )
        .unwrap();
        assert_eq!(
            apply_tx(&mut view, sender, &sender_pk, &sender_sk, ts),
            TER::TesSuccess
        );

        let mut pay = STObject::new();
        pay.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        pay.set_account(sf::DESTINATION, sender).unwrap();
        pay.set_amount(
            sf::AMOUNT,
            STAmount::iou_from_u64(100, 0, false, usd, issuer).unwrap(),
        )
        .unwrap();
        assert_eq!(
            apply_tx(&mut view, issuer, &issuer_pk, &issuer_sk, pay),
            TER::TesSuccess
        );

        // Sender creates a 50 USD Check for recip.
        let sender_seq = read_account(&view, &sender)
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE)
            .unwrap();
        let check_k = Keylet::check_entry(&sender, sender_seq);
        let mut chk = STObject::new();
        chk.set_u16(sf::TRANSACTION_TYPE, TransactionType::CheckCreate.as_u16())
            .unwrap();
        chk.set_account(sf::DESTINATION, recip).unwrap();
        chk.set_amount(
            sf::SEND_MAX,
            STAmount::iou_from_u64(50, 0, false, usd, issuer).unwrap(),
        )
        .unwrap();
        assert_eq!(
            apply_tx(&mut view, sender, &sender_pk, &sender_sk, chk),
            TER::TesSuccess
        );

        // Clamp recip to base reserve + 10 drops fee (cannot pay 1-object trustline reserve).
        let base_res = view.fees().reserve_base_drops;
        let mut recip_sle = read_account(&view, &recip).unwrap().unwrap();
        recip_sle
            .set_amount(sf::BALANCE, STAmount::xrp(base_res + 10).unwrap())
            .unwrap();
        view.raw_replace(Keylet::account(&recip).key, &recip_sle)
            .unwrap();

        let mut cash_plain = STObject::new();
        cash_plain
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::CheckCash.as_u16())
            .unwrap();
        cash_plain.set_h256(sf::CHECK_ID, check_k.key).unwrap();
        cash_plain
            .set_amount(
                sf::AMOUNT,
                STAmount::iou_from_u64(50, 0, false, usd, issuer).unwrap(),
            )
            .unwrap();
        assert_eq!(
            apply_tx(&mut view, recip, &recip_pk, &recip_sk, cash_plain.clone()),
            TER::TecNoLineInsufReserve
        );

        // Grant reserve sponsorship for 1 object; check sponsor reserve check first.
        let mut grant = STObject::new();
        grant
            .set_u16(
                sf::TRANSACTION_TYPE,
                TransactionType::SponsorshipSet.as_u16(),
            )
            .unwrap();
        grant.set_account(sf::SPONSEE, recip).unwrap();
        grant.set_i32(sf::REMAINING_OWNER_COUNT_DELTA, 1).unwrap();
        assert_eq!(
            apply_tx(&mut view, sponsor, &sponsor_pk, &sponsor_sk, grant),
            TER::TesSuccess
        );

        let spon_req = view.fees().account_reserve(2, 1); // agreement + recip trustline
        let mut spon_sle = read_account(&view, &sponsor).unwrap().unwrap();
        spon_sle
            .set_amount(sf::BALANCE, STAmount::xrp(spon_req - 1).unwrap())
            .unwrap();
        view.raw_replace(Keylet::account(&sponsor).key, &spon_sle)
            .unwrap();
        let mut recip_sle = read_account(&view, &recip).unwrap().unwrap();
        recip_sle
            .set_amount(sf::BALANCE, STAmount::xrp(base_res + 10).unwrap())
            .unwrap();
        view.raw_replace(Keylet::account(&recip).key, &recip_sle)
            .unwrap();

        let mut cash_spon = cash_plain;
        cash_spon.set_account(sf::SPONSOR, sponsor).unwrap();
        cash_spon
            .set_u32(sf::SPONSOR_FLAGS, SPF_SPONSOR_RESERVE)
            .unwrap();
        assert_eq!(
            apply_tx(&mut view, recip, &recip_pk, &recip_sk, cash_spon.clone()),
            TER::TecNoLineInsufReserve
        );

        // Fund sponsor to exact reserve requirement; sponsored CheckCash succeeds and sets
        // LOW_SPONSOR / HIGH_SPONSOR and updates sponsored owner counts.
        let mut spon_sle = read_account(&view, &sponsor).unwrap().unwrap();
        spon_sle
            .set_amount(sf::BALANCE, STAmount::xrp(spon_req).unwrap())
            .unwrap();
        view.raw_replace(Keylet::account(&sponsor).key, &spon_sle)
            .unwrap();
        let mut recip_sle = read_account(&view, &recip).unwrap().unwrap();
        recip_sle
            .set_amount(sf::BALANCE, STAmount::xrp(base_res + 10).unwrap())
            .unwrap();
        view.raw_replace(Keylet::account(&recip).key, &recip_sle)
            .unwrap();

        assert_eq!(
            apply_tx(&mut view, recip, &recip_pk, &recip_sk, cash_spon),
            TER::TesSuccess
        );

        let tl = view
            .read(&Keylet::ripple_state(&recip, &issuer, &usd))
            .unwrap()
            .unwrap();
        let sponsor_field = if recip < issuer {
            sf::LOW_SPONSOR
        } else {
            sf::HIGH_SPONSOR
        };
        assert_eq!(tl.get_account(&sponsor_field), Some(sponsor));
        let recip_after = read_account(&view, &recip).unwrap().unwrap();
        assert_eq!(recip_after.get_u32(&sf::OWNER_COUNT), Some(1));
        assert_eq!(recip_after.get_u32(&sf::SPONSORED_OWNER_COUNT), Some(1));
        let spon_after = read_account(&view, &sponsor).unwrap().unwrap();
        assert_eq!(spon_after.get_u32(&sf::SPONSORING_OWNER_COUNT), Some(1));
        let agree = view
            .read(&Keylet::sponsorship(&sponsor, &recip))
            .unwrap()
            .unwrap();
        assert!(!agree.contains(&sf::REMAINING_OWNER_COUNT));
    }

    /// MEDIUM #12: `CheckCreate` / `CheckCash` allow `Currency::NO_CURRENCY`, reject
    /// `Currency::BAD_CURRENCY`, and reject zero-issuer MPT (`badAsset()` parity).
    #[test]
    fn check_bad_asset_vs_no_currency_parity() {
        use xrpl_codec::Currency;
        use xrpl_crypto::Hash256;

        let (_, _, alice) = acct(81);
        let (_, _, bob) = acct(82);
        let (_, _, issuer) = acct(83);
        let rules = Rules::from_ids([feature_ids::MP_TOKENS_V1, feature_ids::MP_TOKENS_V2]);

        let mk_create = |amt: STAmount| {
            let mut tx = STObject::new();
            tx.set_u16(
                sf::TRANSACTION_TYPE,
                xrpl_codec::TransactionType::CheckCreate.as_u16(),
            )
            .unwrap();
            tx.set_account(sf::ACCOUNT, alice).unwrap();
            tx.set_account(sf::DESTINATION, bob).unwrap();
            tx.set_amount(sf::SEND_MAX, amt).unwrap();
            tx
        };

        let tx_no_cur = mk_create(STAmount::iou(10, 0, Currency::NO_CURRENCY, issuer).unwrap());
        assert_eq!(
            CheckCreate.preflight(&PreflightContext {
                tx: &tx_no_cur,
                tx_id: Hash256::ZERO,
                rules: &rules,
                flags: crate::flags::ApplyFlags::NONE,
                network_id: None,
                parent_batch_id: None,
            }),
            TER::TesSuccess
        );

        let bad_cur_amt =
            match STAmount::iou(10, 0, Currency::from_iso("USD").unwrap(), issuer).unwrap() {
                STAmount::Iou { value, .. } => STAmount::Iou {
                    value,
                    currency: Currency::BAD_CURRENCY,
                    issuer,
                },
                _ => unreachable!(),
            };
        let tx_bad_cur = mk_create(bad_cur_amt);
        assert_eq!(
            CheckCreate.preflight(&PreflightContext {
                tx: &tx_bad_cur,
                tx_id: Hash256::ZERO,
                rules: &rules,
                flags: crate::flags::ApplyFlags::NONE,
                network_id: None,
                parent_batch_id: None,
            }),
            TER::TemBadCurrency
        );

        let tx_zero_mpt = mk_create(STAmount::mpt(10, false, [0u8; 24]).unwrap());
        assert_eq!(
            CheckCreate.preflight(&PreflightContext {
                tx: &tx_zero_mpt,
                tx_id: Hash256::ZERO,
                rules: &rules,
                flags: crate::flags::ApplyFlags::NONE,
                network_id: None,
                parent_batch_id: None,
            }),
            TER::TemBadCurrency
        );

        let mut tx_cash_zero_mpt = STObject::new();
        tx_cash_zero_mpt
            .set_u16(
                sf::TRANSACTION_TYPE,
                xrpl_codec::TransactionType::CheckCash.as_u16(),
            )
            .unwrap();
        tx_cash_zero_mpt.set_account(sf::ACCOUNT, bob).unwrap();
        tx_cash_zero_mpt
            .set_h256(sf::CHECK_ID, Hash256([1u8; 32]))
            .unwrap();
        tx_cash_zero_mpt
            .set_amount(sf::AMOUNT, STAmount::mpt(10, false, [0u8; 24]).unwrap())
            .unwrap();
        assert_eq!(
            CheckCash.preflight(&PreflightContext {
                tx: &tx_cash_zero_mpt,
                tx_id: Hash256::ZERO,
                rules: &rules,
                flags: crate::flags::ApplyFlags::NONE,
                network_id: None,
                parent_batch_id: None,
            }),
            TER::TemBadCurrency
        );
    }
}
