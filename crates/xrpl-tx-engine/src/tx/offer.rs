//! `OfferCreate` (`ttOFFER_CREATE = 7`) and `OfferCancel` (`ttOFFER_CANCEL = 8`)
//! transactor implementations.
//!
//! Matches `rippled`'s `OfferCreate.h/.cpp` and `OfferCancel.h/.cpp`.

use xrpl_codec::{
    sf, Currency, Issue, LedgerEntryType, PathSet, PathStep, STAmount, STArray, STObject,
    K_MAX_MP_TOKEN_AMOUNT, K_MAX_NATIVE_N, MAX_IOU_EXP, MAX_IOU_MANTISSA,
};
use xrpl_crypto::{AccountId, Hash256};

use crate::amendments::feature_ids;
use crate::directory::{adjust_owner_count, book_dir_add, owner_dir_add};
use crate::error::TxEngineError;
use crate::flags::{
    ApplyFlags, LSF_HIGH_AUTH, LSF_HIGH_DEEP_FREEZE, LSF_HYBRID, LSF_LOW_AUTH, LSF_LOW_DEEP_FREEZE,
    LSF_PASSIVE, LSF_REQUIRE_AUTH, LSF_SELL, TF_FILL_OR_KILL, TF_HYBRID, TF_IMMEDIATE_OR_CANCEL,
    TF_OFFER_CREATE_MASK, TF_PASSIVE, TF_SELL,
};
use crate::helpers::{
    account_funds, account_reserve_read, can_mpt_trade, divide_rate, is_global_frozen,
    is_mpt_authorized, is_mpt_frozen, is_mpt_global_frozen, mpt_transfer_rate, multiply_rate,
    offer_delete, read_account, transfer_rate, FreezeHandling, QUALITY_ONE,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::flow::{account_in_domain, flow, OfferCrossing, Quality, K_MAX_TICK_SIZE};
use crate::view::{ApplyView, PaymentSandbox, ReadView, Sandbox};

/// `OfferCancel` (`ttOFFER_CANCEL = 8`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct OfferCancel;

impl Transactor for OfferCancel {
    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_u32(&sf::OFFER_SEQUENCE).unwrap_or(0) == 0 {
            return TER::TemBadSequence;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let offer_seq = ctx.tx.get_u32(&sf::OFFER_SEQUENCE).unwrap_or(0);
        let Ok(Some(sle)) = read_account(ctx.view, &acct) else {
            return TER::TerNoAccount;
        };
        if sle.get_u32(&sf::SEQUENCE).unwrap_or(0) <= offer_seq {
            return TER::TemBadSequence;
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let offer_seq = ctx
            .tx
            .get_u32(&sf::OFFER_SEQUENCE)
            .ok_or(TxEngineError::MissingField("OfferSequence"))?;

        let offer_k = Keylet::offer(&acct, offer_seq);
        if let Some(sle_offer) = ctx.view.peek(&offer_k)? {
            offer_delete(ctx.view, offer_k.key, sle_offer)
        } else {
            Ok(TER::TesSuccess)
        }
    }
}

/// `OfferCreate` (`ttOFFER_CREATE = 7`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct OfferCreate;

fn check_accept_asset(
    view: &dyn ReadView,
    flags: ApplyFlags,
    acct: &AccountId,
    issue: &Issue,
) -> Result<TER, TxEngineError> {
    let (currency, issuer) = match *issue {
        Issue::Xrp => return Ok(TER::TesSuccess),
        Issue::Mpt { mpt_id } => {
            let issuer = AccountId::from_slice(&mpt_id[4..24])?;
            if read_account(view, &issuer)?.is_none() {
                return Ok(if flags.contains(ApplyFlags::RETRY) {
                    TER::TerNoAccount
                } else {
                    TER::TecNoIssuer
                });
            }
            if issuer == *acct {
                return Ok(TER::TesSuccess);
            }
            let auth = is_mpt_authorized(view, acct, &mpt_id, true)?;
            if !auth.is_tes_success() {
                return Ok(auth);
            }
            if is_mpt_frozen(view, acct, &mpt_id)? {
                return Ok(TER::TecLocked);
            }
            return Ok(TER::TesSuccess);
        }
        Issue::Iou { currency, issuer } => (currency, issuer),
    };
    let Some(issuer_sle) = read_account(view, &issuer)? else {
        return Ok(if flags.contains(ApplyFlags::RETRY) {
            TER::TerNoAccount
        } else {
            TER::TecNoIssuer
        });
    };
    if issuer == *acct {
        return Ok(TER::TesSuccess);
    }
    let trust_line = view.read(&Keylet::ripple_state(acct, &issuer, &currency))?;
    if issuer_sle.is_flag(LSF_REQUIRE_AUTH) {
        let Some(ref line) = trust_line else {
            return Ok(if flags.contains(ApplyFlags::RETRY) {
                TER::TerNoLine
            } else {
                TER::TecNoLine
            });
        };
        let auth_flag = if *acct > issuer {
            LSF_LOW_AUTH
        } else {
            LSF_HIGH_AUTH
        };
        if !line.is_flag(auth_flag) {
            return Ok(if flags.contains(ApplyFlags::RETRY) {
                TER::TerNoAuth
            } else {
                TER::TecNoAuth
            });
        }
    }
    if !crate::tx::amm::check_amm_lpt_auth(view, &issuer, acct)?.is_tes_success() {
        return Ok(if flags.contains(ApplyFlags::RETRY) {
            TER::TerNoAuth
        } else {
            TER::TecNoAuth
        });
    }
    if let Some(line) = trust_line {
        if line.is_flag(LSF_LOW_DEEP_FREEZE) || line.is_flag(LSF_HIGH_DEEP_FREEZE) {
            return Ok(TER::TecFrozen);
        }
    }
    Ok(TER::TesSuccess)
}

fn read_tick_size(view: &dyn ReadView, issuer: &AccountId) -> Result<u8, TxEngineError> {
    let Some(sle) = read_account(view, issuer)? else {
        return Ok(K_MAX_TICK_SIZE);
    };
    match sle.get_u8(&sf::TICK_SIZE) {
        Some(t) if t > 0 => Ok(t),
        _ => Ok(K_MAX_TICK_SIZE),
    }
}

fn replay_unfunded_deletes(
    view: &mut dyn ApplyView,
    keys: &[Hash256],
) -> Result<TER, TxEngineError> {
    for &key in keys {
        if let Some(sle) = view.peek(&Keylet::offer_by_key(key))? {
            let ter = offer_delete(view, key, sle)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        }
    }
    Ok(TER::TesSuccess)
}

impl Transactor for OfferCreate {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.contains(&sf::DOMAIN_ID) && !ctx.rules.enabled(&feature_ids::PERMISSIONED_DEX) {
            return TER::TemDisabled;
        }
        let has_mpt = ctx
            .tx
            .get_amount(&sf::TAKER_PAYS)
            .is_some_and(|a| matches!(a.issue(), Issue::Mpt { .. }))
            || ctx
                .tx
                .get_amount(&sf::TAKER_GETS)
                .is_some_and(|a| matches!(a.issue(), Issue::Mpt { .. }));
        if has_mpt && !ctx.rules.enabled(&feature_ids::MP_TOKENS_V2) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, ctx: &PreflightContext<'_>) -> u32 {
        if ctx.rules.enabled(&feature_ids::PERMISSIONED_DEX) {
            TF_OFFER_CREATE_MASK
        } else {
            TF_OFFER_CREATE_MASK | TF_HYBRID
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;

        if tx.is_flag(TF_HYBRID) && !tx.contains(&sf::DOMAIN_ID) {
            return TER::TemInvalidFlag;
        }
        if let Some(dom) = tx.get_h256(&sf::DOMAIN_ID) {
            if ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_2_0) && dom.is_zero() {
                return TER::TemMalformed;
            }
        }

        if tx.is_flag(TF_IMMEDIATE_OR_CANCEL) && tx.is_flag(TF_FILL_OR_KILL) {
            return TER::TemInvalidFlag;
        }

        if tx.get_u32(&sf::EXPIRATION) == Some(0) {
            return TER::TemBadExpiration;
        }
        if tx.get_u32(&sf::OFFER_SEQUENCE) == Some(0) {
            return TER::TemBadSequence;
        }

        let (Some(pays), Some(gets)) = (
            tx.get_amount(&sf::TAKER_PAYS),
            tx.get_amount(&sf::TAKER_GETS),
        ) else {
            return TER::TemBadAmount;
        };

        if !pays.is_legal_net() || !gets.is_legal_net() {
            return TER::TemBadAmount;
        }
        if pays.is_native() && gets.is_native() {
            return TER::TemBadOffer;
        }
        if pays.is_zero() || pays.is_negative() || gets.is_zero() || gets.is_negative() {
            return TER::TemBadOffer;
        }
        if pays.issue() == gets.issue() {
            return TER::TemRedundant;
        }
        if pays.currency().is_some_and(|c| c.is_bad_currency())
            || gets.currency().is_some_and(|c| c.is_bad_currency())
        {
            return TER::TemBadCurrency;
        }

        if let Issue::Iou { issuer, .. } = pays.issue() {
            if issuer.is_zero() {
                return TER::TemBadIssuer;
            }
        }
        if let Issue::Iou { issuer, .. } = gets.issue() {
            if issuer.is_zero() {
                return TER::TemBadIssuer;
            }
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let (Some(pays), Some(gets)) = (
            ctx.tx.get_amount(&sf::TAKER_PAYS),
            ctx.tx.get_amount(&sf::TAKER_GETS),
        ) else {
            return TER::TemBadAmount;
        };
        let Ok(Some(sle_creator)) = read_account(ctx.view, &acct) else {
            return TER::TerNoAccount;
        };

        match pays.issue() {
            Issue::Iou { issuer, .. } => {
                if is_global_frozen(ctx.view, &issuer).unwrap_or(false) {
                    return TER::TecFrozen;
                }
            }
            Issue::Mpt { mpt_id } => {
                if is_mpt_global_frozen(ctx.view, &mpt_id).unwrap_or(false) {
                    return TER::TecLocked;
                }
            }
            Issue::Xrp => {}
        }
        match gets.issue() {
            Issue::Iou { issuer, .. } => {
                if is_global_frozen(ctx.view, &issuer).unwrap_or(false) {
                    return TER::TecFrozen;
                }
            }
            Issue::Mpt { mpt_id } => {
                if is_mpt_global_frozen(ctx.view, &mpt_id).unwrap_or(false) {
                    return TER::TecLocked;
                }
            }
            Issue::Xrp => {}
        }

        let is_mpt_issuer_gets =
            matches!(gets.issue(), Issue::Mpt { mpt_id } if mpt_id[4..24] == *acct.as_bytes());
        if !is_mpt_issuer_gets {
            let psb = PaymentSandbox::from_read_view(ctx.view, ctx.flags);
            let Ok(funds) = account_funds(&psb, &acct, &gets, FreezeHandling::ZeroIfFrozen) else {
                return TER::TefInternal;
            };
            if funds.is_zero() || funds.is_negative() {
                return TER::TecUnfundedOffer;
            }
        }

        if let Some(cancel_seq) = ctx.tx.get_u32(&sf::OFFER_SEQUENCE) {
            if sle_creator.get_u32(&sf::SEQUENCE).unwrap_or(0) <= cancel_seq {
                return TER::TemBadSequence;
            }
        }

        if let Some(exp) = ctx.tx.get_u32(&sf::EXPIRATION) {
            if ctx.view.parent_close_time() >= exp {
                return TER::TecExpired;
            }
        }

        if !pays.is_native() {
            match check_accept_asset(ctx.view, ctx.flags, &acct, &pays.issue()) {
                Ok(ter) if !ter.is_tes_success() => return ter,
                Err(_) => return TER::TefInternal,
                Ok(_) => {}
            }
        }

        if let Some(dom) = ctx.tx.get_h256(&sf::DOMAIN_ID) {
            match account_in_domain(ctx.view, &acct, dom) {
                Ok(true) => {}
                Ok(false) => return TER::TecNoPermission,
                Err(_) => return TER::TefInternal,
            }
        }

        if let Issue::Mpt { mpt_id } = pays.issue() {
            match can_mpt_trade(ctx.view, &mpt_id) {
                Ok(ter) if !ter.is_tes_success() => return ter,
                Err(_) => return TER::TefInternal,
                Ok(_) => {}
            }
        }
        if let Issue::Mpt { mpt_id } = gets.issue() {
            match can_mpt_trade(ctx.view, &mpt_id) {
                Ok(ter) if !ter.is_tes_success() => return ter,
                Err(_) => return TER::TefInternal,
                Ok(_) => {}
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let mut sa_taker_pays = ctx
            .tx
            .get_amount(&sf::TAKER_PAYS)
            .ok_or(TxEngineError::MissingField("TakerPays"))?;
        let mut sa_taker_gets = ctx
            .tx
            .get_amount(&sf::TAKER_GETS)
            .ok_or(TxEngineError::MissingField("TakerGets"))?;

        let b_passive = ctx.tx.is_flag(TF_PASSIVE);
        let b_ioc = ctx.tx.is_flag(TF_IMMEDIATE_OR_CANCEL);
        let b_fok = ctx.tx.is_flag(TF_FILL_OR_KILL);
        let b_sell = ctx.tx.is_flag(TF_SELL);
        let b_hybrid = ctx.tx.is_flag(TF_HYBRID);
        let domain_id = ctx.tx.get_h256(&sf::DOMAIN_ID);
        let cancel_seq = ctx.tx.get_u32(&sf::OFFER_SEQUENCE);
        let expiration = ctx.tx.get_u32(&sf::EXPIRATION);
        let offer_seq = ctx
            .tx
            .get_u32(&sf::TICKET_SEQUENCE)
            .unwrap_or_else(|| ctx.tx.get_u32(&sf::SEQUENCE).unwrap_or(0));

        let mut u_rate = STAmount::get_rate(&sa_taker_gets, &sa_taker_pays);
        let mut sb = Sandbox::new(ctx.view, ctx.flags);

        if let Some(cseq) = cancel_seq {
            let cancel_k = Keylet::offer(&acct, cseq);
            if let Some(sle_cancel) = sb.peek(&cancel_k)? {
                let del_ter = offer_delete(&mut sb, cancel_k.key, sle_cancel)?;
                if !del_ter.is_tes_success() {
                    return Ok(del_ter);
                }
            }
        }

        let mut psb = PaymentSandbox::new(&sb);

        if let Some(exp) = expiration {
            if psb.parent_close_time() >= exp {
                return Ok(TER::TecExpired);
            }
        }

        if psb.rules().enabled(&feature_ids::TICK_SIZE) {
            let mut u_tick_size = K_MAX_TICK_SIZE;
            if let Issue::Iou { issuer, .. } = sa_taker_pays.issue() {
                u_tick_size = u_tick_size.min(read_tick_size(&psb, &issuer)?);
            }
            if let Issue::Iou { issuer, .. } = sa_taker_gets.issue() {
                u_tick_size = u_tick_size.min(read_tick_size(&psb, &issuer)?);
            }
            if u_tick_size < K_MAX_TICK_SIZE && u_rate != 0 {
                let rate_amt = Quality::from_amounts(&sa_taker_gets, &sa_taker_pays)
                    .round(u_tick_size)
                    .rate()?;
                if !rate_amt.is_zero() {
                    if b_sell {
                        sa_taker_pays =
                            sa_taker_gets.mul(&rate_amt, Some(sa_taker_pays.issue()))?;
                    } else {
                        sa_taker_gets =
                            sa_taker_pays.div(&rate_amt, Some(sa_taker_gets.issue()))?;
                    }
                    if sa_taker_gets.is_zero() || sa_taker_pays.is_zero() {
                        psb.into_commit().apply_to_parent(&mut sb)?;
                        sb.into_commit().apply_to_parent(ctx.view)?;
                        return Ok(TER::TesSuccess);
                    }
                    u_rate = STAmount::get_rate(&sa_taker_gets, &sa_taker_pays);
                }
            }
        }

        let taker_in = sa_taker_gets;
        let taker_out = sa_taker_pays;

        let in_start_balance = account_funds(&psb, &acct, &taker_in, FreezeHandling::ZeroIfFrozen)?;
        let disallow_unfunded =
            !matches!(taker_in.issue(), Issue::Mpt { mpt_id } if mpt_id[4..24] == *acct.as_bytes());
        if disallow_unfunded && (in_start_balance.is_zero() || in_start_balance.is_negative()) {
            return Ok(TER::TecUnfundedOffer);
        }

        let gateway_xfer_rate = match taker_in.issue() {
            Issue::Iou { issuer, .. } if issuer != acct => transfer_rate(&psb, &issuer)?,
            Issue::Mpt { mpt_id } if mpt_id[4..24] != *acct.as_bytes() => {
                u32::try_from(mpt_transfer_rate(&psb, &mpt_id)?).unwrap_or(u32::MAX)
            }
            _ => QUALITY_ONE,
        };
        let (mut send_max, threshold_in) = match multiply_rate(&taker_in, gateway_xfer_rate, true) {
            Ok(gross) => (gross, gross),
            Err(_) => {
                if !matches!(taker_in.issue(), Issue::Mpt { .. })
                    || !psb.rules().enabled(&feature_ids::MP_TOKENS_V2)
                {
                    return Ok(TER::TecInternal);
                }
                let ratio_base = STAmount::iou_from_u64(
                    taker_in.mantissa(),
                    0,
                    false,
                    Currency::NO_CURRENCY,
                    AccountId::ZERO,
                )?;
                let thresh = multiply_rate(&ratio_base, gateway_xfer_rate, true)?;
                (in_start_balance, thresh)
            }
        };
        let mut threshold = Quality::from_amounts(&taker_out, &threshold_in);
        if b_passive {
            threshold = threshold.next_better();
        }
        if send_max > in_start_balance {
            send_max = in_start_balance;
        }

        let paths = if !taker_in.is_native() && !taker_out.is_native() {
            PathSet(vec![vec![PathStep::currency_issuer(Currency::XRP, None)]])
        } else {
            PathSet::new()
        };

        let (offer_crossing, deliver) = if b_sell {
            let max_deliv = match taker_out.issue() {
                Issue::Xrp => STAmount::xrp(K_MAX_NATIVE_N)?,
                Issue::Iou { currency, issuer } => STAmount::iou_from_u64(
                    MAX_IOU_MANTISSA / 2,
                    i32::from(MAX_IOU_EXP),
                    false,
                    currency,
                    issuer,
                )?,
                Issue::Mpt { mpt_id } => STAmount::mpt(K_MAX_MP_TOKEN_AMOUNT / 2, false, mpt_id)?,
            };
            (OfferCrossing::Sell, max_deliv)
        } else {
            (OfferCrossing::Yes, taker_out)
        };

        let mut flow_sb = PaymentSandbox::new(&psb);
        let flow_out = flow(
            &mut flow_sb,
            deliver,
            acct,
            acct,
            if paths.is_empty() { None } else { Some(&paths) },
            true,
            !b_fok,
            true,
            offer_crossing,
            Some(threshold),
            Some(send_max),
            domain_id,
        )?;
        // Mirror `rippled`'s `OfferCreate::flowCross`: non-`tesSUCCESS` flow outcomes
        // (`tecPATH_DRY`, `tecPATH_PARTIAL`, `tefEXCEPTION` from `actualOut > outReq` sum
        // rounding, `telFAILED_PROCESSING` from max tries, etc.) leave `psb` uncrossed,
        // still remove any `removable_offers`, and fall through to place the full offer.
        // Only fatal ledger-corruption errors (e.g. `tefBAD_LEDGER` from `offer_delete`)
        // abort and discard the sandbox.
        if !flow_out.ter.is_tes_success()
            && !flow_out.ter.is_tec_claim()
            && !flow_out.ter.is_ter_retry()
            && !matches!(flow_out.ter, TER::TefException | TER::TelFailedProcessing)
        {
            drop(flow_sb);
            drop(psb);
            return Ok(flow_out.ter);
        }
        if flow_out.ter.is_tes_success() {
            flow_sb.into_commit().apply_to_parent(&mut psb)?;
        } else {
            drop(flow_sb);
        }
        let unfunded_deletes = flow_out.removable_offers;

        for &rm_key in &unfunded_deletes {
            if let Some(sle) = psb.peek(&Keylet::offer_by_key(rm_key))? {
                let del_ter = offer_delete(&mut psb, rm_key, sle)?;
                if !del_ter.is_tes_success() {
                    drop(psb);
                    return Ok(del_ter);
                }
            }
        }

        let (mut after_in, mut after_out) = (taker_in, taker_out);
        if flow_out.ter.is_tes_success() {
            let taker_in_balance =
                account_funds(&psb, &acct, &taker_in, FreezeHandling::ZeroIfFrozen)?;
            if disallow_unfunded && (taker_in_balance.is_zero() || taker_in_balance.is_negative()) {
                after_in = STAmount::zero_for_issue(taker_in.issue());
                after_out = STAmount::zero_for_issue(taker_out.issue());
            } else {
                let rate_amt = Quality::from_amounts(&taker_out, &taker_in).rate()?;
                if rate_amt.is_zero() {
                    after_in = STAmount::zero_for_issue(taker_in.issue());
                    after_out = STAmount::zero_for_issue(taker_out.issue());
                } else if b_sell {
                    let non_gateway_in = divide_rate(&flow_out.actual_in, gateway_xfer_rate, true)?;
                    after_in = taker_in.sub(&non_gateway_in)?;
                    if after_in.is_negative() {
                        after_in = STAmount::zero_for_issue(taker_in.issue());
                    }
                    after_out =
                        after_in.div_round_strict(&rate_amt, Some(taker_out.issue()), false)?;
                } else {
                    after_out = taker_out.sub(&flow_out.actual_out)?;
                    if after_out.is_negative() {
                        after_out = STAmount::zero_for_issue(taker_out.issue());
                    }
                    after_in = after_out.mul_round(&rate_amt, Some(taker_in.issue()), true)?;
                }
            }
        }

        let crossed = after_in != taker_in || after_out != taker_out;
        if after_in.is_negative() || after_out.is_negative() {
            return Ok(TER::TefInternal);
        }
        if after_in.is_zero() || after_out.is_zero() {
            psb.into_commit().apply_to_parent(&mut sb)?;
            sb.into_commit().apply_to_parent(ctx.view)?;
            return Ok(TER::TesSuccess);
        }

        sa_taker_pays = after_out;
        sa_taker_gets = after_in;

        if b_fok || (b_ioc && !crossed) {
            drop(psb);
            let del_ter = replay_unfunded_deletes(ctx.view, &unfunded_deletes)?;
            if !del_ter.is_tes_success() {
                return Ok(del_ter);
            }
            return Ok(TER::TecKilled);
        }
        if b_ioc {
            psb.into_commit().apply_to_parent(&mut sb)?;
            sb.into_commit().apply_to_parent(ctx.view)?;
            return Ok(TER::TesSuccess);
        }
        let mpt_v2 = psb.rules().enabled(&feature_ids::MP_TOKENS_V2);
        let cannot_rest = if mpt_v2 {
            if let STAmount::Mpt { mpt_id, .. } = sa_taker_pays {
                let rate = u32::try_from(mpt_transfer_rate(&psb, &mpt_id)?).unwrap_or(u32::MAX);
                rate != QUALITY_ONE && multiply_rate(&sa_taker_pays, rate, true).is_err()
            } else {
                false
            }
        } else {
            false
        };
        if (mpt_v2 && u_rate == 0) || cannot_rest {
            if !crossed {
                drop(psb);
                let del_ter = replay_unfunded_deletes(ctx.view, &unfunded_deletes)?;
                if !del_ter.is_tes_success() {
                    return Ok(del_ter);
                }
                return Ok(TER::TecKilled);
            }
            psb.into_commit().apply_to_parent(&mut sb)?;
            sb.into_commit().apply_to_parent(ctx.view)?;
            return Ok(TER::TesSuccess);
        }

        let sle_creator = psb
            .peek(&Keylet::account(&acct))?
            .ok_or(TxEngineError::MissingField("AccountRoot"))?;
        // Mirror `rippled`'s `CreateOffer::applyGuts`: check the reserve for
        // inserting the new offer against the post-crossing `OwnerCount` on the
        // `Sandbox`, NOT `PaymentSandbox::owner_count_hook` (which holds the
        // pre-crossing high-water mark so mid-flow deletions cannot free XRP to
        // fund further crossing, but must not block creating the new offer once
        // self-crossed/unfunded offers have been removed).
        let reserve = account_reserve_read(&psb, &sle_creator, 1);
        if ctx.pre_fee_balance < reserve {
            if !crossed {
                return Ok(TER::TecInsufReserveOffer);
            }
            psb.into_commit().apply_to_parent(&mut sb)?;
            sb.into_commit().apply_to_parent(ctx.view)?;
            return Ok(TER::TesSuccess);
        }

        let offer_keylet = Keylet::offer(&acct, offer_seq);
        let Some(owner_node) = owner_dir_add(&mut psb, &acct, offer_keylet.key)? else {
            return Ok(TER::TecDirFull);
        };
        let _ = adjust_owner_count(&mut psb, &acct, 1)?;

        let pays_issue = sa_taker_pays.issue();
        let gets_issue = sa_taker_gets.issue();
        let book_dir = Keylet::quality(&Keylet::book(&pays_issue, &gets_issue, domain_id), u_rate);
        let Some(book_node) = book_dir_add(
            &mut psb,
            &book_dir,
            offer_keylet.key,
            &pays_issue,
            &gets_issue,
            u_rate,
            domain_id,
        )?
        else {
            return Ok(TER::TecDirFull);
        };

        let mut sle_offer = STObject::new();
        sle_offer.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())?;
        let mut offer_flags = 0u32;
        if b_passive {
            offer_flags |= LSF_PASSIVE;
        }
        if b_sell {
            offer_flags |= LSF_SELL;
        }
        if b_hybrid {
            offer_flags |= LSF_HYBRID;
        }
        sle_offer.set_u32(sf::FLAGS, offer_flags)?;
        sle_offer.set_account(sf::ACCOUNT, acct)?;
        sle_offer.set_u32(sf::SEQUENCE, offer_seq)?;
        sle_offer.set_h256(sf::BOOK_DIRECTORY, book_dir.key)?;
        sle_offer.set_amount(sf::TAKER_PAYS, sa_taker_pays)?;
        sle_offer.set_amount(sf::TAKER_GETS, sa_taker_gets)?;
        sle_offer.set_u64(sf::OWNER_NODE, owner_node)?;
        sle_offer.set_u64(sf::BOOK_NODE, book_node)?;
        if let Some(exp) = expiration {
            sle_offer.set_u32(sf::EXPIRATION, exp)?;
        }
        if let Some(dom) = domain_id {
            sle_offer.set_h256(sf::DOMAIN_ID, dom)?;
        }

        if b_hybrid {
            let open_rate = if psb.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0) {
                u_rate
            } else {
                STAmount::get_rate(&sa_taker_gets, &sa_taker_pays)
            };
            let open_dir =
                Keylet::quality(&Keylet::book(&pays_issue, &gets_issue, None), open_rate);
            let Some(open_node) = book_dir_add(
                &mut psb,
                &open_dir,
                offer_keylet.key,
                &pays_issue,
                &gets_issue,
                open_rate,
                None,
            )?
            else {
                return Ok(TER::TecDirFull);
            };
            let mut book_arr = STArray::new();
            let mut book_info = STObject::new();
            book_info.set_h256(sf::BOOK_DIRECTORY, open_dir.key)?;
            book_info.set_u64(sf::BOOK_NODE, open_node)?;
            book_arr.push(sf::BOOK, book_info)?;
            sle_offer.set_array(sf::ADDITIONAL_BOOKS, book_arr)?;
        }

        psb.insert(offer_keylet.key, sle_offer)?;
        psb.into_commit().apply_to_parent(&mut sb)?;
        sb.into_commit().apply_to_parent(ctx.view)?;
        Ok(TER::TesSuccess)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amendments::Rules;
    use crate::fees::FeeSettings;
    use crate::helpers::create_account_root;
    use crate::tx::TransactionEngine;
    use crate::view::OpenView;
    use xrpl_codec::TransactionType;

    fn set_trustline(
        view: &mut OpenView,
        acct: AccountId,
        issuer: AccountId,
        currency: Currency,
        balance: STAmount,
    ) {
        let key = Keylet::ripple_state(&acct, &issuer, &currency).key;
        let low_is_acct = acct < issuer;
        let signed_bal = if low_is_acct { balance } else { balance.neg() };
        let mut rs = STObject::new();
        rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        rs.set_u32(sf::FLAGS, 0).unwrap();
        rs.set_amount(sf::BALANCE, signed_bal).unwrap();
        let limit_acct = STAmount::iou(1_000_000_000, 0, currency, acct).unwrap();
        let limit_iss = STAmount::iou(0, 0, currency, issuer).unwrap();
        if low_is_acct {
            rs.set_amount(sf::LOW_LIMIT, limit_acct).unwrap();
            rs.set_amount(sf::HIGH_LIMIT, limit_iss).unwrap();
        } else {
            rs.set_amount(sf::LOW_LIMIT, limit_iss).unwrap();
            rs.set_amount(sf::HIGH_LIMIT, limit_acct).unwrap();
        }
        view.raw_insert(key, &rs).unwrap();
    }

    fn make_offer_tx(
        pk: &xrpl_crypto::PublicKey,
        acct: AccountId,
        seq: u32,
        taker_gets: STAmount,
        taker_pays: STAmount,
        flags: u32,
    ) -> STObject {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx.set_u32(sf::FLAGS, flags).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        tx.set_amount(sf::TAKER_GETS, taker_gets).unwrap();
        tx.set_amount(sf::TAKER_PAYS, taker_pays).unwrap();
        tx
    }

    #[test]
    fn offer_create_places_uncrossed_offer_when_flow_returns_tef_exception() {
        let engine = TransactionEngine::new();
        let mut view = OpenView::genesis(Rules::empty(), FeeSettings::default(), false);

        let gw_btc = AccountId([0x11; 20]);
        let gw_usd = AccountId([0x22; 20]);
        let (maker_apk, _) = xrpl_crypto::Seed::from_bytes([0x33; 16])
            .derive_account_keypair(xrpl_crypto::KeyType::Ed25519)
            .unwrap();
        let maker = maker_apk.account_id();
        let maker_pk = maker_apk.0;
        let (taker_apk, _) = xrpl_crypto::Seed::from_bytes([0x44; 16])
            .derive_account_keypair(xrpl_crypto::KeyType::Ed25519)
            .unwrap();
        let taker = taker_apk.account_id();
        let taker_pk = taker_apk.0;
        let btc = Currency::from_iso("BTC").unwrap();
        let usd = Currency::from_iso("USD").unwrap();

        for acct in [gw_btc, gw_usd, maker, taker] {
            let sle = create_account_root(acct, 20_000_000_000, 1).unwrap();
            view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
        }

        // Maker holds USD to sell for BTC; Taker holds BTC to sell for USD.
        set_trustline(
            &mut view,
            maker,
            gw_usd,
            usd,
            STAmount::iou(1_000_000, 0, usd, AccountId::NO_ACCOUNT).unwrap(),
        );
        set_trustline(
            &mut view,
            maker,
            gw_btc,
            btc,
            STAmount::iou(0, 0, btc, AccountId::NO_ACCOUNT).unwrap(),
        );
        set_trustline(
            &mut view,
            taker,
            gw_btc,
            btc,
            STAmount::iou(100, 0, btc, AccountId::NO_ACCOUNT).unwrap(),
        );
        set_trustline(
            &mut view,
            taker,
            gw_usd,
            usd,
            STAmount::iou(0, 0, usd, AccountId::NO_ACCOUNT).unwrap(),
        );

        // Five resting fills split across direct (BTC->USD) and autobridged (BTC->XRP->USD)
        // strands with interleaved qualities so `flow()` executes 5 separate iterations.
        // After 4 iterations `sum_amounts` is 170.3964622598885, leaving 47.42514774011150
        // for iteration 5; sorting all 5 outputs in `sum_amounts` rounds up to
        // 217.8216100000001 > 217.82161, causing `flow()` to return `tefEXCEPTION`
        // (matching mainnet#108783271/tx148).
        let resting = [
            // Iter 1 (direct, ~44708 USD/BTC)
            (
                STAmount::iou(2_682_520_528_202_153, -14, usd, gw_usd).unwrap(),
                STAmount::iou(60, -5, btc, gw_btc).unwrap(),
            ),
            // Iter 2 (bridge, ~43941 USD/BTC)
            (
                STAmount::xrp(944_731_955).unwrap(),
                STAmount::iou(215, -6, btc, gw_btc).unwrap(),
            ),
            (
                STAmount::iou(9_447_319_555_480_910, -15, usd, gw_usd).unwrap(),
                STAmount::xrp(944_731_955).unwrap(),
            ),
            // Iter 3 (direct, ~43617 USD/BTC)
            (
                STAmount::iou(5_364_957_496_895_444, -14, usd, gw_usd).unwrap(),
                STAmount::iou(123, -5, btc, gw_btc).unwrap(),
            ),
            // Iter 4 (bridge, ~43034 USD/BTC)
            (
                STAmount::xrp(8_050_000_000).unwrap(),
                STAmount::iou(187, -5, btc, gw_btc).unwrap(),
            ),
            (
                STAmount::iou(8_047_436_245_343_166, -14, usd, gw_usd).unwrap(),
                STAmount::xrp(8_050_000_000).unwrap(),
            ),
            // Iter 5 (direct, ~42735 USD/BTC)
            (
                STAmount::iou(50, 0, usd, gw_usd).unwrap(),
                STAmount::iou(117, -5, btc, gw_btc).unwrap(),
            ),
        ];
        for (i, (gets, pays)) in resting.iter().enumerate() {
            let tx = make_offer_tx(&maker_pk, maker, (i + 1) as u32, *gets, *pays, 0);
            let res = engine
                .apply(&mut view, &tx, ApplyFlags::PREVERIFIED_SIG)
                .unwrap();
            assert_eq!(res.ter, TER::TesSuccess);
        }

        // Taker creates a passive offer selling 0.00512 BTC for 217.82161 USD.
        let taker_gets = STAmount::iou(512, -5, btc, gw_btc).unwrap();
        let taker_pays = STAmount::iou(21_782_161, -5, usd, gw_usd).unwrap();
        let tx = make_offer_tx(&taker_pk, taker, 1, taker_gets, taker_pays, TF_PASSIVE);
        let res = engine
            .apply(&mut view, &tx, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);

        // The full uncrossed offer must be placed on the book.
        let placed = view
            .read(&Keylet::offer(&taker, 1))
            .unwrap()
            .expect("uncrossed offer should be placed");
        assert_eq!(placed.get_amount(&sf::TAKER_GETS), Some(taker_gets));
        assert_eq!(placed.get_amount(&sf::TAKER_PAYS), Some(taker_pays));
    }

    #[test]
    fn offer_create_reserve_uses_post_self_cross_owner_count() {
        // Reproduces mainnet#108974301/tx029 (4FFE0E48F42A): an account near its
        // XRP reserve limit submits an OfferCreate that removes its own resting
        // self-crossed offer(s) during flow, freeing OwnerCount slots so the new
        // offer fits under the reserve. The reserve check must use the post-crossing
        // OwnerCount rather than `PaymentSandbox::owner_count_hook`.
        let fees = FeeSettings {
            base_drops: 10,
            reserve_base_drops: 1_000_000,
            reserve_increment_drops: 200_000,
            reference_fee_units: 10,
        };
        let mut view = OpenView::genesis(Rules::empty(), fees, false);
        let engine = TransactionEngine::new();

        let gw = AccountId([1u8; 20]);
        let (acct_apk, _) = xrpl_crypto::Seed::from_bytes([0x55; 16])
            .derive_account_keypair(xrpl_crypto::KeyType::Ed25519)
            .unwrap();
        let acct = acct_apk.account_id();
        let acct_pk = acct_apk.0;
        let usd = Currency::from_iso("USD").unwrap();

        // Reserve for 2 owned objects = 1.4 XRP; for 3 owned objects = 1.6 XRP.
        // Give `acct` 1.5 XRP: enough for 1 trustline + 1 resting offer (2 objects),
        // NOT enough for 3 objects, so creating a second offer only succeeds if the
        // self-crossed resting offer is removed before the reserve check.
        let gw_sle = create_account_root(gw, 100_000_000, 1).unwrap();
        view.raw_insert(Keylet::account(&gw).key, &gw_sle).unwrap();
        let mut acct_sle = create_account_root(acct, 1_500_000, 1).unwrap();
        acct_sle.set_u32(sf::OWNER_COUNT, 1).unwrap(); // trustline
        view.raw_insert(Keylet::account(&acct).key, &acct_sle)
            .unwrap();

        set_trustline(
            &mut view,
            acct,
            gw,
            usd,
            STAmount::iou(10, 0, usd, AccountId::NO_ACCOUNT).unwrap(),
        );

        // Seq 1: place resting offer selling 1000 drops for 0.0008 USD (OwnerCount -> 2).
        let tx1 = make_offer_tx(
            &acct_pk,
            acct,
            1,
            STAmount::xrp(1000).unwrap(),
            STAmount::iou(8, -4, usd, gw).unwrap(),
            0,
        );
        let res1 = engine
            .apply(&mut view, &tx1, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res1.ter, TER::TesSuccess);
        assert!(view.read(&Keylet::offer(&acct, 1)).unwrap().is_some());

        // Seq 2: place opposing offer selling 0.0008 USD for 1000 drops.
        // Self-crossing deletes Seq 1 (OwnerCount 2 -> 1), so creating Seq 2
        // requires reserve for 2 objects (1.4 XRP <= 1.49999 XRP) -> tesSUCCESS.
        let tx2 = make_offer_tx(
            &acct_pk,
            acct,
            2,
            STAmount::iou(8, -4, usd, gw).unwrap(),
            STAmount::xrp(1000).unwrap(),
            0,
        );
        let res2 = engine
            .apply(&mut view, &tx2, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res2.ter, TER::TesSuccess);
        assert!(view.read(&Keylet::offer(&acct, 1)).unwrap().is_none());
        assert!(view.read(&Keylet::offer(&acct, 2)).unwrap().is_some());
        let final_acct = view.read(&Keylet::account(&acct)).unwrap().unwrap();
        assert_eq!(final_acct.get_u32(&sf::OWNER_COUNT), Some(2));
    }

    #[test]
    fn fill_or_kill_respects_fix_fill_or_kill_amendment() {
        // Without `fixFillOrKill`, a `tfFillOrKill` offer (without `tfSell`) that
        // receives the full `TakerPays` while spending strictly less than `TakerGets`
        // must fail with `tecKILLED` (matching `xrpld 3.5.0` `StrandFlow.h`).
        // With `fixFillOrKill` enabled, it succeeds (`tesSUCCESS`).
        assert!(
            !crate::amendments::retired_amendment_ids()
                .any(|id| id == feature_ids::FIX_FILL_OR_KILL),
            "fixFillOrKill is not retired in xrpld 3.5.0"
        );

        let run_case = |rules: Rules| -> TER {
            let engine = TransactionEngine::new();
            let mut view = OpenView::genesis(rules, FeeSettings::default(), false);

            let gw = AccountId([0x11; 20]);
            let (maker_apk, _) = xrpl_crypto::Seed::from_bytes([0x22; 16])
                .derive_account_keypair(xrpl_crypto::KeyType::Ed25519)
                .unwrap();
            let maker = maker_apk.account_id();
            let maker_pk = maker_apk.0;
            let (taker_apk, _) = xrpl_crypto::Seed::from_bytes([0x33; 16])
                .derive_account_keypair(xrpl_crypto::KeyType::Ed25519)
                .unwrap();
            let taker = taker_apk.account_id();
            let taker_pk = taker_apk.0;
            let usd = Currency::from_iso("USD").unwrap();

            for acct in [gw, maker, taker] {
                let sle = create_account_root(acct, 100_000_000_000, 1).unwrap();
                view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
            }
            set_trustline(
                &mut view,
                maker,
                gw,
                usd,
                STAmount::iou(1_000, 0, usd, AccountId::NO_ACCOUNT).unwrap(),
            );
            set_trustline(
                &mut view,
                taker,
                gw,
                usd,
                STAmount::iou(0, 0, usd, AccountId::NO_ACCOUNT).unwrap(),
            );

            // Maker offers 10 USD for 10 XRP (rate = 1 USD / 1 XRP).
            let resting = make_offer_tx(
                &maker_pk,
                maker,
                1,
                STAmount::iou(10, 0, usd, gw).unwrap(),
                STAmount::xrp(10_000_000).unwrap(),
                0,
            );
            let res = engine
                .apply(&mut view, &resting, ApplyFlags::PREVERIFIED_SIG)
                .unwrap();
            assert_eq!(res.ter, TER::TesSuccess);

            // Taker submits tfFillOrKill offering up to 20 XRP to get 1 USD.
            // Crossing fills all 1 USD for only 1 XRP, leaving 19 XRP unspent.
            let fok = make_offer_tx(
                &taker_pk,
                taker,
                1,
                STAmount::xrp(20_000_000).unwrap(),
                STAmount::iou(1, 0, usd, gw).unwrap(),
                TF_FILL_OR_KILL,
            );
            engine
                .apply(&mut view, &fok, ApplyFlags::PREVERIFIED_SIG)
                .unwrap()
                .ter
        };

        assert_eq!(run_case(Rules::empty()), TER::TecKilled);
        assert_eq!(
            run_case(Rules::from_ids([feature_ids::FIX_FILL_OR_KILL])),
            TER::TesSuccess
        );
    }

    /// MEDIUM #12: Transfer-rate overflow returns `TecInternal` (not `TefException`),
    /// and zero `u_rate` places the offer pre-`MPTokensV2` (and kills under `MPTokensV2`).
    #[test]
    fn offer_transfer_rate_overflow_and_zero_urate_parity() {
        use crate::flags::ASF_DEFAULT_RIPPLE;
        use xrpl_codec::{MAX_IOU_EXP, MAX_IOU_MANTISSA};
        use xrpl_crypto::{KeyType, Seed};

        let (gw_apk, _) = Seed::from_bytes([90u8; 16])
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let gw = gw_apk.account_id();
        let (alice_apk, _) = Seed::from_bytes([91u8; 16])
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let alice_pk = alice_apk.0;
        let alice = alice_apk.account_id();
        let usd = Currency::from_iso("USD").unwrap();
        let eur = Currency::from_iso("EUR").unwrap();

        let make_env = |rules: Rules| {
            let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
            let mut gw_sle = create_account_root(gw, 100_000_000, 1).unwrap();
            gw_sle.set_u32(sf::FLAGS, ASF_DEFAULT_RIPPLE).unwrap();
            gw_sle.set_u32(sf::TRANSFER_RATE, 2_000_000_000).unwrap();
            view.raw_insert(Keylet::account(&gw).key, &gw_sle).unwrap();
            view.raw_insert(
                Keylet::account(&alice).key,
                &create_account_root(alice, 100_000_000, 1).unwrap(),
            )
            .unwrap();

            let max_usd = STAmount::iou_from_u64(
                MAX_IOU_MANTISSA,
                i32::from(MAX_IOU_EXP),
                false,
                usd,
                AccountId::NO_ACCOUNT,
            )
            .unwrap();
            set_trustline(&mut view, alice, gw, usd, max_usd);
            set_trustline(
                &mut view,
                alice,
                gw,
                eur,
                STAmount::iou(0, 0, eur, AccountId::NO_ACCOUNT).unwrap(),
            );
            view
        };

        let engine = TransactionEngine::new();
        let max_usd = STAmount::iou_from_u64(
            MAX_IOU_MANTISSA,
            i32::from(MAX_IOU_EXP),
            false,
            usd,
            gw,
        )
        .unwrap();

        // 1) Transfer-rate overflow on TakerGets -> TecInternal (claimed).
        // Note: make_offer_tx takes (pk, acct, seq, taker_gets, taker_pays, flags).
        let mut view = make_env(Rules::empty());
        let tx_overflow = make_offer_tx(
            &alice_pk,
            alice,
            1,
            max_usd,
            STAmount::xrp(1_000_000).unwrap(),
            0,
        );
        let res = engine
            .apply(&mut view, &tx_overflow, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res.ter, TER::TecInternal);
        assert!(res.applied);

        // 2) Zero u_rate pre-MPTokensV2 -> TesSuccess (offer placed); with MPTokensV2 -> TecKilled.
        let gets_huge = STAmount::iou(1, 80, usd, gw).unwrap();
        let pays_tiny = STAmount::iou(1, -81, eur, gw).unwrap();
        assert_eq!(STAmount::get_rate(&gets_huge, &pays_tiny), 0);

        let mut view_pre = make_env(Rules::empty());
        let tx_zero = make_offer_tx(&alice_pk, alice, 1, gets_huge, pays_tiny, 0);
        let res_pre = engine
            .apply(&mut view_pre, &tx_zero, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res_pre.ter, TER::TesSuccess);
        assert!(view_pre.exists(&Keylet::offer(&alice, 1)).unwrap());

        let mut view_v2 = make_env(Rules::from_ids([
            feature_ids::MP_TOKENS_V1,
            feature_ids::MP_TOKENS_V2,
        ]));
        let res_v2 = engine
            .apply(&mut view_v2, &tx_zero, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res_v2.ter, TER::TecKilled);
        assert!(!view_v2.exists(&Keylet::offer(&alice, 1)).unwrap());
    }
}
