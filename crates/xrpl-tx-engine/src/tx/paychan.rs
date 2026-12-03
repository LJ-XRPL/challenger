//! Payment channel transactors (`PaymentChannelCreate`, `PaymentChannelFund`, `PaymentChannelClaim`).
//!
//! Matches `rippled`'s `PaymentChannelCreate.cpp`, `PaymentChannelFund.cpp`,
//! `PaymentChannelClaim.cpp`, and `PaymentChannelHelpers.cpp`.

use xrpl_codec::{sf, LedgerEntryType, STAmount, STObject};
use xrpl_crypto::{Hash256, HashPrefix, PublicKey};

use crate::amendments::{feature_ids, Rules};
use crate::directory::{owner_dir_add, owner_dir_remove};
use crate::error::TxEngineError;
use crate::flags::{
    LSF_DISALLOW_INCOMING_PAY_CHAN, TF_CLOSE, TF_PAYMENT_CHANNEL_CLAIM_MASK, TF_RENEW,
};
use crate::helpers::{
    account_reserve_apply, account_reserve_read, after_time, check_destination_and_tag,
    credentials_check_fields, credentials_valid, is_pseudo_account, read_account,
    saturating_add_u32, verify_deposit_preauth,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::sponsor::{
    adjust_owner_count_sponsored, check_new_object_reserve, effective_tx_reserve_sponsor,
};
use crate::view::{ApplyView, ReadView};

fn xrp_drops(amt: Option<STAmount>) -> Option<u64> {
    match amt {
        Some(STAmount::Xrp { drops, negative }) if !negative => Some(drops),
        _ => None,
    }
}

fn is_channel_expired(view: &dyn ReadView, time_field: Option<u32>) -> bool {
    let Some(t) = time_field else {
        return false;
    };
    if view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0) {
        after_time(view.parent_close_time(), t)
    } else {
        view.parent_close_time() >= t
    }
}

fn saturating_add_chan(rules: &Rules, lhs: u32, rhs: u32) -> u32 {
    if rules.enabled(&feature_ids::FIX_CLEANUP3_2_0) {
        saturating_add_u32(lhs, rhs)
    } else {
        lhs.wrapping_add(rhs)
    }
}

pub(crate) fn close_channel(
    view: &mut dyn ApplyView,
    chan_key: Hash256,
    slep: STObject,
) -> Result<TER, TxEngineError> {
    let src = slep
        .get_account(&sf::ACCOUNT)
        .ok_or(TxEngineError::MissingField("Account"))?;
    let owner_node = slep.get_u64(&sf::OWNER_NODE).unwrap_or(0);
    if !owner_dir_remove(view, &src, owner_node, &chan_key, true)? {
        return Ok(TER::TefBadLedger);
    }

    if let Some(dst_node) = slep.get_u64(&sf::DESTINATION_NODE) {
        let dst = slep
            .get_account(&sf::DESTINATION)
            .ok_or(TxEngineError::MissingField("Destination"))?;
        if !owner_dir_remove(view, &dst, dst_node, &chan_key, true)? {
            return Ok(TER::TefBadLedger);
        }
    }

    let src_k = Keylet::account(&src);
    let Some(mut sle_src) = view.peek(&src_k)? else {
        return Ok(TER::TefInternal);
    };

    let chan_amt = xrp_drops(slep.get_amount(&sf::AMOUNT)).ok_or(
        TxEngineError::CorruptLedgerState("non-XRP PayChannel Amount".to_string()),
    )?;
    let chan_bal = xrp_drops(slep.get_amount(&sf::BALANCE)).ok_or(
        TxEngineError::CorruptLedgerState("non-XRP PayChannel Balance".to_string()),
    )?;
    if chan_amt < chan_bal {
        return Err(TxEngineError::CorruptLedgerState(
            "PayChannel Balance exceeds Amount".to_string(),
        ));
    }

    let refund = chan_amt - chan_bal;
    let cur_bal = xrp_drops(sle_src.get_amount(&sf::BALANCE)).unwrap_or(0);
    sle_src.set_amount(sf::BALANCE, STAmount::xrp(cur_bal.saturating_add(refund))?)?;
    view.update(src_k.key, sle_src)?;
    crate::tx::sponsor::decrease_owner_count_for_object(view, &src, &slep, 1)?;
    view.erase(chan_key, slep)?;

    Ok(TER::TesSuccess)
}

// ============================================================================
// PaymentChannelCreate (ttPAYCHAN_CREATE = 13)
// ============================================================================

/// `PaymentChannelCreate` (`ttPAYCHAN_CREATE = 13`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct PaymentChannelCreate;

impl Transactor for PaymentChannelCreate {
    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(amt) = ctx.tx.get_amount(&sf::AMOUNT) else {
            return TER::TemBadAmount;
        };
        if !amt.is_native() || !amt.is_legal_net() || amt.signum() <= 0 {
            return TER::TemBadAmount;
        }

        let Some(dst) = ctx.tx.get_account(&sf::DESTINATION) else {
            return TER::TemDstNeeded;
        };
        if ctx.tx.get_account(&sf::ACCOUNT) == Some(dst) {
            return TER::TemDstIsSrc;
        }

        if !ctx.tx.contains(&sf::SETTLE_DELAY) {
            return TER::TemMalformed;
        }

        let Some(pk_bytes) = ctx.tx.get_vl(&sf::PUBLIC_KEY) else {
            return TER::TemMalformed;
        };
        if PublicKey::public_key_type(pk_bytes).is_none() {
            return TER::TemMalformed;
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Ok(Some(sle)) = read_account(ctx.view, &acct) else {
            return TER::TerNoAccount;
        };

        if !ctx.view.rules().enabled(&feature_ids::SPONSOR) {
            let balance = xrp_drops(sle.get_amount(&sf::BALANCE)).unwrap_or(0);
            let reserve = account_reserve_read(ctx.view, &sle, 1);
            if balance < reserve {
                return TER::TecInsufficientReserve;
            }
            let Some(amt_drops) = xrp_drops(ctx.tx.get_amount(&sf::AMOUNT)) else {
                return TER::TemBadAmount;
            };
            if balance < reserve.saturating_add(amt_drops) {
                return TER::TecUnfunded;
            }
        }

        let Some(dst) = ctx.tx.get_account(&sf::DESTINATION) else {
            return TER::TemDstNeeded;
        };
        let Ok(Some(sle_dst)) = read_account(ctx.view, &dst) else {
            return TER::TecNoDst;
        };
        if sle_dst.is_flag(LSF_DISALLOW_INCOMING_PAY_CHAN) || is_pseudo_account(&sle_dst) {
            return TER::TecNoPermission;
        }
        let tag_ter = check_destination_and_tag(&sle_dst, ctx.tx.contains(&sf::DESTINATION_TAG));
        if !tag_ter.is_tes_success() {
            return tag_ter;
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
        let amt = ctx
            .tx
            .get_amount(&sf::AMOUNT)
            .ok_or(TxEngineError::MissingField("Amount"))?;
        let amt_drops = xrp_drops(Some(amt)).ok_or(TxEngineError::MissingField("Amount"))?;
        let settle_delay = ctx
            .tx
            .get_u32(&sf::SETTLE_DELAY)
            .ok_or(TxEngineError::MissingField("SettleDelay"))?;
        let pk_bytes = ctx
            .tx
            .get_vl(&sf::PUBLIC_KEY)
            .ok_or(TxEngineError::MissingField("PublicKey"))?;

        let acct_k = Keylet::account(&acct);
        let Some(mut sle) = ctx.view.peek(&acct_k)? else {
            return Ok(TER::TefInternal);
        };

        if ctx
            .view
            .rules()
            .enabled(&feature_ids::FIX_PAY_CHAN_CANCEL_AFTER)
        {
            if let Some(cancel_after) = ctx.tx.get_u32(&sf::CANCEL_AFTER) {
                if after_time(ctx.view.parent_close_time(), cancel_after) {
                    return Ok(TER::TecExpired);
                }
            }
        }

        let reserve_sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle);
        if ctx.view.rules().enabled(&feature_ids::SPONSOR) {
            let ter = check_new_object_reserve(ctx, &sle, reserve_sponsor.as_ref())?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
            let delta = if reserve_sponsor.is_some() { 0 } else { 1 };
            let source_reserve = account_reserve_apply(ctx.view, &sle, delta);
            if ctx.pre_fee_balance < amt_drops || ctx.pre_fee_balance - amt_drops < source_reserve {
                return Ok(TER::TecUnfunded);
            }
        }

        let seq = ctx
            .tx
            .get_u32(&sf::SEQUENCE)
            .filter(|&s| s != 0)
            .or_else(|| ctx.tx.get_u32(&sf::TICKET_SEQUENCE))
            .unwrap_or(0);
        let paychan_k = Keylet::paychan(&acct, &dst, seq);

        let mut slep = STObject::new();
        slep.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::PayChannel.as_u16())?;
        slep.set_u32(sf::FLAGS, 0)?;
        slep.set_amount(sf::AMOUNT, amt)?;
        slep.set_amount(sf::BALANCE, STAmount::zero_xrp())?;
        slep.set_account(sf::ACCOUNT, acct)?;
        slep.set_account(sf::DESTINATION, dst)?;
        slep.set_u32(sf::SETTLE_DELAY, settle_delay)?;
        slep.set_vl(sf::PUBLIC_KEY, pk_bytes.to_vec())?;
        if let Some(ca) = ctx.tx.get_u32(&sf::CANCEL_AFTER) {
            slep.set_u32(sf::CANCEL_AFTER, ca)?;
        }
        if let Some(src_tag) = ctx.tx.get_u32(&sf::SOURCE_TAG) {
            slep.set_u32(sf::SOURCE_TAG, src_tag)?;
        }
        if let Some(dst_tag) = ctx.tx.get_u32(&sf::DESTINATION_TAG) {
            slep.set_u32(sf::DESTINATION_TAG, dst_tag)?;
        }
        if ctx
            .view
            .rules()
            .enabled(&feature_ids::FIX_INCLUDE_KEYLET_FIELDS)
        {
            slep.set_u32(sf::SEQUENCE, seq)?;
        }

        let Some(owner_node) = owner_dir_add(ctx.view, &acct, paychan_k.key)? else {
            return Ok(TER::TecDirFull);
        };
        slep.set_u64(sf::OWNER_NODE, owner_node)?;

        let Some(dst_node) = owner_dir_add(ctx.view, &dst, paychan_k.key)? else {
            return Ok(TER::TecDirFull);
        };
        slep.set_u64(sf::DESTINATION_NODE, dst_node)?;

        if let Some(sponsor) = reserve_sponsor {
            slep.set_account(sf::SPONSOR, sponsor)?;
        }

        ctx.view.insert(paychan_k.key, slep)?;

        let cur_bal = xrp_drops(sle.get_amount(&sf::BALANCE)).unwrap_or(0);
        if cur_bal < amt_drops {
            return Ok(TER::TecUnfunded);
        }
        sle.set_amount(sf::BALANCE, STAmount::xrp(cur_bal - amt_drops)?)?;
        ctx.view.update(acct_k.key, sle)?;
        adjust_owner_count_sponsored(ctx.view, &acct, reserve_sponsor.as_ref(), 1)?;

        Ok(TER::TesSuccess)
    }
}

// ============================================================================
// PaymentChannelFund (ttPAYCHAN_FUND = 14)
// ============================================================================

/// `PaymentChannelFund` (`ttPAYCHAN_FUND = 14`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct PaymentChannelFund;

impl Transactor for PaymentChannelFund {
    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(channel) = ctx.tx.get_h256(&sf::CHANNEL) else {
            return TER::TemMalformed;
        };
        if ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_2_0) && channel.is_zero() {
            return TER::TemMalformed;
        }

        let Some(amt) = ctx.tx.get_amount(&sf::AMOUNT) else {
            return TER::TemBadAmount;
        };
        if !amt.is_native() || !amt.is_legal_net() || amt.signum() <= 0 {
            return TER::TemBadAmount;
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let chan_id = ctx
            .tx
            .get_h256(&sf::CHANNEL)
            .ok_or(TxEngineError::MissingField("Channel"))?;
        let chan_k = Keylet::new(chan_id, LedgerEntryType::PayChannel);
        let Some(mut slep) = ctx.view.peek(&chan_k)? else {
            return Ok(TER::TecNoEntry);
        };

        let cur_expiration = slep.get_u32(&sf::EXPIRATION);
        if is_channel_expired(ctx.view, slep.get_u32(&sf::CANCEL_AFTER))
            || is_channel_expired(ctx.view, cur_expiration)
        {
            return close_channel(ctx.view, chan_k.key, slep);
        }

        let src = slep
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let tx_acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        if src != tx_acct {
            return Ok(TER::TecNoPermission);
        }

        if let Some(new_exp) = ctx.tx.get_u32(&sf::EXPIRATION) {
            let settle_delay = slep.get_u32(&sf::SETTLE_DELAY).unwrap_or(0);
            let mut min_exp =
                saturating_add_chan(ctx.view.rules(), ctx.view.parent_close_time(), settle_delay);
            if let Some(ce) = cur_expiration {
                if ce < min_exp {
                    min_exp = ce;
                }
            }
            if new_exp < min_exp {
                return Ok(
                    if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0) {
                        TER::TecNoPermission
                    } else {
                        TER::TemBadExpiration
                    },
                );
            }
            slep.set_u32(sf::EXPIRATION, new_exp)?;
            ctx.view.update(chan_k.key, slep.clone())?;
        }

        let acct_k = Keylet::account(&tx_acct);
        let Some(mut sle) = ctx.view.peek(&acct_k)? else {
            return Ok(TER::TefInternal);
        };

        let amt_drops = xrp_drops(ctx.tx.get_amount(&sf::AMOUNT))
            .ok_or(TxEngineError::MissingField("Amount"))?;
        let bal = xrp_drops(sle.get_amount(&sf::BALANCE)).unwrap_or(0);
        let reserve = account_reserve_apply(ctx.view, &sle, 0);
        if bal < reserve {
            return Ok(TER::TecInsufficientReserve);
        }
        if bal < reserve.saturating_add(amt_drops) {
            return Ok(TER::TecUnfunded);
        }

        let dst = slep
            .get_account(&sf::DESTINATION)
            .ok_or(TxEngineError::MissingField("Destination"))?;
        if ctx.view.read(&Keylet::account(&dst))?.is_none() {
            return Ok(TER::TecNoDst);
        }

        let cur_chan_amt = xrp_drops(slep.get_amount(&sf::AMOUNT)).unwrap_or(0);
        let Some(new_chan_amt) = cur_chan_amt.checked_add(amt_drops) else {
            return Ok(TER::TecInternal);
        };
        slep.set_amount(sf::AMOUNT, STAmount::xrp(new_chan_amt)?)?;
        ctx.view.update(chan_k.key, slep)?;

        sle.set_amount(sf::BALANCE, STAmount::xrp(bal - amt_drops)?)?;
        ctx.view.update(acct_k.key, sle)?;

        Ok(TER::TesSuccess)
    }
}

// ============================================================================
// PaymentChannelClaim (ttPAYCHAN_CLAIM = 15)
// ============================================================================

/// `PaymentChannelClaim` (`ttPAYCHAN_CLAIM = 15`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct PaymentChannelClaim;

impl Transactor for PaymentChannelClaim {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.contains(&sf::CREDENTIAL_IDS) && !ctx.rules.enabled(&feature_ids::CREDENTIALS) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_PAYMENT_CHANNEL_CLAIM_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(chan_id) = ctx.tx.get_h256(&sf::CHANNEL) else {
            return TER::TemMalformed;
        };
        if ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_2_0) && chan_id.is_zero() {
            return TER::TemMalformed;
        }

        let bal = ctx.tx.get_amount(&sf::BALANCE);
        if let Some(b) = bal {
            if !b.is_native() || !b.is_legal_net() || b.signum() <= 0 {
                return TER::TemBadAmount;
            }
        }

        let amt = ctx.tx.get_amount(&sf::AMOUNT);
        if let Some(a) = amt {
            if !a.is_native() || !a.is_legal_net() || a.signum() <= 0 {
                return TER::TemBadAmount;
            }
        }

        if let (Some(b), Some(a)) = (bal, amt) {
            if b > a {
                return TER::TemBadAmount;
            }
        }

        if ctx.tx.is_flag(TF_CLOSE) && ctx.tx.is_flag(TF_RENEW) {
            return TER::TemMalformed;
        }

        if let Some(sig) = ctx.tx.get_vl(&sf::SIGNATURE) {
            let (Some(pk_bytes), Some(b)) = (ctx.tx.get_vl(&sf::PUBLIC_KEY), bal) else {
                return TER::TemMalformed;
            };
            let req_drops = xrp_drops(Some(b)).unwrap_or(0);
            let auth_drops = amt.and_then(|a| xrp_drops(Some(a))).unwrap_or(req_drops);
            if req_drops > auth_drops {
                return TER::TemBadAmount;
            }
            if PublicKey::public_key_type(pk_bytes).is_none() {
                return TER::TemMalformed;
            }
            let Ok(pk) = PublicKey::from_slice(pk_bytes) else {
                return TER::TemBadSignature;
            };
            if !pk.verify_prefixed(
                HashPrefix::PaymentChannelClaim,
                &[chan_id.as_bytes(), &auth_drops.to_be_bytes()],
                sig,
            ) {
                return TER::TemBadSignature;
            }
        }

        credentials_check_fields(ctx.tx, ctx.rules)
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        if !ctx.view.rules().enabled(&feature_ids::CREDENTIALS) {
            return TER::TesSuccess;
        }
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        match credentials_valid(ctx.view, ctx.tx, &acct) {
            Ok(ter) => ter,
            Err(_) => TER::TefInternal,
        }
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let chan_id = ctx
            .tx
            .get_h256(&sf::CHANNEL)
            .ok_or(TxEngineError::MissingField("Channel"))?;
        let chan_k = Keylet::new(chan_id, LedgerEntryType::PayChannel);
        let Some(mut slep) = ctx.view.peek(&chan_k)? else {
            return Ok(TER::TecNoTarget);
        };

        let src = slep
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let dst = slep
            .get_account(&sf::DESTINATION)
            .ok_or(TxEngineError::MissingField("Destination"))?;
        let tx_acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;

        let cur_expiration = slep.get_u32(&sf::EXPIRATION);
        if is_channel_expired(ctx.view, slep.get_u32(&sf::CANCEL_AFTER))
            || is_channel_expired(ctx.view, cur_expiration)
        {
            return close_channel(ctx.view, chan_k.key, slep);
        }

        if tx_acct != src && tx_acct != dst {
            return Ok(TER::TecNoPermission);
        }

        if let Some(req_bal_amt) = ctx.tx.get_amount(&sf::BALANCE) {
            let chan_bal = xrp_drops(slep.get_amount(&sf::BALANCE)).unwrap_or(0);
            let chan_funds = xrp_drops(slep.get_amount(&sf::AMOUNT)).unwrap_or(0);
            let req_bal =
                xrp_drops(Some(req_bal_amt)).ok_or(TxEngineError::MissingField("Balance"))?;

            if tx_acct == dst && !ctx.tx.contains(&sf::SIGNATURE) {
                return Ok(
                    if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0) {
                        TER::TecNoPermission
                    } else {
                        TER::TemBadSignature
                    },
                );
            }

            if ctx.tx.contains(&sf::SIGNATURE)
                && ctx.tx.get_vl(&sf::PUBLIC_KEY) != slep.get_vl(&sf::PUBLIC_KEY)
            {
                return Ok(
                    if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0) {
                        TER::TecNoPermission
                    } else {
                        TER::TemBadSigner
                    },
                );
            }

            if req_bal > chan_funds || req_bal <= chan_bal {
                return Ok(TER::TecUnfundedPayment);
            }

            let dst_k = Keylet::account(&dst);
            let Some(mut sled) = ctx.view.peek(&dst_k)? else {
                return Ok(TER::TecNoDst);
            };

            let auth_ter = verify_deposit_preauth(ctx.tx, ctx.view, &tx_acct, &dst, &sled)?;
            if !auth_ter.is_tes_success() {
                return Ok(auth_ter);
            }

            slep.set_amount(sf::BALANCE, req_bal_amt)?;
            let req_delta = req_bal - chan_bal;
            let dst_bal = xrp_drops(sled.get_amount(&sf::BALANCE)).unwrap_or(0);
            sled.set_amount(
                sf::BALANCE,
                STAmount::xrp(dst_bal.saturating_add(req_delta))?,
            )?;
            ctx.view.update(dst_k.key, sled)?;
            ctx.view.update(chan_k.key, slep.clone())?;
        }

        if ctx.tx.is_flag(TF_RENEW) {
            if src != tx_acct {
                return Ok(TER::TecNoPermission);
            }
            slep.remove(&sf::EXPIRATION);
            ctx.view.update(chan_k.key, slep.clone())?;
        }

        if ctx.tx.is_flag(TF_CLOSE) {
            if dst == tx_acct || slep.get_amount(&sf::BALANCE) == slep.get_amount(&sf::AMOUNT) {
                return close_channel(ctx.view, chan_k.key, slep);
            }

            let settle_delay = slep.get_u32(&sf::SETTLE_DELAY).unwrap_or(0);
            let settle_expiration =
                saturating_add_chan(ctx.view.rules(), ctx.view.parent_close_time(), settle_delay);
            if cur_expiration.is_none_or(|ce| ce > settle_expiration) {
                slep.set_u32(sf::EXPIRATION, settle_expiration)?;
                ctx.view.update(chan_k.key, slep)?;
            }
        }

        Ok(TER::TesSuccess)
    }
}
