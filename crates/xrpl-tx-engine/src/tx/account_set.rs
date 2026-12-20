//! `AccountSet` (`ttACCOUNT_SET = 3`) transactor implementation.
//!
//! Matches `rippled`'s `AccountSet.h/.cpp`.

use xrpl_codec::sf;
use xrpl_crypto::Hash256;

use crate::amendments::feature_ids;
use crate::directory::dir_is_empty;
use crate::error::TxEngineError;
use crate::flags::{
    ApplyFlags, ASF_ACCOUNT_TXN_ID, ASF_ALLOW_TRUST_LINE_CLAWBACK, ASF_ALLOW_TRUST_LINE_LOCKING,
    ASF_AUTHORIZED_NFTOKEN_MINTER, ASF_DEFAULT_RIPPLE, ASF_DEPOSIT_AUTH, ASF_DISABLE_MASTER,
    ASF_DISALLOW_INCOMING_CHECK, ASF_DISALLOW_INCOMING_NFTOKEN_OFFER,
    ASF_DISALLOW_INCOMING_PAY_CHAN, ASF_DISALLOW_INCOMING_TRUSTLINE, ASF_DISALLOW_XRP,
    ASF_GLOBAL_FREEZE, ASF_NO_FREEZE, ASF_REQUIRE_AUTH, ASF_REQUIRE_DEST,
    LSF_ALLOW_TRUST_LINE_CLAWBACK, LSF_ALLOW_TRUST_LINE_LOCKING, LSF_DEFAULT_RIPPLE,
    LSF_DEPOSIT_AUTH, LSF_DISABLE_MASTER, LSF_DISALLOW_INCOMING_CHECK,
    LSF_DISALLOW_INCOMING_NFTOKEN_OFFER, LSF_DISALLOW_INCOMING_PAY_CHAN,
    LSF_DISALLOW_INCOMING_TRUSTLINE, LSF_DISALLOW_XRP, LSF_GLOBAL_FREEZE, LSF_NO_FREEZE,
    LSF_REQUIRE_AUTH, LSF_REQUIRE_DEST_TAG, TF_ACCOUNT_SET_MASK, TF_ALLOW_XRP, TF_DISALLOW_XRP,
    TF_OPTIONAL_AUTH, TF_OPTIONAL_DEST_TAG, TF_REQUIRE_AUTH, TF_REQUIRE_DEST_TAG,
};
use crate::helpers::{read_account, QUALITY_ONE};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{
    is_master_key_used_with_rules, ApplyContext, PreclaimContext, PreflightContext, Transactor,
};
use crate::view::{ApplyView, ReadView};

const K_MAX_DOMAIN_LENGTH: usize = 256;
const K_MIN_TICK_SIZE: u8 = 3;
const K_MAX_TICK_SIZE: u8 = 16;

/// `AccountSet` (`ttACCOUNT_SET = 3`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct AccountSet;

impl Transactor for AccountSet {
    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_ACCOUNT_SET_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        let set_flag = tx.get_u32(&sf::SET_FLAG).unwrap_or(0);
        let clear_flag = tx.get_u32(&sf::CLEAR_FLAG).unwrap_or(0);

        if set_flag != 0 && set_flag == clear_flag {
            return TER::TemInvalidFlag;
        }

        // Contradictory flag checks (legacy tx flags + asf* SetFlag/ClearFlag).
        let b_set_require_auth = tx.is_flag(TF_REQUIRE_AUTH) || set_flag == ASF_REQUIRE_AUTH;
        let b_clear_require_auth = tx.is_flag(TF_OPTIONAL_AUTH) || clear_flag == ASF_REQUIRE_AUTH;
        if b_set_require_auth && b_clear_require_auth {
            return TER::TemInvalidFlag;
        }

        let b_set_require_dest = tx.is_flag(TF_REQUIRE_DEST_TAG) || set_flag == ASF_REQUIRE_DEST;
        let b_clear_require_dest =
            tx.is_flag(TF_OPTIONAL_DEST_TAG) || clear_flag == ASF_REQUIRE_DEST;
        if b_set_require_dest && b_clear_require_dest {
            return TER::TemInvalidFlag;
        }

        let b_set_disallow_xrp = tx.is_flag(TF_DISALLOW_XRP) || set_flag == ASF_DISALLOW_XRP;
        let b_clear_disallow_xrp = tx.is_flag(TF_ALLOW_XRP) || clear_flag == ASF_DISALLOW_XRP;
        if b_set_disallow_xrp && b_clear_disallow_xrp {
            return TER::TemInvalidFlag;
        }

        if let Some(rate) = tx.get_u32(&sf::TRANSFER_RATE) {
            if rate != 0 && !(QUALITY_ONE..=2 * QUALITY_ONE).contains(&rate) {
                return TER::TemBadTransferRate;
            }
        }

        if let Some(tick) = tx.get_u8(&sf::TICK_SIZE) {
            if tick != 0 && !(K_MIN_TICK_SIZE..=K_MAX_TICK_SIZE).contains(&tick) {
                return TER::TemBadTickSize;
            }
        }

        if let Some(mk) = tx.get_vl(&sf::MESSAGE_KEY) {
            // `rippled`'s `AccountSet::preflight` checks `publicKeyType(slice)` (33 bytes
            // with prefix 0x02, 0x03, or 0xED), without secp256k1 curve-point validation.
            let valid_pk_type = mk.len() == 33 && matches!(mk[0], 0x02 | 0x03 | 0xED);
            if !mk.is_empty() && !valid_pk_type {
                return TER::TelBadPublicKey;
            }
        }

        if let Some(domain) = tx.get_vl(&sf::DOMAIN) {
            if domain.len() > K_MAX_DOMAIN_LENGTH {
                return TER::TelBadDomain;
            }
        }

        if set_flag == ASF_AUTHORIZED_NFTOKEN_MINTER && !tx.contains(&sf::NFTOKEN_MINTER) {
            return TER::TemMalformed;
        }
        if clear_flag == ASF_AUTHORIZED_NFTOKEN_MINTER && tx.contains(&sf::NFTOKEN_MINTER) {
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

        let set_flag = ctx.tx.get_u32(&sf::SET_FLAG).unwrap_or(0);
        let b_set_require_auth = ctx.tx.is_flag(TF_REQUIRE_AUTH) || set_flag == ASF_REQUIRE_AUTH;

        if b_set_require_auth && !sle.is_flag(LSF_REQUIRE_AUTH) {
            match dir_is_empty(ctx.view, &Keylet::owner_dir(&acct)) {
                Ok(true) => {}
                Ok(false) => {
                    return if ctx.flags.contains(ApplyFlags::RETRY) {
                        TER::TerOwners
                    } else {
                        TER::TecOwners
                    };
                }
                Err(_) => return TER::TefBadLedger,
            }
        }

        if set_flag == ASF_ALLOW_TRUST_LINE_CLAWBACK {
            if sle.is_flag(LSF_NO_FREEZE) {
                return TER::TecNoPermission;
            }
            match dir_is_empty(ctx.view, &Keylet::owner_dir(&acct)) {
                Ok(true) => {}
                Ok(false) => return TER::TecOwners,
                Err(_) => return TER::TefBadLedger,
            }
        } else if set_flag == ASF_NO_FREEZE && sle.is_flag(LSF_ALLOW_TRUST_LINE_CLAWBACK) {
            return TER::TecNoPermission;
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let acct_keylet = Keylet::account(&acct);
        let Some(mut sle) = ctx.view.peek(&acct_keylet)? else {
            return Ok(TER::TefInternal);
        };

        let tx = ctx.tx;
        let set_flag = tx.get_u32(&sf::SET_FLAG).unwrap_or(0);
        let clear_flag = tx.get_u32(&sf::CLEAR_FLAG).unwrap_or(0);
        let sig_with_master = is_master_key_used_with_rules(tx, ctx.view.rules());

        let flags_in = sle.flags();
        let mut flags_out = flags_in;

        // 1. RequireAuth
        let b_set_require_auth = tx.is_flag(TF_REQUIRE_AUTH) || set_flag == ASF_REQUIRE_AUTH;
        let b_clear_require_auth = tx.is_flag(TF_OPTIONAL_AUTH) || clear_flag == ASF_REQUIRE_AUTH;
        if b_set_require_auth && (flags_in & LSF_REQUIRE_AUTH) == 0 {
            flags_out |= LSF_REQUIRE_AUTH;
        } else if b_clear_require_auth && (flags_in & LSF_REQUIRE_AUTH) != 0 {
            flags_out &= !LSF_REQUIRE_AUTH;
        }

        // 2. RequireDestTag
        let b_set_require_dest = tx.is_flag(TF_REQUIRE_DEST_TAG) || set_flag == ASF_REQUIRE_DEST;
        let b_clear_require_dest =
            tx.is_flag(TF_OPTIONAL_DEST_TAG) || clear_flag == ASF_REQUIRE_DEST;
        if b_set_require_dest && (flags_in & LSF_REQUIRE_DEST_TAG) == 0 {
            flags_out |= LSF_REQUIRE_DEST_TAG;
        } else if b_clear_require_dest && (flags_in & LSF_REQUIRE_DEST_TAG) != 0 {
            flags_out &= !LSF_REQUIRE_DEST_TAG;
        }

        // 3. DisallowXRP
        let b_set_disallow_xrp = tx.is_flag(TF_DISALLOW_XRP) || set_flag == ASF_DISALLOW_XRP;
        let b_clear_disallow_xrp = tx.is_flag(TF_ALLOW_XRP) || clear_flag == ASF_DISALLOW_XRP;
        if b_set_disallow_xrp && (flags_in & LSF_DISALLOW_XRP) == 0 {
            flags_out |= LSF_DISALLOW_XRP;
        } else if b_clear_disallow_xrp && (flags_in & LSF_DISALLOW_XRP) != 0 {
            flags_out &= !LSF_DISALLOW_XRP;
        }

        // 4. DisableMaster
        if set_flag == ASF_DISABLE_MASTER && (flags_in & LSF_DISABLE_MASTER) == 0 {
            if !sig_with_master {
                return Ok(TER::TecNeedMasterKey);
            }
            if !sle.contains(&sf::REGULAR_KEY) && ctx.view.peek(&Keylet::signers(&acct))?.is_none()
            {
                return Ok(TER::TecNoAlternativeKey);
            }
            flags_out |= LSF_DISABLE_MASTER;
        } else if clear_flag == ASF_DISABLE_MASTER && (flags_in & LSF_DISABLE_MASTER) != 0 {
            flags_out &= !LSF_DISABLE_MASTER;
        }

        // 5. DefaultRipple
        if set_flag == ASF_DEFAULT_RIPPLE {
            flags_out |= LSF_DEFAULT_RIPPLE;
        } else if clear_flag == ASF_DEFAULT_RIPPLE {
            flags_out &= !LSF_DEFAULT_RIPPLE;
        }

        // 6. NoFreeze (set-only; clear ignored)
        if set_flag == ASF_NO_FREEZE {
            if !sig_with_master && (flags_in & LSF_DISABLE_MASTER) == 0 {
                return Ok(TER::TecNeedMasterKey);
            }
            flags_out |= LSF_NO_FREEZE;
        }

        // 7. GlobalFreeze (clear ignored if lsfNoFreeze is set)
        if set_flag == ASF_GLOBAL_FREEZE {
            flags_out |= LSF_GLOBAL_FREEZE;
        } else if clear_flag == ASF_GLOBAL_FREEZE && (flags_out & LSF_NO_FREEZE) == 0 {
            flags_out &= !LSF_GLOBAL_FREEZE;
        }

        // 8. AccountTxnID
        if set_flag == ASF_ACCOUNT_TXN_ID && !sle.contains(&sf::ACCOUNT_TXN_ID) {
            sle.set_h256(sf::ACCOUNT_TXN_ID, Hash256::ZERO)?;
        } else if clear_flag == ASF_ACCOUNT_TXN_ID && sle.contains(&sf::ACCOUNT_TXN_ID) {
            sle.remove(&sf::ACCOUNT_TXN_ID);
        }

        // 9. DepositAuth
        if set_flag == ASF_DEPOSIT_AUTH {
            flags_out |= LSF_DEPOSIT_AUTH;
        } else if clear_flag == ASF_DEPOSIT_AUTH {
            flags_out &= !LSF_DEPOSIT_AUTH;
        }

        // 10. Optional sentinel-cleared fields
        if let Some(email) = tx.get_h128(&sf::EMAIL_HASH) {
            if email.is_zero() {
                sle.remove(&sf::EMAIL_HASH);
            } else {
                sle.set_h128(sf::EMAIL_HASH, email)?;
            }
        }

        if let Some(locator) = tx.get_h256(&sf::WALLET_LOCATOR) {
            if locator.is_zero() {
                sle.remove(&sf::WALLET_LOCATOR);
            } else {
                sle.set_h256(sf::WALLET_LOCATOR, locator)?;
            }
        }

        if let Some(mk) = tx.get_vl(&sf::MESSAGE_KEY) {
            if mk.is_empty() {
                sle.remove(&sf::MESSAGE_KEY);
            } else {
                sle.set_vl(sf::MESSAGE_KEY, mk.to_vec())?;
            }
        }

        if let Some(domain) = tx.get_vl(&sf::DOMAIN) {
            if domain.is_empty() {
                sle.remove(&sf::DOMAIN);
            } else {
                sle.set_vl(sf::DOMAIN, domain.to_vec())?;
            }
        }

        if let Some(rate) = tx.get_u32(&sf::TRANSFER_RATE) {
            if rate == 0 || rate == QUALITY_ONE {
                sle.remove(&sf::TRANSFER_RATE);
            } else {
                sle.set_u32(sf::TRANSFER_RATE, rate)?;
            }
        }

        if let Some(tick) = tx.get_u8(&sf::TICK_SIZE) {
            if tick == 0 || tick == K_MAX_TICK_SIZE {
                sle.remove(&sf::TICK_SIZE);
            } else {
                sle.set_u8(sf::TICK_SIZE, tick)?;
            }
        }

        // 11. AuthorizedNFTokenMinter
        if set_flag == ASF_AUTHORIZED_NFTOKEN_MINTER {
            if let Some(val) = tx.get(&sf::NFTOKEN_MINTER) {
                sle.insert(sf::NFTOKEN_MINTER, val.clone())?;
            }
        } else if clear_flag == ASF_AUTHORIZED_NFTOKEN_MINTER && sle.contains(&sf::NFTOKEN_MINTER) {
            sle.remove(&sf::NFTOKEN_MINTER);
        }

        // 12. DisallowIncoming* (12..=15)
        apply_flag_pair(
            set_flag,
            clear_flag,
            ASF_DISALLOW_INCOMING_NFTOKEN_OFFER,
            LSF_DISALLOW_INCOMING_NFTOKEN_OFFER,
            &mut flags_out,
        );
        apply_flag_pair(
            set_flag,
            clear_flag,
            ASF_DISALLOW_INCOMING_CHECK,
            LSF_DISALLOW_INCOMING_CHECK,
            &mut flags_out,
        );
        apply_flag_pair(
            set_flag,
            clear_flag,
            ASF_DISALLOW_INCOMING_PAY_CHAN,
            LSF_DISALLOW_INCOMING_PAY_CHAN,
            &mut flags_out,
        );
        apply_flag_pair(
            set_flag,
            clear_flag,
            ASF_DISALLOW_INCOMING_TRUSTLINE,
            LSF_DISALLOW_INCOMING_TRUSTLINE,
            &mut flags_out,
        );

        // 13. AllowTrustLineLocking (17), gated by featureTokenEscrow
        if ctx.view.rules().enabled(&feature_ids::TOKEN_ESCROW) {
            apply_flag_pair(
                set_flag,
                clear_flag,
                ASF_ALLOW_TRUST_LINE_LOCKING,
                LSF_ALLOW_TRUST_LINE_LOCKING,
                &mut flags_out,
            );
        }

        // 14. AllowTrustLineClawback (16) (set-only; clear ignored)
        if set_flag == ASF_ALLOW_TRUST_LINE_CLAWBACK {
            flags_out |= LSF_ALLOW_TRUST_LINE_CLAWBACK;
        }

        if flags_out != flags_in {
            sle.set_u32(sf::FLAGS, flags_out)?;
        }

        ctx.view.update(acct_keylet.key, sle)?;
        Ok(TER::TesSuccess)
    }
}

#[inline]
fn apply_flag_pair(set_flag: u32, clear_flag: u32, asf: u32, lsf: u32, flags_out: &mut u32) {
    if set_flag == asf {
        *flags_out |= lsf;
    } else if clear_flag == asf {
        *flags_out &= !lsf;
    }
}
