//! `TrustSet` (`ttTRUST_SET = 20`) transactor implementation.
//!
//! Matches `rippled`'s `TrustSet.h/.cpp` and `RippleStateHelpers.cpp`.

use xrpl_codec::{sf, Issue, LedgerEntryType, SField, STAmount, STObject, TransactionType};
use xrpl_crypto::AccountId;

use crate::amendments::feature_ids;
use crate::directory::adjust_owner_count;
use crate::error::TxEngineError;
use crate::flags::{
    LSF_DEFAULT_RIPPLE, LSF_DISALLOW_INCOMING_TRUSTLINE, LSF_HIGH_AUTH, LSF_HIGH_DEEP_FREEZE,
    LSF_HIGH_FREEZE, LSF_HIGH_NO_RIPPLE, LSF_HIGH_RESERVE, LSF_LOW_AUTH, LSF_LOW_DEEP_FREEZE,
    LSF_LOW_FREEZE, LSF_LOW_NO_RIPPLE, LSF_LOW_RESERVE, LSF_NO_FREEZE, LSF_REQUIRE_AUTH,
    TF_CLEAR_DEEP_FREEZE, TF_CLEAR_FREEZE, TF_CLEAR_NO_RIPPLE, TF_SET_DEEP_FREEZE, TF_SET_FREEZE,
    TF_SET_F_AUTH, TF_SET_NO_RIPPLE, TF_TRUST_SET_MASK,
};
use crate::helpers::{
    account_reserve_apply, is_pseudo_account, read_account, trust_create, trust_delete,
    TrustCreateParams, QUALITY_ONE,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::sponsor::{
    adjust_owner_count_sponsored, check_new_object_reserve, effective_owner_count,
    effective_tx_reserve_sponsor, release_side_sponsor,
};
use crate::view::ApplyView;

/// `TrustSet` (`ttTRUST_SET = 20`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct TrustSet;

fn update_trust_quality(
    rs: &mut STObject,
    b_high: bool,
    present: bool,
    quality: u32,
    low_field: SField,
    high_field: SField,
) -> Result<(u32, u32), TxEngineError> {
    let (mut low, mut high) = if !present {
        (
            rs.get_u32(&low_field).unwrap_or(0),
            rs.get_u32(&high_field).unwrap_or(0),
        )
    } else if quality != 0 {
        rs.set_u32(if b_high { high_field } else { low_field }, quality)?;
        if b_high {
            (rs.get_u32(&low_field).unwrap_or(0), quality)
        } else {
            (quality, rs.get_u32(&high_field).unwrap_or(0))
        }
    } else {
        rs.remove(if b_high { &high_field } else { &low_field });
        if b_high {
            (rs.get_u32(&low_field).unwrap_or(0), 0)
        } else {
            (0, rs.get_u32(&high_field).unwrap_or(0))
        }
    };
    if low == QUALITY_ONE {
        low = 0;
    }
    if high == QUALITY_ONE {
        high = 0;
    }
    Ok((low, high))
}

#[allow(clippy::too_many_arguments)]
fn compute_freeze_flags(
    mut flags: u32,
    b_high: bool,
    b_no_freeze: bool,
    b_set_freeze: bool,
    b_clear_freeze: bool,
    b_set_deep_freeze: bool,
    b_clear_deep_freeze: bool,
) -> u32 {
    let freeze_bit = if b_high {
        LSF_HIGH_FREEZE
    } else {
        LSF_LOW_FREEZE
    };
    let deep_freeze_bit = if b_high {
        LSF_HIGH_DEEP_FREEZE
    } else {
        LSF_LOW_DEEP_FREEZE
    };

    if b_set_freeze && !b_clear_freeze && !b_no_freeze {
        flags |= freeze_bit;
    } else if b_clear_freeze && !b_set_freeze {
        flags &= !freeze_bit;
    }

    if b_set_deep_freeze && !b_clear_deep_freeze && !b_no_freeze {
        flags |= deep_freeze_bit;
    } else if b_clear_deep_freeze && !b_set_deep_freeze {
        flags &= !deep_freeze_bit;
    }

    flags
}

impl Transactor for TrustSet {
    fn flags_mask(&self, ctx: &PreflightContext<'_>) -> u32 {
        if ctx.rules.enabled(&feature_ids::DEEP_FREEZE) {
            TF_TRUST_SET_MASK
        } else {
            TF_TRUST_SET_MASK | TF_SET_DEEP_FREEZE | TF_CLEAR_DEEP_FREEZE
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        if !ctx.rules.enabled(&feature_ids::DEEP_FREEZE)
            && (tx.flags() & (TF_SET_DEEP_FREEZE | TF_CLEAR_DEEP_FREEZE)) != 0
        {
            return TER::TemInvalidFlag;
        }

        let Some(limit) = tx.get_amount(&sf::LIMIT_AMOUNT) else {
            return TER::TemBadLimit;
        };

        if !limit.is_legal_net() {
            return TER::TemBadAmount;
        }
        if limit.is_native() {
            return TER::TemBadLimit;
        }

        let Issue::Iou { currency, issuer } = limit.issue() else {
            return TER::TemBadLimit;
        };

        if currency.is_bad_currency() {
            return TER::TemBadCurrency;
        }
        if limit.is_negative() {
            return TER::TemBadLimit;
        }
        if issuer.is_zero() || issuer == AccountId::NO_ACCOUNT {
            return TER::TemDstNeeded;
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

        let Some(limit) = ctx.tx.get_amount(&sf::LIMIT_AMOUNT) else {
            return TER::TemBadLimit;
        };
        let Issue::Iou {
            currency,
            issuer: dst_acct,
        } = limit.issue()
        else {
            return TER::TemBadLimit;
        };

        let line_keylet = Keylet::ripple_state(&acct, &dst_acct, &currency);
        let existing_line = ctx.view.read(&line_keylet).ok().flatten();
        let line_exists = existing_line.is_some();

        // Enforce granular TrustSet semantics (`TrustSet::checkGranularSemantics`) before
        // `TrustSet::preclaim` checks, matching rippled's `Transactor::preclaim` call order
        // (`checkPermission` runs before transactor `preclaim`).
        if let Some(delegate) = ctx.tx.get_account(&sf::DELEGATE) {
            let tx_perm = u32::from(TransactionType::TrustSet.as_u16()) + 1;
            let has_tx_perm = ctx
                .view
                .read(&Keylet::delegate(&acct, &delegate))
                .ok()
                .flatten()
                .and_then(|d| d.get_array(&sf::PERMISSIONS).cloned())
                .is_some_and(|perms| {
                    perms
                        .iter()
                        .any(|(_, p)| p.get_u32(&sf::PERMISSION_VALUE) == Some(tx_perm))
                });
            if !has_tx_perm {
                let Some(ref rs) = existing_line else {
                    return TER::TerNoDelegatePermission;
                };
                let cur_limit = if acct > dst_acct {
                    rs.get_amount(&sf::HIGH_LIMIT)
                } else {
                    rs.get_amount(&sf::LOW_LIMIT)
                };
                let matches_limit = match (cur_limit, limit) {
                    (
                        Some(STAmount::Iou { value: cur_v, .. }),
                        STAmount::Iou { value: req_v, .. },
                    ) => cur_v == req_v,
                    _ => false,
                };
                if !matches_limit {
                    return TER::TerNoDelegatePermission;
                }
            }
        }

        let b_set_auth = ctx.tx.is_flag(TF_SET_F_AUTH);
        if b_set_auth && !sle.is_flag(LSF_REQUIRE_AUTH) {
            return TER::TefNoAuthRequired;
        }

        if acct == dst_acct {
            return TER::TemDstIsSrc;
        }

        let Ok(Some(sle_dst)) = read_account(ctx.view, &dst_acct) else {
            return TER::TecNoDst;
        };

        if sle_dst.is_flag(LSF_DISALLOW_INCOMING_TRUSTLINE) && !line_exists {
            return TER::TecNoPermission;
        }

        if is_pseudo_account(&sle_dst) {
            if let Some(amm_id) = sle_dst.get_h256(&sf::AMMID) {
                if !line_exists {
                    let Ok(Some(amm_sle)) =
                        ctx.view.read(&Keylet::new(amm_id, LedgerEntryType::Amm))
                    else {
                        return TER::TecInternal;
                    };
                    let Some(lp_tokens) = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE) else {
                        return TER::TecInternal;
                    };
                    if lp_tokens.is_zero() {
                        return TER::TecAmmEmpty;
                    }
                    if lp_tokens.currency() != Some(currency) {
                        return TER::TecNoPermission;
                    }
                }
            } else if sle_dst.contains(&sf::VAULT_ID) || sle_dst.contains(&sf::LOAN_BROKER_ID) {
                if !line_exists {
                    return TER::TecNoPermission;
                }
            } else {
                return TER::TecPseudoAccount;
            }
        }

        if ctx.view.rules().enabled(&feature_ids::DEEP_FREEZE) {
            let b_no_freeze = sle.is_flag(LSF_NO_FREEZE);
            let b_set_freeze = ctx.tx.is_flag(TF_SET_FREEZE);
            let b_set_deep_freeze = ctx.tx.is_flag(TF_SET_DEEP_FREEZE);

            if b_no_freeze && (b_set_freeze || b_set_deep_freeze) {
                return TER::TecNoPermission;
            }

            let b_clear_freeze = ctx.tx.is_flag(TF_CLEAR_FREEZE);
            let b_clear_deep_freeze = ctx.tx.is_flag(TF_CLEAR_DEEP_FREEZE);
            if (b_set_freeze || b_set_deep_freeze) && (b_clear_freeze || b_clear_deep_freeze) {
                return TER::TecNoPermission;
            }

            let b_high = acct > dst_acct;
            let existing_flags = ctx
                .view
                .read(&line_keylet)
                .ok()
                .flatten()
                .map_or(0u32, |s| s.flags());
            let next_flags = compute_freeze_flags(
                existing_flags,
                b_high,
                b_no_freeze,
                b_set_freeze,
                b_clear_freeze,
                b_set_deep_freeze,
                b_clear_deep_freeze,
            );

            let frozen = (next_flags
                & if b_high {
                    LSF_HIGH_FREEZE
                } else {
                    LSF_LOW_FREEZE
                })
                != 0;
            let deep_frozen = (next_flags
                & if b_high {
                    LSF_HIGH_DEEP_FREEZE
                } else {
                    LSF_LOW_DEEP_FREEZE
                })
                != 0;
            if deep_frozen && !frozen {
                return TER::TecNoPermission;
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let limit = ctx
            .tx
            .get_amount(&sf::LIMIT_AMOUNT)
            .ok_or(TxEngineError::MissingField("LimitAmount"))?;
        let STAmount::Iou {
            value: limit_value,
            currency,
            issuer: dst_acct,
        } = limit
        else {
            return Ok(TER::TemBadLimit);
        };

        let b_high = acct > dst_acct;

        let sle = ctx
            .view
            .peek(&Keylet::account(&acct))?
            .ok_or(TxEngineError::MissingField("AccountRoot"))?;
        let reserve_sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle);
        let eff_owner_count = effective_owner_count(&sle);
        let reserve_create = if reserve_sponsor.is_none() && eff_owner_count < 2 {
            0
        } else {
            account_reserve_apply(ctx.view, &sle, 1)
        };

        let b_quality_in = ctx.tx.contains(&sf::QUALITY_IN);
        let b_quality_out = ctx.tx.contains(&sf::QUALITY_OUT);
        let u_quality_in = if b_quality_in {
            ctx.tx.get_u32(&sf::QUALITY_IN).unwrap_or(0)
        } else {
            0
        };
        let mut u_quality_out = if b_quality_out {
            ctx.tx.get_u32(&sf::QUALITY_OUT).unwrap_or(0)
        } else {
            0
        };
        if b_quality_out && u_quality_out == QUALITY_ONE {
            u_quality_out = 0;
        }

        let b_set_auth = ctx.tx.is_flag(TF_SET_F_AUTH);
        let b_set_no_ripple = ctx.tx.is_flag(TF_SET_NO_RIPPLE);
        let b_clear_no_ripple = ctx.tx.is_flag(TF_CLEAR_NO_RIPPLE);
        let b_set_freeze = ctx.tx.is_flag(TF_SET_FREEZE);
        let b_clear_freeze = ctx.tx.is_flag(TF_CLEAR_FREEZE);
        let b_set_deep_freeze = ctx.tx.is_flag(TF_SET_DEEP_FREEZE);
        let b_clear_deep_freeze = ctx.tx.is_flag(TF_CLEAR_DEEP_FREEZE);

        let Some(sle_dst) = ctx.view.peek(&Keylet::account(&dst_acct))? else {
            return Ok(TER::TecNoDst);
        };

        let sa_limit_allow = STAmount::Iou {
            value: limit_value,
            currency,
            issuer: acct,
        };

        let line_keylet = Keylet::ripple_state(&acct, &dst_acct, &currency);
        if let Some(mut rs) = ctx.view.peek(&line_keylet)? {
            let (low_acct, high_acct, sle_low_acct, sle_high_acct) = if b_high {
                (dst_acct, acct, sle_dst, sle)
            } else {
                (acct, dst_acct, sle, sle_dst)
            };

            let zero_bal = STAmount::zero_iou(currency, AccountId::NO_ACCOUNT)?;
            let sa_low_balance = rs.get_amount(&sf::BALANCE).unwrap_or(zero_bal);
            let sa_high_balance = sa_low_balance.neg();

            rs.set_amount(
                if b_high {
                    sf::HIGH_LIMIT
                } else {
                    sf::LOW_LIMIT
                },
                sa_limit_allow,
            )?;

            let sa_low_limit = if b_high {
                rs.get_amount(&sf::LOW_LIMIT)
                    .unwrap_or(STAmount::zero_iou(currency, low_acct)?)
            } else {
                sa_limit_allow
            };
            let sa_high_limit = if b_high {
                sa_limit_allow
            } else {
                rs.get_amount(&sf::HIGH_LIMIT)
                    .unwrap_or(STAmount::zero_iou(currency, high_acct)?)
            };

            let (u_low_quality_in, u_high_quality_in) = update_trust_quality(
                &mut rs,
                b_high,
                b_quality_in,
                u_quality_in,
                sf::LOW_QUALITY_IN,
                sf::HIGH_QUALITY_IN,
            )?;
            let (u_low_quality_out, u_high_quality_out) = update_trust_quality(
                &mut rs,
                b_high,
                b_quality_out,
                u_quality_out,
                sf::LOW_QUALITY_OUT,
                sf::HIGH_QUALITY_OUT,
            )?;

            let u_flags_in = rs.flags();
            let mut u_flags_out = u_flags_in;

            if b_set_no_ripple && !b_clear_no_ripple {
                let signer_bal = if b_high {
                    sa_high_balance
                } else {
                    sa_low_balance
                };
                if signer_bal.is_negative() {
                    return Ok(TER::TecNoPermission);
                }
                u_flags_out |= if b_high {
                    LSF_HIGH_NO_RIPPLE
                } else {
                    LSF_LOW_NO_RIPPLE
                };
            } else if b_clear_no_ripple && !b_set_no_ripple {
                u_flags_out &= !if b_high {
                    LSF_HIGH_NO_RIPPLE
                } else {
                    LSF_LOW_NO_RIPPLE
                };
            }

            let b_no_freeze = if b_high {
                sle_high_acct.is_flag(LSF_NO_FREEZE)
            } else {
                sle_low_acct.is_flag(LSF_NO_FREEZE)
            };
            u_flags_out = compute_freeze_flags(
                u_flags_out,
                b_high,
                b_no_freeze,
                b_set_freeze,
                b_clear_freeze,
                b_set_deep_freeze,
                b_clear_deep_freeze,
            );

            let b_low_def_ripple = sle_low_acct.is_flag(LSF_DEFAULT_RIPPLE);
            let b_high_def_ripple = sle_high_acct.is_flag(LSF_DEFAULT_RIPPLE);

            let b_low_reserve_set = (u_low_quality_in != 0)
                || (u_low_quality_out != 0)
                || (((u_flags_out & LSF_LOW_NO_RIPPLE) == 0) != b_low_def_ripple)
                || ((u_flags_out & LSF_LOW_FREEZE) != 0)
                || !sa_low_limit.is_zero()
                || (!sa_low_balance.is_zero() && !sa_low_balance.is_negative());
            let b_low_reserve_clear = !b_low_reserve_set;

            let b_high_reserve_set = (u_high_quality_in != 0)
                || (u_high_quality_out != 0)
                || (((u_flags_out & LSF_HIGH_NO_RIPPLE) == 0) != b_high_def_ripple)
                || ((u_flags_out & LSF_HIGH_FREEZE) != 0)
                || !sa_high_limit.is_zero()
                || (!sa_high_balance.is_zero() && !sa_high_balance.is_negative());
            let b_high_reserve_clear = !b_high_reserve_set;

            let b_default = b_low_reserve_clear && b_high_reserve_clear;

            let b_low_reserved = rs.is_flag(LSF_LOW_RESERVE);
            let b_high_reserved = rs.is_flag(LSF_HIGH_RESERVE);

            let mut b_reserve_increase = false;

            if b_set_auth {
                u_flags_out |= if b_high { LSF_HIGH_AUTH } else { LSF_LOW_AUTH };
            }

            if b_low_reserve_set && !b_low_reserved {
                if !b_high && reserve_sponsor.is_some() {
                    let ter =
                        check_new_object_reserve(ctx, &sle_low_acct, reserve_sponsor.as_ref())?;
                    if !ter.is_tes_success() {
                        return Ok(TER::TecInsufReserveLine);
                    }
                    adjust_owner_count_sponsored(ctx.view, &low_acct, reserve_sponsor.as_ref(), 1)?;
                    if let Some(sp) = reserve_sponsor {
                        rs.set_account(sf::LOW_SPONSOR, sp)?;
                    }
                } else {
                    let _ = adjust_owner_count(ctx.view, &low_acct, 1)?;
                }
                u_flags_out |= LSF_LOW_RESERVE;
                if !b_high {
                    b_reserve_increase = true;
                }
            }
            if b_low_reserve_clear && b_low_reserved {
                release_side_sponsor(ctx.view, &low_acct, &rs, &sf::LOW_SPONSOR)?;
                rs.remove(&sf::LOW_SPONSOR);
                u_flags_out &= !LSF_LOW_RESERVE;
            }

            if b_high_reserve_set && !b_high_reserved {
                if b_high && reserve_sponsor.is_some() {
                    let ter =
                        check_new_object_reserve(ctx, &sle_high_acct, reserve_sponsor.as_ref())?;
                    if !ter.is_tes_success() {
                        return Ok(TER::TecInsufReserveLine);
                    }
                    adjust_owner_count_sponsored(
                        ctx.view,
                        &high_acct,
                        reserve_sponsor.as_ref(),
                        1,
                    )?;
                    if let Some(sp) = reserve_sponsor {
                        rs.set_account(sf::HIGH_SPONSOR, sp)?;
                    }
                } else {
                    let _ = adjust_owner_count(ctx.view, &high_acct, 1)?;
                }
                u_flags_out |= LSF_HIGH_RESERVE;
                if b_high {
                    b_reserve_increase = true;
                }
            }
            if b_high_reserve_clear && b_high_reserved {
                release_side_sponsor(ctx.view, &high_acct, &rs, &sf::HIGH_SPONSOR)?;
                rs.remove(&sf::HIGH_SPONSOR);
                u_flags_out &= !LSF_HIGH_RESERVE;
            }

            if u_flags_in != u_flags_out {
                rs.set_u32(sf::FLAGS, u_flags_out)?;
            }

            if b_default || currency.is_bad_currency() {
                trust_delete(ctx.view, rs, &low_acct, &high_acct)
            } else if b_reserve_increase
                && reserve_sponsor.is_none()
                && ctx.pre_fee_balance < reserve_create
            {
                Ok(TER::TecInsufReserveLine)
            } else {
                ctx.view.update(line_keylet.key, rs)?;
                Ok(TER::TesSuccess)
            }
        } else if limit.is_zero()
            && (!b_quality_in || u_quality_in == 0)
            && (!b_quality_out || u_quality_out == 0)
            && !b_set_auth
        {
            Ok(TER::TecNoLineRedundant)
        } else {
            if reserve_sponsor.is_some() {
                let ter = check_new_object_reserve(ctx, &sle, reserve_sponsor.as_ref())?;
                if !ter.is_tes_success() {
                    return Ok(TER::TecNoLineInsufReserve);
                }
            } else if ctx.pre_fee_balance < reserve_create {
                return Ok(TER::TecNoLineInsufReserve);
            }
            let sa_balance = STAmount::zero_iou(currency, AccountId::NO_ACCOUNT)?;
            let ter = trust_create(
                ctx.view,
                &TrustCreateParams {
                    src: acct,
                    dst: dst_acct,
                    currency,
                    balance: sa_balance,
                    limit: sa_limit_allow,
                    auth: b_set_auth,
                    no_ripple: b_set_no_ripple && !b_clear_no_ripple,
                    freeze: b_set_freeze && !b_clear_freeze,
                    deep_freeze: b_set_deep_freeze,
                    quality_in: u_quality_in,
                    quality_out: u_quality_out,
                },
            )?;
            if ter.is_tes_success() {
                if let Some(sp) = reserve_sponsor {
                    let _ = adjust_owner_count(ctx.view, &acct, -1)?;
                    adjust_owner_count_sponsored(ctx.view, &acct, Some(&sp), 1)?;
                    if let Some(mut rs) = ctx.view.peek(&line_keylet)? {
                        rs.set_account(
                            if b_high {
                                sf::HIGH_SPONSOR
                            } else {
                                sf::LOW_SPONSOR
                            },
                            sp,
                        )?;
                        ctx.view.update(line_keylet.key, rs)?;
                    }
                }
            }
            Ok(ter)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amendments::Rules;
    use crate::fees::FeeSettings;
    use crate::flags::ApplyFlags;
    use crate::helpers::create_account_root;
    use crate::tx::TransactionEngine;
    use crate::view::OpenView;
    use xrpl_codec::{Currency, LedgerEntryType, STObject};
    use xrpl_crypto::{KeyType, Seed};

    /// MEDIUM #12: Delegated `TrustSet` with a missing issuer returns `TerNoDelegatePermission`
    /// (not `TecNoDst`), matching rippled's `checkPermission` -> `checkGranularSemantics` order.
    #[test]
    fn delegated_trust_set_missing_issuer_returns_ter_no_delegate_permission() {
        let alice = Seed::from_bytes([41u8; 16])
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap()
            .0
            .account_id();
        let (del_apk, _) = Seed::from_bytes([42u8; 16])
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let delegate = del_apk.account_id();
        let missing_issuer = Seed::from_bytes([43u8; 16])
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap()
            .0
            .account_id();

        let rules = Rules::from_ids([feature_ids::PERMISSION_DELEGATION_V1_1]);
        let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
        view.raw_insert(
            Keylet::account(&alice).key,
            &create_account_root(alice, 100_000_000, 1).unwrap(),
        )
        .unwrap();
        view.raw_insert(
            Keylet::account(&delegate).key,
            &create_account_root(delegate, 100_000_000, 1).unwrap(),
        )
        .unwrap();

        // Delegate holds granular TrustlineAuthorize (65537), not full TrustSet.
        let mut perm = STObject::new();
        perm.set_u32(sf::PERMISSION_VALUE, 65537).unwrap();
        let mut del_sle = STObject::new();
        del_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Delegate.as_u16())
            .unwrap();
        del_sle.set_u32(sf::FLAGS, 0).unwrap();
        del_sle.set_account(sf::ACCOUNT, alice).unwrap();
        del_sle.set_account(sf::AUTHORIZE, delegate).unwrap();
        del_sle
            .set_array(
                sf::PERMISSIONS,
                xrpl_codec::STArray(vec![(sf::PERMISSION, perm)]),
            )
            .unwrap();
        del_sle.set_u64(sf::OWNER_NODE, 0).unwrap();
        view.raw_insert(Keylet::delegate(&alice, &delegate).key, &del_sle)
            .unwrap();

        let usd = Currency::from_iso("USD").unwrap();
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, alice).unwrap();
        tx.set_account(sf::DELEGATE, delegate).unwrap();
        tx.set_amount(
            sf::LIMIT_AMOUNT,
            STAmount::iou(100, 0, usd, missing_issuer).unwrap(),
        )
        .unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        tx.set_u32(sf::FLAGS, crate::flags::TF_SET_F_AUTH).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, del_apk.0.as_bytes().to_vec())
            .unwrap();

        let res = TransactionEngine::new()
            .apply(&mut view, &tx, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res.ter, TER::TerNoDelegatePermission);
    }
}
