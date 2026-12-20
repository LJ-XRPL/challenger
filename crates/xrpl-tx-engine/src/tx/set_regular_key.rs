//! `SetRegularKey` (`ttREGULAR_KEY_SET = 5`) transactor implementation.
//!
//! Matches `rippled`'s `SetRegularKey.h/.cpp`.

use xrpl_codec::sf;

use crate::error::TxEngineError;
use crate::flags::{LSF_DISABLE_MASTER, LSF_PASSWORD_SPENT};
use crate::helpers::read_account;
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{
    default_base_fee, is_master_key_used_with_rules, ApplyContext, PreclaimContext,
    PreflightContext, Transactor,
};
use crate::view::ApplyView;

/// `SetRegularKey` (`ttREGULAR_KEY_SET = 5`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct SetRegularKey;

impl Transactor for SetRegularKey {
    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if let (Some(acct), Some(reg_key)) = (
            ctx.tx.get_account(&sf::ACCOUNT),
            ctx.tx.get_account(&sf::REGULAR_KEY),
        ) {
            if acct == reg_key {
                return TER::TemBadRegKey;
            }
        }
        TER::TesSuccess
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        if is_master_key_used_with_rules(ctx.tx, ctx.view.rules()) {
            if let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) {
                if let Ok(Some(sle)) = read_account(ctx.view, &acct) {
                    if !sle.is_flag(LSF_PASSWORD_SPENT) {
                        return 0;
                    }
                }
            }
        }
        default_base_fee(ctx.view, ctx.tx)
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

        if ctx.base_fee == 0 {
            sle.set_flag(LSF_PASSWORD_SPENT);
        }

        if let Some(reg_key) = ctx.tx.get_account(&sf::REGULAR_KEY) {
            sle.set_account(sf::REGULAR_KEY, reg_key)?;
        } else {
            if sle.is_flag(LSF_DISABLE_MASTER) && ctx.view.peek(&Keylet::signers(&acct))?.is_none()
            {
                return Ok(TER::TecNoAlternativeKey);
            }
            sle.remove(&sf::REGULAR_KEY);
        }

        ctx.view.update(acct_keylet.key, sle)?;
        Ok(TER::TesSuccess)
    }
}
