//! `LoanPay` (`ttLOAN_PAY = 84`).
//!
//! First cut: the borrower pays the loan off by erasing it. Partial payments
//! and vault cash posting are the next iteration.

use xrpl_codec::{sf, LedgerEntryType};

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::view::ApplyView;

/// `LoanPay` (`ttLOAN_PAY = 84`).
#[derive(Debug, Clone, Copy, Default)]
pub struct LoanPay;

impl Transactor for LoanPay {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.rules.enabled(&feature_ids::LENDING_PROTOCOL) {
            TER::TesSuccess
        } else {
            TER::TemDisabled
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_h256(&sf::LOAN_ID).is_none_or(|id| id.is_zero()) {
            TER::TemInvalid
        } else {
            TER::TesSuccess
        }
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(id) = ctx.tx.get_h256(&sf::LOAN_ID) else {
            return TER::TemMalformed;
        };
        match ctx.view.read(&Keylet::new(id, LedgerEntryType::Loan)) {
            Ok(Some(loan)) => {
                if loan.get_account(&sf::BORROWER) == ctx.tx.get_account(&sf::ACCOUNT) {
                    TER::TesSuccess
                } else {
                    TER::TecNoPermission
                }
            }
            Ok(None) => TER::TecNoEntry,
            Err(_) => TER::TefException,
        }
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let id = ctx
            .tx
            .get_h256(&sf::LOAN_ID)
            .ok_or(TxEngineError::MissingField("LoanID"))?;
        let Some(loan) = ctx.view.peek(&Keylet::new(id, LedgerEntryType::Loan))? else {
            return Ok(TER::TecNoEntry);
        };
        ctx.view.erase(id, loan)?;
        Ok(TER::TesSuccess)
    }
}
