//! `LoanSet` (`ttLOAN_SET = 80`).
//!
//! First cut: creates the loan object under the broker and stamps the borrower.
//! Amortization and the counterparty signature are the next iteration.

use xrpl_codec::{sf, LedgerEntryType, STObject};

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::view::ApplyView;

/// `LoanSet` (`ttLOAN_SET = 80`).
#[derive(Debug, Clone, Copy, Default)]
pub struct LoanSet;

impl Transactor for LoanSet {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.rules.enabled(&feature_ids::LENDING_PROTOCOL) {
            TER::TesSuccess
        } else {
            TER::TemDisabled
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_h256(&sf::LOAN_BROKER_ID).is_none_or(|id| id.is_zero()) {
            TER::TemInvalid
        } else {
            TER::TesSuccess
        }
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(id) = ctx.tx.get_h256(&sf::LOAN_BROKER_ID) else {
            return TER::TemMalformed;
        };
        match ctx.view.read(&Keylet::new(id, LedgerEntryType::LoanBroker)) {
            Ok(Some(_)) => TER::TesSuccess,
            Ok(None) => TER::TecNoEntry,
            Err(_) => TER::TefException,
        }
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let broker_id = ctx
            .tx
            .get_h256(&sf::LOAN_BROKER_ID)
            .ok_or(TxEngineError::MissingField("LoanBrokerID"))?;
        let broker_k = Keylet::new(broker_id, LedgerEntryType::LoanBroker);
        let Some(mut broker) = ctx.view.peek(&broker_k)? else {
            return Ok(TER::TecNoEntry);
        };
        let seq = broker.get_u32(&sf::LOAN_SEQUENCE).unwrap_or(1);
        let borrower = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let loan_k = Keylet::loan(&broker_id, seq);
        let mut loan = STObject::new();
        loan.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Loan.as_u16())?;
        loan.set_account(sf::BORROWER, borrower)?;
        loan.set_h256(sf::LOAN_BROKER_ID, broker_id)?;
        if let Some(vault_id) = broker.get_h256(&sf::VAULT_ID) {
            loan.set_h256(sf::VAULT_ID, vault_id)?;
        }
        loan.set_u32(sf::SEQUENCE, seq)?;
        if let Some(amount) = ctx.tx.get_amount(&sf::AMOUNT) {
            loan.set_amount(sf::AMOUNT, amount)?;
        }
        ctx.view.insert(loan_k.key, loan)?;
        broker.set_u32(sf::LOAN_SEQUENCE, seq.saturating_add(1))?;
        ctx.view.update(broker_k.key, broker)?;
        Ok(TER::TesSuccess)
    }
}
