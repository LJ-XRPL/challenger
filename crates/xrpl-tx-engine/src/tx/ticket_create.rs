//! `TicketCreate` (`ttTICKET_CREATE = 10`) transactor implementation.
//!
//! Matches `rippled`'s `TicketCreate.h/.cpp`.

use xrpl_codec::{sf, LedgerEntryType, STObject};

use crate::directory::{adjust_owner_count, owner_dir_add};
use crate::error::TxEngineError;
use crate::helpers::{account_reserve_apply, read_account};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::view::ApplyView;

const K_MIN_TICKET_COUNT: u32 = 1;
const K_MAX_TICKET_COUNT: u32 = 250;

/// `TicketCreate` (`ttTICKET_CREATE = 10`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct TicketCreate;

impl Transactor for TicketCreate {
    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(count) = ctx.tx.get_u32(&sf::TICKET_COUNT) else {
            return TER::TemMalformed;
        };
        if !(K_MIN_TICKET_COUNT..=K_MAX_TICKET_COUNT).contains(&count) {
            return TER::TemInvalidCount;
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

        let cur_ticket_count = sle.get_u32(&sf::TICKET_COUNT).unwrap_or(0);
        let added_tickets = ctx.tx.get_u32(&sf::TICKET_COUNT).unwrap_or(0);
        let is_ticket = ctx.tx.contains(&sf::TICKET_SEQUENCE);
        let consumed_tickets = u32::from(is_ticket);

        if cur_ticket_count
            .saturating_add(added_tickets)
            .saturating_sub(consumed_tickets)
            > K_MAX_TICKET_COUNT
        {
            return TER::TecDirFull;
        }

        // Prevent `u32` sequence-space overflow in `do_apply` (matching `transactor.rs`
        // non-wrapping `AccountRoot.Sequence` saturation and preserving unique ticket keylets).
        let cur_seq = sle.get_u32(&sf::SEQUENCE).unwrap_or(0);
        let first_ticket_seq = if is_ticket {
            cur_seq
        } else {
            let Some(next) = cur_seq.checked_add(1) else {
                return TER::TecDirFull;
            };
            next
        };
        if first_ticket_seq.checked_add(added_tickets).is_none() {
            return TER::TecDirFull;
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

        let ticket_count = ctx
            .tx
            .get_u32(&sf::TICKET_COUNT)
            .ok_or(TxEngineError::MissingField("TicketCount"))?;

        if ctx.pre_fee_balance < account_reserve_apply(ctx.view, &sle, ticket_count as i32) {
            return Ok(TER::TecInsufficientReserve);
        }

        let first_ticket_seq = sle.get_u32(&sf::SEQUENCE).unwrap_or(0);
        let tx_seq = ctx.tx.get_u32(&sf::SEQUENCE).unwrap_or(0);
        if tx_seq != 0 && tx_seq != first_ticket_seq.saturating_sub(1) {
            return Ok(TER::TefInternal);
        }

        let Some(next_seq) = first_ticket_seq.checked_add(ticket_count) else {
            return Ok(TER::TecDirFull);
        };

        for i in 0..ticket_count {
            let Some(cur_ticket_seq) = first_ticket_seq.checked_add(i) else {
                return Ok(TER::TecDirFull);
            };
            let ticket_k = Keylet::ticket(&acct, cur_ticket_seq);
            let Some(page) = owner_dir_add(ctx.view, &acct, ticket_k.key)? else {
                return Ok(TER::TecDirFull);
            };

            let mut ticket_sle = STObject::new();
            ticket_sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Ticket.as_u16())?;
            ticket_sle.set_u32(sf::FLAGS, 0)?;
            ticket_sle.set_account(sf::ACCOUNT, acct)?;
            ticket_sle.set_u32(sf::TICKET_SEQUENCE, cur_ticket_seq)?;
            ticket_sle.set_u64(sf::OWNER_NODE, page)?;

            ctx.view.insert(ticket_k.key, ticket_sle)?;
        }

        let old_ticket_count = sle.get_u32(&sf::TICKET_COUNT).unwrap_or(0);
        sle.set_u32(
            sf::TICKET_COUNT,
            old_ticket_count.saturating_add(ticket_count),
        )?;
        sle.set_u32(sf::SEQUENCE, next_seq)?;
        ctx.view.update(acct_keylet.key, sle)?;

        let _ = adjust_owner_count(ctx.view, &acct, ticket_count as i32)?;
        Ok(TER::TesSuccess)
    }
}
