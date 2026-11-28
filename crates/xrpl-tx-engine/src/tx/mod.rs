//! XRPL transaction transactors and unified dispatch engine.
//!
//! Group A transactors (`AccountSet`, `SetRegularKey`, `SignerListSet`, `TicketCreate`,
//! `EscrowCreate`, `EscrowFinish`, `EscrowCancel`) and Group B transactors (`Payment`,
//! `TrustSet`, `OfferCreate`, `OfferCancel`) are all implemented and wired.

pub mod account_set;
pub mod change;
pub mod escrow;
pub mod flow;
pub mod offer;
pub mod payment;
pub mod set_regular_key;
pub mod signer_list_set;
pub mod ticket_create;
pub mod trust_set;

pub use account_set::AccountSet;
pub use change::{build_enable_amendment_pseudo_tx, is_pseudo_tx, Change};
pub use escrow::{EscrowCancel, EscrowCreate, EscrowFinish};
pub use offer::{OfferCancel, OfferCreate};
pub use payment::Payment;
pub use set_regular_key::SetRegularKey;
pub use signer_list_set::SignerListSet;
pub use ticket_create::TicketCreate;
pub use trust_set::TrustSet;

use xrpl_codec::{sf, transaction_id, CodecError, STObject, TransactionType};

use crate::error::TxEngineError;
use crate::fees::LoadFeeTrack;
use crate::flags::ApplyFlags;
use crate::ter::TER;
use crate::transactor::apply_with_transactor;
use crate::view::{ApplyResult, OpenView};

/// Configurable XRPL transaction execution engine (`TransactionEngine`).
#[derive(Debug, Clone, Default)]
pub struct TransactionEngine {
    load_fee_track: Option<LoadFeeTrack>,
    network_id: Option<u32>,
}

impl TransactionEngine {
    /// Creates a new `TransactionEngine` with default fee tracking and no `NetworkID` enforcement.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            load_fee_track: None,
            network_id: None,
        }
    }

    /// Configures a [`LoadFeeTrack`] for open-ledger load-scaled fee enforcement.
    #[must_use]
    pub fn with_load_fee_track(mut self, track: LoadFeeTrack) -> Self {
        self.load_fee_track = Some(track);
        self
    }

    /// Configures a local `NetworkID` for replay-protection checks (`preflight0`).
    #[must_use]
    pub const fn with_network_id(mut self, network_id: u32) -> Self {
        self.network_id = Some(network_id);
        self
    }

    /// Dispatches and executes `tx` against `view` using this engine's configuration.
    pub fn apply(
        &self,
        view: &mut OpenView,
        tx: &STObject,
        flags: ApplyFlags,
    ) -> Result<ApplyResult, TxEngineError> {
        let tx_id = transaction_id(tx)?;
        let Some(raw_tt) = tx.get_u16(&sf::TRANSACTION_TYPE) else {
            return Ok(ApplyResult {
                ter: TER::TemMalformed,
                applied: false,
                meta: None,
                tx_id,
            });
        };

        let track = self.load_fee_track.as_ref();

        let res = match TransactionType::from_u16(raw_tt) {
            Some(TransactionType::AccountSet) => {
                apply_with_transactor(&AccountSet, view, tx, flags, track, self.network_id)
            }
            Some(TransactionType::SetRegularKey) => {
                apply_with_transactor(&SetRegularKey, view, tx, flags, track, self.network_id)
            }
            Some(TransactionType::SignerListSet) => {
                apply_with_transactor(&SignerListSet, view, tx, flags, track, self.network_id)
            }
            Some(TransactionType::TicketCreate) => {
                apply_with_transactor(&TicketCreate, view, tx, flags, track, self.network_id)
            }
            Some(TransactionType::EscrowCreate) => {
                apply_with_transactor(&EscrowCreate, view, tx, flags, track, self.network_id)
            }
            Some(TransactionType::EscrowFinish) => {
                apply_with_transactor(&EscrowFinish, view, tx, flags, track, self.network_id)
            }
            Some(TransactionType::EscrowCancel) => {
                apply_with_transactor(&EscrowCancel, view, tx, flags, track, self.network_id)
            }
            Some(TransactionType::Payment) => {
                apply_with_transactor(&Payment, view, tx, flags, track, self.network_id)
            }
            Some(TransactionType::TrustSet) => {
                apply_with_transactor(&TrustSet, view, tx, flags, track, self.network_id)
            }
            Some(TransactionType::OfferCreate) => {
                apply_with_transactor(&OfferCreate, view, tx, flags, track, self.network_id)
            }
            Some(TransactionType::OfferCancel) => {
                apply_with_transactor(&OfferCancel, view, tx, flags, track, self.network_id)
            }
            Some(TransactionType::EnableAmendment) => {
                apply_with_transactor(&Change, view, tx, flags, track, self.network_id)
            }
            Some(_) => Ok(ApplyResult {
                ter: TER::TemDisabled,
                applied: false,
                meta: None,
                tx_id,
            }),
            None => Ok(ApplyResult {
                ter: TER::TemUnknown,
                applied: false,
                meta: None,
                tx_id,
            }),
        };
        match res {
            Ok(outcome) => Ok(outcome),
            Err(TxEngineError::Codec(CodecError::AmountOverflow | CodecError::DivisionByZero)) => {
                Ok(ApplyResult {
                    ter: TER::TefException,
                    applied: false,
                    meta: None,
                    tx_id,
                })
            }
            Err(err) => Err(err),
        }
    }
}

/// Unified entry point applying `tx` against `view` with default [`TransactionEngine`] settings.
pub fn apply_transaction(
    view: &mut OpenView,
    tx: STObject,
    flags: ApplyFlags,
) -> Result<ApplyResult, TxEngineError> {
    TransactionEngine::new().apply(view, &tx, flags)
}
