//! Formal verification suite for the Challenger XRPL validator node.
//!
//! Organized into breakout proof modules:
//! - [`kani_amount`]: Symbolic proofs for XRP/IOU arithmetic, canonicalization, quality rates, and wire round-trips.
//! - [`kani_codec`]: Symbolic proofs for VL encoding/decoding, `Currency`, and `Issue` parsing safety.
//! - [`kani_consensus`]: Symbolic proofs for XRPL consensus avalanche thresholds, close-time rounding, `SeqEnforcer`, `DisputedTx`, and `LedgerTrie`.
//! - [`kani_shamap`]: Symbolic proofs for `SHAMapNodeID` invariants and adversarial proof-path parsing safety.
//! - [`kani_fees`]: Symbolic proofs for `FeeSettings` reserves and `LoadFeeTrack` fee-scaling monotonicity & overflow freedom.
//! - [`kani_keylet`]: Symbolic proofs for keylet symmetry (`ripple_state`), quality encoding, and directory pagination.
//! - [`kani_invariants`]: Symbolic proofs for ledger-close invariant checkers (`XRPNotCreated`, `TransactionFeeCheck`, `AccountRootsNotDeleted`, `NoBadOffers`, `NoZeroEscrow`).
//! - [`conformance`]: Executable conformance & Miri UB-verification tests bridging the TLA+ specs in `specs/` to the live Rust crates.

#[cfg(kani)]
pub mod kani_amount;
#[cfg(kani)]
pub mod kani_archive;
#[cfg(kani)]
pub mod kani_codec;
#[cfg(kani)]
pub mod kani_consensus;
#[cfg(kani)]
pub mod kani_dispute;
#[cfg(kani)]
pub mod kani_fees;
#[cfg(kani)]
pub mod kani_invariants;
#[cfg(kani)]
pub mod kani_keylet;
#[cfg(kani)]
pub mod kani_light;
#[cfg(kani)]
pub mod kani_overlay;
#[cfg(kani)]
pub mod kani_shamap;
#[cfg(kani)]
pub mod kani_tx_engine;

#[cfg(kani)]
#[allow(dead_code)]
pub(crate) fn stub_fmt_format(_args: core::fmt::Arguments<'_>) -> String {
    String::new()
}

pub mod conformance;
#[cfg(all(test, not(miri)))]
mod proptests;
#[cfg(all(test, not(miri)))]
mod proptests_consensus;
#[cfg(all(test, not(miri)))]
mod proptests_consensus_engine;
#[cfg(all(test, not(miri)))]
mod proptests_light;
#[cfg(all(test, not(miri)))]
mod proptests_bonneville;
#[cfg(all(test, not(miri)))]
mod proptests_overlay_archive;
#[cfg(all(test, not(miri)))]
mod proptests_tx_engine;
#[cfg(all(test, not(miri)))]
mod proptests_tx_engine_ext;
