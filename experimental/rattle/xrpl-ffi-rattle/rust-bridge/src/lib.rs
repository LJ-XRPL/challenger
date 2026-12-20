//! Verified XRPL kernels for Rust, behind one API with two backends. Research-only.
//!
//! * **`rattle-native`** (the feature, on x86-64 Linux): the kernels as Rattle compiled them at
//!   O3, called through the C ABI of `librattle_xrpl_ffi.a` ([`native`]).
//! * **`rustc`** (every other target, or without the feature): the same kernels compiled by
//!   `rustc` from the very `.rs` files that Rattle proves ([`portable`]). No FFI, no `unsafe`,
//!   no dependency: it builds for `aarch64`, `wasm32`, macOS, Windows, iOS and Android.
//!
//! The functions at the crate's root are the chosen backend's; [`BACKEND`] names it. Both
//! backends are the same source text, so they agree on every input: `tests/e2e.rs` checks that
//! on x86-64 Linux, where both are present.
//!
//! What is proved, by Rattle, of that source text: each function is total (it returns, with no
//! panic, overflow or out-of-bounds index, on every input) and meets its contract in the
//! `src/lib.rt` of its crate. The `rustc` build runs the proved source, not the proved machine
//! code: `rustc` is trusted there, as Rattle's O3 backend is for the native library.
//!
//! A program that uses the native backend has to be joined after it is linked: see `STATUS.md`.

#![cfg_attr(not(rattle_native), forbid(unsafe_code))]

// The kernels name their traits and each other from the crate's root, as they do under Rattle.
// Keep the raw traits and kernel modules crate-private so callers always go through the checked
// top-level API (`portable` / `native`) that enforces every Rattle `requires` precondition.
#[allow(dead_code)]
mod spec;
#[allow(unused_imports)]
pub(crate) use spec::{AlphabetSpec, Base58Spec, FfiSpec, InnerSpec, KernelSpec, NibbleSpec};

/// This crate's kernels: VL prefixes, close times, the AMM swap, offer crossing, vault deposits.
#[allow(dead_code)]
#[path = "../../src/kernels.rs"]
pub(crate) mod kernels;

/// `xrpl-light-rattle`: SHA-512Half, SHAMap inclusion proofs, ledger headers.
#[allow(dead_code)]
#[path = "vendored/kernel.rs"]
pub(crate) mod kernel;

/// `xrpl-shamap-rattle`: nibble paths and branch masks.
#[allow(dead_code)]
#[path = "vendored/nibble.rs"]
pub(crate) mod nibble;

/// `xrpl-shamap-rattle`: inner nodes and their sparse form.
#[allow(dead_code)]
#[path = "vendored/inner.rs"]
pub(crate) mod inner;

/// `xrpl-base58-rattle`: the XRPL alphabet's digit maps.
#[allow(dead_code)]
#[path = "vendored/alphabet.rs"]
pub(crate) mod alphabet;

/// `xrpl-base58-rattle`: Base58 addresses and seeds.
#[allow(dead_code)]
#[path = "vendored/base58.rs"]
pub(crate) mod base58;

pub use kernel::ProofError;
pub use kernels::VlError;

pub mod portable;

#[cfg(rattle_native)]
pub mod native;

#[cfg(rattle_native)]
pub use native::*;

#[cfg(not(rattle_native))]
pub use portable::*;

/// The backend behind the functions at the crate's root: `"rattle-native"` or `"rustc"`.
#[cfg(rattle_native)]
pub const BACKEND: &str = "rattle-native";

/// The backend behind the functions at the crate's root: `"rattle-native"` or `"rustc"`.
#[cfg(not(rattle_native))]
pub const BACKEND: &str = "rustc";
