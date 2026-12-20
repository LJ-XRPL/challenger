//! The `rustc` backend: the kernels' own Rust source, called directly. No FFI and no `unsafe`.

use crate::base58::Base58;
use crate::kernel::Kernel;
use crate::kernels::Kernels;
use crate::nibble::Nibbles;
use crate::{Base58Spec, FfiSpec, KernelSpec, NibbleSpec, ProofError, VlError};

/// The canonical VL prefix of `len` and its size (1 to 3), or `None` if `len` is above 918,744.
pub fn encode_vl(len: usize) -> Option<([u8; 3], usize)> {
    let mut out = [0u8; 3];
    match Kernels::encode_vl(len, &mut out) {
        0 => None,
        count => Some((out, count)),
    }
}

/// Decodes the VL prefix at `buf[pos..]`: `(payload length, prefix length)`.
pub fn decode_vl(buf: &[u8], pos: usize) -> Result<(usize, usize), VlError> {
    Kernels::decode_vl(buf, pos)
}

/// Rounds a close time to the nearest multiple of `resolution` seconds, midpoints up.
pub fn round_close_time(close_time: u32, resolution: u8) -> u32 {
    Kernels::round_close_time(close_time, resolution)
}

/// The rounded close time, moved past the parent's.
pub fn eff_close_time(close_time: u32, resolution: u8, parent_close_time: u32) -> u32 {
    Kernels::eff_close_time(close_time, resolution, parent_close_time)
}

/// The output of swapping `dx` into the pool `(x, y)` at `fee` (in 1/100,000). `None` if a
/// reserve is empty or the fee is above 1,000.
pub fn amm_swap_out(x: u64, y: u64, dx: u64, fee: u32) -> Option<u64> {
    Kernels::swap_out_checked(x, y, dx, fee)
}

/// The XOR of the outputs of each input swapped alone into the pool; 0 if the pool isn't live.
pub fn amm_swap_out_fold(x: u64, y: u64, fee: u32, inputs: &[u64]) -> u64 {
    Kernels::swap_out_fold(x, y, fee, inputs)
}

/// Whether an incoming offer crosses a resting one.
pub fn offers_cross(
    taker_gets: u64,
    taker_pays: u64,
    maker_gets: u64,
    maker_pays: u64,
    is_passive: bool,
) -> bool {
    Kernels::offers_cross(taker_gets, taker_pays, maker_gets, maker_pays, is_passive)
}

/// The shares minted for a vault deposit, or `None` for a refusal.
pub fn vault_preview_deposit(assets: u64, total_assets: u64, total_shares: u64) -> Option<u64> {
    Kernels::preview_deposit(assets, total_assets, total_shares)
}

/// `SHA512(prefix || first || second)[0..32]`.
pub fn sha512_half(prefix: &[u8; 4], first: &[u8], second: &[u8]) -> [u8; 32] {
    Kernel::sha512_half(prefix, first, second)
}

/// Verifies an account-state Merkle proof: `Ok(depth)` exactly if the leaf is under `root` at `key`.
pub fn verify_state_proof(
    root: &[u8; 32],
    key: &[u8; 32],
    leaf: &[u8],
    proof_nodes: &[u8],
) -> Result<usize, ProofError> {
    Kernel::verify_state_proof(root, key, leaf, proof_nodes)
}

/// Verifies a transaction Merkle proof: `Ok(depth)` exactly if the leaf is under `root` at `key`.
pub fn verify_tx_proof(
    root: &[u8; 32],
    key: &[u8; 32],
    leaf: &[u8],
    proof_nodes: &[u8],
) -> Result<usize, ProofError> {
    Kernel::verify_tx_proof(root, key, leaf, proof_nodes)
}

/// The nibble of `key` at `depth`; 0 for `depth >= 64`.
pub fn shamap_select_branch(key: &[u8; 32], depth: usize) -> u8 {
    Nibbles::select_branch(key, depth)
}

/// The number of leading nibbles that two keys share, 0 to 64.
pub fn shamap_shared_prefix_len(a: &[u8; 32], b: &[u8; 32]) -> usize {
    Nibbles::shared_prefix_len(a, b)
}

/// The Base58 form of a classic address's 25 bytes: the first `count` characters of the buffer.
pub fn base58_encode_address(bytes: &[u8; 25]) -> ([u8; 35], usize) {
    let mut out = [0u8; 35];
    let count = Base58::encode_address(bytes, &mut out);
    (out, count)
}

/// The 25 bytes that `text` is the Base58 form of, if there are any.
pub fn base58_decode_address(text: &[u8]) -> Option<[u8; 25]> {
    Base58::decode_address(text)
}
