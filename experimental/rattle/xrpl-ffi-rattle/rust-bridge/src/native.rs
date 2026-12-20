//! The native backend: the kernels as Rattle compiled them at O3, through their C ABI.
//!
//! The declarations follow `include/rattle_xrpl_ffi.h`. A Rattle `&[T]` parameter is two C
//! parameters, its address and its length; a `&T` or `&mut T` is a pointer.
//!
//! Every export is proved total and has no precondition, so each call here is sound as long as
//! its pointers are valid for their lengths, which the references they come from guarantee.

use crate::{ProofError, VlError};

unsafe extern "C" {
    fn rattle_encode_vl(len: usize, out: *mut [u8; 3]) -> usize;
    fn rattle_decode_vl(buf: *const u8, buf_len: usize, pos: usize, len: *mut usize) -> u32;
    safe fn rattle_round_close_time(close_time: u32, resolution: u8) -> u32;
    safe fn rattle_eff_close_time(close_time: u32, resolution: u8, parent_close_time: u32) -> u32;
    fn rattle_amm_swap_out(x: u64, y: u64, dx: u64, fee: u32, out: *mut u64) -> bool;
    fn rattle_amm_swap_out_fold(x: u64, y: u64, fee: u32, inputs: *const u64, count: usize) -> u64;
    safe fn rattle_offers_cross(
        taker_gets: u64,
        taker_pays: u64,
        maker_gets: u64,
        maker_pays: u64,
        is_passive: bool,
    ) -> bool;
    safe fn rattle_vault_preview_deposit(assets: u64, total_assets: u64, total_shares: u64) -> u64;
    fn rattle_sha512_half(
        prefix: *const [u8; 4],
        first: *const u8,
        first_len: usize,
        second: *const u8,
        second_len: usize,
        out: *mut [u8; 32],
    );
    fn rattle_verify_state_proof(
        root: *const [u8; 32],
        key: *const [u8; 32],
        leaf: *const u8,
        leaf_len: usize,
        proof_nodes: *const u8,
        proof_len: usize,
        depth: *mut usize,
    ) -> u32;
    fn rattle_verify_tx_proof(
        root: *const [u8; 32],
        key: *const [u8; 32],
        leaf: *const u8,
        leaf_len: usize,
        proof_nodes: *const u8,
        proof_len: usize,
        depth: *mut usize,
    ) -> u32;
    fn rattle_shamap_select_branch(key: *const [u8; 32], depth: usize) -> u8;
    fn rattle_shamap_shared_prefix_len(a: *const [u8; 32], b: *const [u8; 32]) -> usize;
    fn rattle_base58_encode_address(bytes: *const [u8; 25], out: *mut [u8; 35]) -> usize;
    fn rattle_base58_decode_address(text: *const u8, text_len: usize, out: *mut [u8; 25]) -> bool;
}

/// The canonical VL prefix of `len` and its size (1 to 3), or `None` if `len` is above 918,744.
pub fn encode_vl(len: usize) -> Option<([u8; 3], usize)> {
    let mut out = [0u8; 3];
    // SAFETY: `out` is three writable bytes.
    match unsafe { rattle_encode_vl(len, &mut out) } {
        0 => None,
        count => Some((out, count)),
    }
}

/// Decodes the VL prefix at `buf[pos..]`: `(payload length, prefix length)`.
pub fn decode_vl(buf: &[u8], pos: usize) -> Result<(usize, usize), VlError> {
    let mut len = 0usize;
    // SAFETY: `buf` is readable for `buf.len()` bytes, and `len` is writable.
    match unsafe { rattle_decode_vl(buf.as_ptr(), buf.len(), pos, &mut len) } {
        prefix @ 1..=3 => Ok((len, prefix as usize)),
        16 => Err(VlError::UnexpectedEof),
        17 => Err(VlError::VlLengthTooLarge),
        18 => Err(VlError::InvalidVlLength),
        other => unreachable!("unexpected rattle_decode_vl status code: {other}"),
    }
}

/// Rounds a close time to the nearest multiple of `resolution` seconds, midpoints up.
pub fn round_close_time(close_time: u32, resolution: u8) -> u32 {
    rattle_round_close_time(close_time, resolution)
}

/// The rounded close time, moved past the parent's.
pub fn eff_close_time(close_time: u32, resolution: u8, parent_close_time: u32) -> u32 {
    rattle_eff_close_time(close_time, resolution, parent_close_time)
}

/// The output of swapping `dx` into the pool `(x, y)` at `fee` (in 1/100,000). `None` if a
/// reserve is empty or the fee is above 1,000.
pub fn amm_swap_out(x: u64, y: u64, dx: u64, fee: u32) -> Option<u64> {
    let mut out = 0u64;
    // SAFETY: `out` is writable.
    if unsafe { rattle_amm_swap_out(x, y, dx, fee, &mut out) } {
        Some(out)
    } else {
        None
    }
}

/// The XOR of the outputs of each input swapped alone into the pool; 0 if the pool isn't live.
pub fn amm_swap_out_fold(x: u64, y: u64, fee: u32, inputs: &[u64]) -> u64 {
    // SAFETY: `inputs` is readable for `inputs.len()` words.
    unsafe { rattle_amm_swap_out_fold(x, y, fee, inputs.as_ptr(), inputs.len()) }
}

/// Whether an incoming offer crosses a resting one.
pub fn offers_cross(
    taker_gets: u64,
    taker_pays: u64,
    maker_gets: u64,
    maker_pays: u64,
    is_passive: bool,
) -> bool {
    rattle_offers_cross(taker_gets, taker_pays, maker_gets, maker_pays, is_passive)
}

/// The shares minted for a vault deposit, or `None` for a refusal.
pub fn vault_preview_deposit(assets: u64, total_assets: u64, total_shares: u64) -> Option<u64> {
    // An accepted deposit mints at least one share (the export's `accepted` clause), so 0 is the refusal.
    match rattle_vault_preview_deposit(assets, total_assets, total_shares) {
        0 => None,
        shares => Some(shares),
    }
}

/// `SHA512(prefix || first || second)[0..32]`.
pub fn sha512_half(prefix: &[u8; 4], first: &[u8], second: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    // SAFETY: each slice is readable for its length, and `out` is 32 writable bytes.
    unsafe {
        rattle_sha512_half(
            prefix,
            first.as_ptr(),
            first.len(),
            second.as_ptr(),
            second.len(),
            &mut out,
        )
    };
    out
}

/// The `ProofError` of a status from 1 to 10, which is all that a refusal returns.
fn proof_error(status: u32) -> ProofError {
    match status {
        1 => ProofError::ZeroRoot,
        2 => ProofError::EmptyLeaf,
        3 => ProofError::NoInnerNodes,
        4 => ProofError::TooDeep,
        5 => ProofError::MalformedFraming,
        6 => ProofError::MalformedInner,
        7 => ProofError::BranchMismatch,
        8 => ProofError::RootMismatch,
        9 => ProofError::BadHeaderLength,
        10 => ProofError::HeaderHashMismatch,
        other => unreachable!("unexpected rattle proof status code: {other}"),
    }
}

/// Verifies an account-state Merkle proof: `Ok(depth)` exactly if the leaf is under `root` at `key`.
pub fn verify_state_proof(
    root: &[u8; 32],
    key: &[u8; 32],
    leaf: &[u8],
    proof_nodes: &[u8],
) -> Result<usize, ProofError> {
    let mut depth = 0usize;
    // SAFETY: each slice is readable for its length, and `depth` is writable.
    let status = unsafe {
        rattle_verify_state_proof(
            root,
            key,
            leaf.as_ptr(),
            leaf.len(),
            proof_nodes.as_ptr(),
            proof_nodes.len(),
            &mut depth,
        )
    };
    if status == 0 {
        Ok(depth)
    } else {
        Err(proof_error(status))
    }
}

/// Verifies a transaction Merkle proof: `Ok(depth)` exactly if the leaf is under `root` at `key`.
pub fn verify_tx_proof(
    root: &[u8; 32],
    key: &[u8; 32],
    leaf: &[u8],
    proof_nodes: &[u8],
) -> Result<usize, ProofError> {
    let mut depth = 0usize;
    // SAFETY: each slice is readable for its length, and `depth` is writable.
    let status = unsafe {
        rattle_verify_tx_proof(
            root,
            key,
            leaf.as_ptr(),
            leaf.len(),
            proof_nodes.as_ptr(),
            proof_nodes.len(),
            &mut depth,
        )
    };
    if status == 0 {
        Ok(depth)
    } else {
        Err(proof_error(status))
    }
}

/// The nibble of `key` at `depth`; 0 for `depth >= 64`.
pub fn shamap_select_branch(key: &[u8; 32], depth: usize) -> u8 {
    // SAFETY: `key` is 32 readable bytes.
    unsafe { rattle_shamap_select_branch(key, depth) }
}

/// The number of leading nibbles that two keys share, 0 to 64.
pub fn shamap_shared_prefix_len(a: &[u8; 32], b: &[u8; 32]) -> usize {
    // SAFETY: both keys are 32 readable bytes.
    unsafe { rattle_shamap_shared_prefix_len(a, b) }
}

/// The Base58 form of a classic address's 25 bytes: the first `count` characters of the buffer.
pub fn base58_encode_address(bytes: &[u8; 25]) -> ([u8; 35], usize) {
    let mut out = [0u8; 35];
    // SAFETY: `bytes` is 25 readable bytes and `out` is 35 writable ones.
    let count = unsafe { rattle_base58_encode_address(bytes, &mut out) };
    (out, count)
}

/// The 25 bytes that `text` is the Base58 form of, if there are any.
pub fn base58_decode_address(text: &[u8]) -> Option<[u8; 25]> {
    let mut out = [0u8; 25];
    // SAFETY: `text` is readable for `text.len()` bytes, and `out` is 25 writable ones.
    if unsafe { rattle_base58_decode_address(text.as_ptr(), text.len(), &mut out) } {
        Some(out)
    } else {
        None
    }
}
