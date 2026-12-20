/* The C ABI of the verified XRPL kernels in this crate (`src/lib.rt` and `native/src/lib.rt`).
 *
 * Every function is proved total: it returns on every input, with no panic.
 *
 * C caller contract (required for soundness):
 *  - Every pointer parameter must be non-null, properly aligned for its element type, and valid
 *    for reads (or writes, for output pointers) for the full declared array size or byte/element
 *    count for the duration of the call. Even for a zero-length slice (`len == 0`), pass a valid
 *    non-null aligned pointer (e.g. a stack dummy variable), matching Rust's slice pointer rules.
 *  - Every input buffer must be initialized. Output buffers written by a call must not overlap
 *    any input buffer or other output buffer passed to the same call.
 *  - `bool` arguments must have canonical C99/ABI values `0` or `1`.
 *
 * Link `librattle_xrpl_ffi.a` into an executable or a shared object, then add the Rattle code to
 * that image with `rattle link` (see STATUS.md). An image that isn't joined dies before `main`.
 */
#ifndef RATTLE_XRPL_FFI_H
#define RATTLE_XRPL_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Variable-length prefixes (xrpl-codec) ---- */

/* Writes the canonical prefix of `len` to the front of `out`. Returns its size, 1 to 3,
 * or 0 (and writes nothing) if `len` is above 918,744. */
size_t rattle_encode_vl(size_t len, uint8_t out[3]);

/* Decodes the prefix at `buf[pos..]`. Returns its size (1 to 3) and stores the payload length
 * in `*len`; or returns one of the codes below and leaves `*len`. */
#define RATTLE_VL_UNEXPECTED_EOF 16u
#define RATTLE_VL_LENGTH_TOO_LARGE 17u
#define RATTLE_VL_INVALID_LENGTH 18u
uint32_t rattle_decode_vl(const uint8_t *buf, size_t buf_len, size_t pos, size_t *len);

/* ---- Close times (xrpl-consensus) ---- */

uint32_t rattle_round_close_time(uint32_t close_time, uint8_t resolution);
uint32_t rattle_eff_close_time(uint32_t close_time, uint8_t resolution, uint32_t parent_close_time);

/* ---- XLS-30 AMM swap (xrpl-tx-engine) ---- */

/* Stores the output of swapping `dx` into the pool (x, y) in `*out` and returns true; or returns
 * false and leaves `*out` if a reserve is 0 or `fee` (in 1/100,000) is above 1,000. */
bool rattle_amm_swap_out(uint64_t x, uint64_t y, uint64_t dx, uint32_t fee, uint64_t *out);

/* The XOR of the outputs of each input swapped alone into the pool; 0 if the pool isn't live. */
uint64_t rattle_amm_swap_out_fold(uint64_t x, uint64_t y, uint32_t fee, const uint64_t *inputs, size_t count);

/* ---- Order book (xrpl-tx-engine) ---- */

bool rattle_offers_cross(uint64_t taker_gets, uint64_t taker_pays, uint64_t maker_gets, uint64_t maker_pays,
                         bool is_passive);

/* ---- XLS-65 vault ---- */

/* The shares minted for a deposit, or 0 for a refusal. */
uint64_t rattle_vault_preview_deposit(uint64_t assets, uint64_t total_assets, uint64_t total_shares);

/* ---- SHA-512Half and SHAMap inclusion proofs (xrpl-light) ---- */

/* out = SHA512(prefix || first || second)[0..32] */
void rattle_sha512_half(const uint8_t prefix[4], const uint8_t *first, size_t first_len, const uint8_t *second,
                        size_t second_len, uint8_t out[32]);

/* Return 0 and store the number of inner nodes in `*depth` exactly if the leaf is committed under
 * `root` at `key`. Otherwise return 1 to 10 (the variants of `ProofError`, in order) and leave `*depth`. */
uint32_t rattle_verify_state_proof(const uint8_t root[32], const uint8_t key[32], const uint8_t *leaf, size_t leaf_len,
                                   const uint8_t *proof_nodes, size_t proof_len, size_t *depth);
uint32_t rattle_verify_tx_proof(const uint8_t root[32], const uint8_t key[32], const uint8_t *leaf, size_t leaf_len,
                                const uint8_t *proof_nodes, size_t proof_len, size_t *depth);

/* ---- SHAMap nibble paths (xrpl-shamap) ---- */

uint8_t rattle_shamap_select_branch(const uint8_t key[32], size_t depth);
size_t rattle_shamap_shared_prefix_len(const uint8_t a[32], const uint8_t b[32]);

/* ---- Base58 classic addresses (xrpl-crypto) ---- */

/* The Base58 form of the 25 bytes is the first `result` (at most 35) characters of `out`. */
size_t rattle_base58_encode_address(const uint8_t bytes[25], uint8_t out[35]);

/* Stores the 25 bytes that `text` is the Base58 form of and returns true, or returns false. */
bool rattle_base58_decode_address(const uint8_t *text, size_t text_len, uint8_t out[25]);

#ifdef __cplusplus
}
#endif

#endif
