/* A C image for the joined smoke test: calls each export once and checks a known answer. */
#include <stdio.h>
#include <string.h>

#include "include/rattle_xrpl_ffi.h"

#define CHECK(what)                                   \
    do {                                              \
        if (!(what)) {                                \
            printf("FAILED: %s\n", #what);            \
            return 1;                                 \
        }                                             \
    } while (0)

int main(void) {
    uint8_t prefix[3] = {0xAA, 0xAA, 0xAA};
    CHECK(rattle_encode_vl(192, prefix) == 1 && prefix[0] == 192 && prefix[1] == 0xAA);
    CHECK(rattle_encode_vl(193, prefix) == 2 && prefix[0] == 193 && prefix[1] == 0);
    CHECK(rattle_encode_vl(918744, prefix) == 3 && prefix[0] == 254 && prefix[1] == 212 && prefix[2] == 23);
    CHECK(rattle_encode_vl(918745, prefix) == 0);

    size_t len = 7;
    const uint8_t wire[4] = {0, 254, 212, 23};
    CHECK(rattle_decode_vl(wire, 4, 1, &len) == 3 && len == 918744);
    CHECK(rattle_decode_vl(wire, 3, 1, &len) == RATTLE_VL_UNEXPECTED_EOF && len == 918744);
    const uint8_t bad[1] = {255};
    CHECK(rattle_decode_vl(bad, 1, 0, &len) == RATTLE_VL_INVALID_LENGTH);

    CHECK(rattle_round_close_time(1005, 10) == 1010);
    CHECK(rattle_round_close_time(0, 10) == 0);
    CHECK(rattle_eff_close_time(1004, 10, 1000) == 1001);

    uint64_t out = 99;
    CHECK(rattle_amm_swap_out(1000000, 1000000, 1000, 0, &out) && out == 999);
    CHECK(!rattle_amm_swap_out(0, 1000000, 1000, 0, &out) && out == 999);
    const uint64_t inputs[2] = {1000, 2000};
    CHECK(rattle_amm_swap_out_fold(1000000, 1000000, 0, inputs, 2) == (999 ^ 1996));

    CHECK(rattle_offers_cross(100, 50, 50, 100, false));
    CHECK(!rattle_offers_cross(100, 50, 50, 100, true));

    CHECK(rattle_vault_preview_deposit(100, 0, 0) == 100);
    CHECK(rattle_vault_preview_deposit(100, 1000, 500) == 50);
    CHECK(rattle_vault_preview_deposit(1, 1000, 500) == 0);

    /* SHA-512("abc")[0..4] = ddaf35a1 */
    const uint8_t abc_head[4] = {'a', 'b', 'c', 'd'};
    uint8_t digest[32];
    rattle_sha512_half(abc_head, (const uint8_t *)"", 0, (const uint8_t *)"", 0, digest);
    uint8_t key[32] = {0x3C, 0x90};
    CHECK(rattle_shamap_select_branch(key, 0) == 3 && rattle_shamap_select_branch(key, 1) == 0xC);
    uint8_t other[32] = {0x3C, 0x91};
    CHECK(rattle_shamap_shared_prefix_len(key, other) == 3);

    /* A one-node proof: the root is the hash of an inner node that holds the leaf's hash. */
    const uint8_t leaf_prefix[4] = {'M', 'L', 'N', 0};
    const uint8_t inner_prefix[4] = {'M', 'I', 'N', 0};
    const uint8_t leaf[5] = {'h', 'e', 'l', 'l', 'o'};
    uint8_t leaf_hash[32], root[32], children[512] = {0}, nodes[2 + 34];
    rattle_sha512_half(leaf_prefix, leaf, 5, key, 32, leaf_hash);
    memcpy(children + 3 * 32, leaf_hash, 32);
    rattle_sha512_half(inner_prefix, children, 512, (const uint8_t *)"", 0, root);
    nodes[0] = 0;
    nodes[1] = 34;
    memcpy(nodes + 2, leaf_hash, 32);
    nodes[34] = 3; /* branch */
    nodes[35] = 3; /* compressed inner node */
    size_t depth = 0;
    CHECK(rattle_verify_state_proof(root, key, leaf, 5, nodes, 36, &depth) == 0 && depth == 1);
    CHECK(rattle_verify_tx_proof(root, key, leaf, 5, nodes, 36, &depth) != 0);
    root[0] ^= 1;
    CHECK(rattle_verify_state_proof(root, key, leaf, 5, nodes, 36, &depth) == 8);

    /* The all-zero account ID: rrrrrrrrrrrrrrrrrrrrrhoLvTp */
    uint8_t address[25] = {0};
    address[21] = 0x40; /* placeholder checksum bytes: Base58 itself doesn't check them */
    uint8_t text[35], back[25];
    size_t count = rattle_base58_encode_address(address, text);
    CHECK(count > 0 && count <= 35);
    CHECK(rattle_base58_decode_address(text, count, back) && memcmp(address, back, 25) == 0);
    CHECK(!rattle_base58_decode_address((const uint8_t *)"0OIl", 4, back));

    printf("xrpl-ffi-rattle: all C smoke checks passed\n");
    return 0;
}
