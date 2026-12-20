# Experimental: XRPL SHAMap Merkle Proof Verifier in Rattle & AnTT

> **Experimental R&D (`x86_64-linux` only):** This folder is a research proof-of-concept using Anthropic's [Rattle](https://github.com/anthropics/rattle) research-preview language and AnTT proof assistant. Challenger's production validator, relay, and light-client binaries remain **100% pure Rust** ([`crates/xrpl-shamap`](../../../crates/xrpl-shamap)) across Linux, macOS (Apple Silicon & Intel), Windows, ARM64, RISC-V, and WASM.

## What This Proves

In traditional formal verification (such as Lean 4 or TLA+), proofs cover a mathematical model rather than the compiled executable. Rattle lifts `requires` / `ensures` contracts into AnTT proof obligations over MIR, and its verified self-hosted `-O3` backend proves that lowering MIR to x86-64 Linux machine bytes preserves those semantics.

This prototype ports Challenger's XRPL SHAMap Merkle proof verifier ([`crates/xrpl-shamap/src/proof.rs`](../../../crates/xrpl-shamap/src/proof.rs)) and a zero-`unsafe` FIPS 180-4 SHA-512-Half implementation into Rattle, proving memory safety, panic freedom, bounds safety, and XRPL SHAMap proof invariants down to the emitted x86-64 binary.

## Layout

| Path | Description |
| :--- | :--- |
| `src/sha512.rt` | Pure, zero-`unsafe` FIPS 180-4 SHA-512 & XRPL SHA-512-Half (`MIN\0`, `MLN\0`, `TXN\0`, `SND\0`) with linear-type `#[derive(Drop)]` and proven buffer bounds |
| `src/lib.rt` | Complete XRPL SHAMap wire-format node decoder (type-2 full 512B inner, type-3 compressed `33*k` inner with strictly ascending branches, `AccountState`/`TxNoMeta`/`TxWithMeta` leaves) and `verify_wire_proof_path` |
| `proofs/Invariants.antt` | The 2 loop invariants required across the entire crate (`compress_block` schedule index `16 <= j`, `Sha512::update` buffer invariant `buf_len < 128`) |
| `proofs/Lib.antt` | Default Rattle `auto` proof tactic configuration |
| `bench/src/main.rt` | Whole-program `-O3` verified x86-64 benchmark harness (`100,000` 3-level XRPL SHAMap proofs) |
| `antt/src/ShaMap.antt` | Standalone AnTT cubical type theory proof module (29 declarations, independently rechecked by `antt-core`'s Aeneas-verified slow kernel across 38 modules / 3,721 items) |

## Proved Contracts & Theorems

1. **Key & Branch Bounds (`byte_index`, `select_branch`):** `depth < 64` implies `depth / 2 < 32` and `select_branch(depth, key) < 16` (no out-of-bounds access on 32-byte keys or 16-way child arrays).
2. **Nibble Bijectivity (`nibble_reconstruct`):** `(b / 16) * 16 + (b % 16) == b` for all `b: u8`.
3. **Compressed Wire Size Bound (`compressed_wire_len`):** `branch_count <= 16` implies `branch_count * 33 + 1 <= 529`.
4. **Zero-Root & Depth-64 Rules:** Zero root accepts only an empty path with `ExcludedEmptyBranch`; inner nodes at `depth >= 64` are unconditionally rejected.
5. **Inclusion / Exclusion Mutual Exclusivity (in `antt/src/ShaMap.antt`):** Proves `⊥` if both `Included` and `ExcludedDivergentLeaf` verify for the same terminal leaf.

## Verified Benchmark Results

Measured on an Intel Xeon W-3245 (`x86_64-linux` container) with Rattle's self-hosted `-O3 --whole-program` verified backend:

- **Proof + `-O3` compile + verdict check:** `5.1 s` (0 open goals, 0 `sorry`s, 0 `unsafe`)
- **Binary size:** `119 KB` static-pie x86-64 ELF (`bazel-bin/examples/xrpl_shamap/bench/bench`)
- **Correctness tests (`xrpl_shamap_test`):** NIST FIPS 180-4 `"abc"` SHA-512-Half vector + real 3-level XRPL `AccountState` compressed-inner + leaf Merkle proof (`MIN\0` + `MLN\0`), divergent-leaf exclusion, tampered root rejection, and zero-root rules (`2 passed, 0 failed`)
- **Single-core throughput:** **100,000 full 3-level XRPL SHAMap proofs (300,000 SHA-512-Half hashes + wire decodes) in `496 ms`** (`4.96 us/proof`, ~201,500 verified proofs/sec on 1 core)

## How to Run (Requires Bootstrapped Rattle Toolchain on `x86_64-linux`)

1. Clone and bootstrap [anthropics/rattle](https://github.com/anthropics/rattle) (`./bootstrap.sh`).
2. Copy this directory into `rattle/examples/xrpl_shamap/`.
3. Run the proved test suite and `-O3` benchmark:

```bash
bazel test --test_output=all //examples/xrpl_shamap:xrpl_shamap_test
bazel build //examples/xrpl_shamap/bench:bench
./bazel-bin/examples/xrpl_shamap/bench/bench
```

To recheck the standalone AnTT proof module with the Aeneas-verified slow kernel (`antt-core`):

```bash
cd antt
export ANTT_CACHE_DIR=$(mktemp -d)
antt check src
antt-core --allow-native-ext nat --show shamap.ShaMap.inclusion_exclusion_disjoint "$ANTT_CACHE_DIR"
```
