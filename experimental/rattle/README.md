# Experimental Rattle + AnTT Formal Verification (`xrpl-rs`)

> [!WARNING]
> **Experimental / research-only.** [Rattle](https://github.com/anthropics/rattle) is an unaudited research preview and is **not** intended for production deployment. Everything under `experimental/rattle/` is isolated from the main Cargo workspace and used for formal verification experiments, differential testing against Rust `xrpl-rs`, and architecture evaluation.

## Challenger Verified Core — 9 Proved Crates

All 9 consensus-, crypto-, storage-, and DeFi-critical kernels of Challenger (`xrpl-rs`) are implemented and machine-checked in Rattle + AnTT with **zero axioms**, **zero `unproved` modules**, and **zero `proved = False` escapes**:

| Crate | Style | Key Proved Properties | Verification, Mutations & Differential Checks | Details |
| --- | --- | --- | --- | --- |
| **`xrpl-codec-rattle`** | Pure `.rt` | `vl`, `field_id`, canonical `STObject` wire codec, `XRPAmount`/`IOUAmount` normalization (`#[total]`, round-trip bijectivity, canonical minimal encoding, strict field sort order) | `13/13` tests · **1,007,477** differential cases vs `crates/xrpl-codec` (`0` mismatches) · `14/14` planted bugs rejected | [STATUS.md](STATUS.md) |
| **`xrpl-light-rattle`** | **Dual-compile `.rs` + `.rt`** | **Functional SHAMap Merkle commitment theorem** (`verify_state_proof` / `verify_tx_proof` `Ok(d) ↔ Included root key prefix leaf proof d` for `MLN\0`/`SND\0`) + `verify_ledger_header` (`LWR\0`) contract | `10/10` tests in Rattle & `cargo test` · **56,627** differential cases vs `crates/xrpl-light-core` (`0` mismatches) · `no_std` builds across 5 targets | [STATUS.md](STATUS.md) |
| **`xrpl-shamap-rattle`** | **Dual-compile `.rs` + `.rt`** | 256-bit key nibble extraction, shared-prefix length, branch bitmask bijection, 16-way inner-node serialization & sparse compression (32-bit & 64-bit `usize` safe) | `9/9` tests · same `.rs` files compiled by `rustc` across **7 targets** (`wasm32`, `aarch64`, `armv7`, `riscv64gc`, `x86_64`) with warnings denied | [STATUS.md](xrpl-shamap-rattle/STATUS.md) |
| **`xrpl-base58-rattle`** | **Dual-compile `.rs` + `.rt`** | XRPL Base58 alphabet bijection, fixed-bound 25-byte address & 23-byte seed round-trip bijectivity, leading-zero ↔ `'r'` preservation (32-bit & 64-bit `usize` safe) | `8/8` tests · **3,000,000** differential cases vs `crates/xrpl-crypto/src/base58.rs` & `bs58` (`0` mismatches) · `no_std` builds across **9 targets** | [STATUS.md](xrpl-base58-rattle/STATUS.md) |
| **`xrpl-consensus-rattle`** | Pure `.rt` | Close-time rounding (`timing`), UNL 80% Byzantine quorum intersection (`quorum`), `CanonicalTXSet` XOR total order (`canonical`), dispute avalanche thresholds (`dispute`) | `10/10` tests · `6/6` differential tests vs `crates/xrpl-consensus` · `11/11` planted bugs rejected | [STATUS.md](xrpl-consensus-rattle/STATUS.md) |
| **`xrpl-txengine-rattle`** | Pure `.rt` | XRP supply conservation (`≤ 10¹⁷` drops) & reserve math (`invariants`), open-ledger fee escalation (`fees`), XLS-30 constant-product AMM swap invariant (`k' ≥ k`, no value creation) | `9/9` tests · all functions `#[total]` (zero panic, overflow, or div-by-zero) | [STATUS.md](xrpl-txengine-rattle/STATUS.md) |
| **`xrpl-orderbook-rattle`** | Pure `.rt` | Exact `u128` rational offer quality preorder, `tfPassive` strict-crossing vs normal `<=` crossing, funded-amount clamping & conservative partial-fill conservation | `10/10` tests · `9/9` `#[total]` · `26/27` planted mutants rejected (1 equivalent mutant) | [STATUS.md](xrpl-orderbook-rattle/STATUS.md) |
| **`xrpl-vault-rattle`** | Pure `.rt` | XLS-65/66 Vault share/asset floor/ceil rounding, no-extraction theorem (`preview_redeem(preview_deposit(x)) ≤ x`), zero-share guard, solvency, Escrow time-lock safety | `14/14` tests · `14/14` `#[total]` · `20/20` planted bugs rejected | [STATUS.md](xrpl-vault-rattle/STATUS.md) |
| **`xrpl-bonneville-rattle`** | Pure `.rt` | Bonneville WAL frame round-trip & crash-truncation safety, `online_delete` retention & pinned-ledger protection, monotonic idempotent checkpoint replay | `16/16` tests · `16/16` `#[total]` · `35/35` planted bugs rejected | [STATUS.md](xrpl-bonneville-rattle/STATUS.md) |

**Totals**: **9 proved crates** · **99+ unit tests** · **4.06M+ differential test cases (`0` mismatches)** · **106+ planted bugs rejected by the prover**.

See also the standalone `-O3` whole-program SHAMap Merkle proof & SHA-512-Half benchmark prototype in [`rattle-shamap/`](rattle-shamap/README.md) (`4.96 µs/proof`, ~201,500 verified proofs/sec on 1 core).

---

## Dual-Compile Architecture (Multi-Platform Portability)

Rattle's verified backend only emits **x86-64 Linux** binaries, which works well for validator/hub servers but not for browser (`wasm32`) or mobile (`aarch64` iOS/Android) light clients.

For portable kernels (`xrpl-light-rattle`, `xrpl-shamap-rattle`, `xrpl-base58-rattle`), we use Rattle's built-in **Rust dialect** so a **single body of plain Rust** is consumed by both compilers:

```text
                    ┌─► Rattle + AnTT (src/lib.rt) ──► proves #![total] + trait ensures + x86-64 binary
  src/*.rs ─────────┤
  (100% plain Rust) └─► rustc (rust/lib.rs)        ──► compiles to wasm32 / aarch64 / iOS / Android / macOS
```

1. **Implementation (`src/*.rs`)**: 100% plain `no_std` Rust implementing a specification trait — zero Rattle keywords.
2. **Contracts (`src/lib.rt`)**: Sets crate-wide `#![total]` and attaches AnTT `ensures { ... }` clauses to the trait. In Rattle, any `impl` in a `.rs` file owes its trait's clauses, so Rattle proves the exact `.rs` function bodies. Omitting `#![targets("x86_64-linux")]` forces proofs to hold for both 32-bit (`wasm32`) and 64-bit `usize`.
3. **Portable Rust entry (`rust/lib.rs`)**: Auto-generated from `src/lib.rt` with `ensures` lines stripped, pointing `#[path]` at the same `src/*.rs` files so the two trait definitions cannot drift.

---

## Pros & Cons

### Pros
- **Machine-checked proofs down to x86-64 O3 machine code**: Pure `.rt` kernels get end-to-end refinement proofs (`IsCompiledFrom`) without relying on LLVM, and Rattle's O3 backend can eliminate bounds checks once proved safe in AnTT.
- **Single source of truth for portable kernels**: Dual-compile `.rs` + `.rt` eliminates drift between a formal model and the shipping `no_std` Rust code across WASM, ARM64, and x86-64.
- **Strong mutation resistance**: Deliberate single-line logic/bounds bugs across codec, consensus, orderbook, vault, and Bonneville were caught by the prover before runtime tests even executed.
- **Automatic `wasm32` safety**: Target-agnostic Rattle crates verify `usize` operations for both 32-bit and 64-bit platforms.

### Cons & Limitations
- **Research preview (not production-ready)**: Rattle is unaudited, unmaintained, and explicitly warns against production deployment. Keep verified kernels isolated or used as differential oracles / CI proof checks.
- **x86-64 Linux-only verified backend**: Full machine-code refinement proofs only exist for x86-64 Linux with AVX2. On ARM64/WASM/iOS/Android via dual-compile, you get MIR-level formal proofs and still trust `rustc`/LLVM lowering (the same trust boundary as Kani/Verus/Creusot).
- **No Cargo ecosystem inside verified kernels**: Rattle has no `serde`, `tokio`, `rustls`, or external crate ecosystem. Only self-contained, dependency-free kernels (`no_std` byte parsers, math, Merkle verifiers) fit cleanly — networking, TLS, RPC, and storage remain in Rust.
- **Proof ergonomics in `.rs` vs `.rt`**: Plain `.rs` files cannot carry inline `requires`/`ensures` or `ghost` loop invariants, so complex arithmetic proofs (like `IOUAmount`, AMM, or Vault math) are cleaner in pure `.rt`, while small portable verifiers fit `.rs` + `.rt`.
- **Bounds checks remain in `rustc` builds**: In `.rs` dialect, indexing and arithmetic remain checked; Rattle proves they can never panic, but `rustc` still emits standard checks on non-x86 targets.

---

## Building & Checking Locally

Requires an **x86-64 Linux** environment with AVX2, Bazelisk (`bazel`), and a bootstrapped Rattle checkout (`../rattle/rattle`):

```sh
# Proof-check and run tests for a crate
bazel build //xrpl-codec-rattle:xrpl_codec //xrpl-light-rattle:xrpl_light
bazel test //xrpl-codec-rattle:xrpl_codec_test //xrpl-light-rattle/checks:xrpl_light_test

# Portable Rust / no_std check (no Rattle required)
cd xrpl-light-rattle && cargo test --offline
```
