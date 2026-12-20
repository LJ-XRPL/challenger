# xrpl-ffi-rattle — status

A C-ABI export of verified XRPL kernels, compiled by Rattle at O3 for x86-64 Linux, and a Rust
bridge crate that calls it there and falls back to a `rustc` build of the same kernel source
everywhere else. Research-only; not part of the Cargo workspace.

- **State:** every goal proved. No axioms, no `proved = False`, no `unproved` modules, no holes.
- **Checked:** 2026-12-20, on a Linux build host (x86-64), with the Rattle checkout at
  `$HOME/rattle` (`MODULE.bazel` points at its `rattle/` folder), an isolated Bazel output base,
  and Rust 1.100.0 for the bridge.
- **Exports:** 15 `#[unsafe(no_mangle)] pub extern "C" fn`, all `#[total]`, none with a `requires`.

## Results

| Command | Result |
|---|---|
| `tools/build-native.sh OUT` after `bazel clean` | exit 0: "Build completed successfully", 286 actions, 250 s. This is the proof verdict for both crates and the three below them, plus the O3 object and the joined C program. |
| `bazel run //:xrpl_ffi.dev`, `//native:xrpl_ffi_native.dev` | "passes its trial", both |
| `bazel-bin/c_smoke` (C `main`, joined, O3 whole-program) | "all C smoke checks passed": every export called from C |
| `tools/mutants.sh` | 13 of 13 planted bugs refused by the prover |
| `cargo test` (bridge, `rustc` backend) | 10 passed, 0 failed |
| `cargo test --features rattle-native` (debug and `--release`) | 13 passed, 0 failed: the linked Rattle library, including 3 native-against-`rustc` differential tests |
| `cargo check --target T`, with and without `rattle-native`, warnings denied | ok for `wasm32-unknown-unknown`, `wasm32-wasip1`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `aarch64-apple-ios`, `aarch64-linux-android`; also `armv7-unknown-linux-gnueabihf` and `riscv64gc-unknown-linux-gnu` |
| `rust-bridge/gen.py --check` | generated trait file and vendored kernels are fresh |

Not checked: a Windows target (none is installed on the build host), and linking or running on
any target but x86-64 Linux (the others are `cargo check` only).

## Layout

| Path | What |
|---|---|
| `src/kernels.rs` | The kernels: plain `no_std` Rust, no `unsafe`, no allocation. Compiled by Rattle and by `rustc` from the same text. |
| `src/lib.rt` | `#![total]`. The trait `FfiSpec`, whose clauses are the kernels' contracts, and 8 C exports. No `#![targets(..)]`, so its proofs hold for a 32-bit `usize` too. |
| `native/src/lib.rt` | `#![total]`, `#![targets("x86_64-linux")]`. 7 C exports over the sibling dual-compile crates. |
| `specs/`, `proofs/` | The mathematics that the contracts name, and the proofs. |
| `include/rattle_xrpl_ffi.h` | The C declarations. |
| `image/main.c` | A C `main` that calls every export; `//:c_smoke` is its joined binary. |
| `tools/sync-deps.sh` | Copies `xrpl-shamap-rattle`, `xrpl-light-rattle`, `xrpl-base58-rattle` into `deps/` (not checked in), where this Bazel module builds and proves them. |
| `tools/build-native.sh` | Proves, compiles at O3, runs the C program, and collects the native artifacts. |
| `tools/mutants.sh` | Plants bugs and expects the prover to refuse each. |
| `rust-bridge/` | The Rust crate `xrpl-ffi-rattle-bridge`, a workspace of its own with no dependencies. |

## The exports

A Rattle `&[T]` parameter is two C parameters (address, length); `&T` and `&mut T` are pointers.

| Export | From | Contract (what the build proves, for every input) |
|---|---|---|
| `rattle_encode_vl(len, out[3]) -> size_t` | `xrpl-codec-rattle` | The first `result` bytes of `out` are `specs.vl.encode len`; `result` is its length (0 above 918,744); the rest of `out` is untouched. |
| `rattle_decode_vl(buf, buf_len, pos, *len) -> u32` | `xrpl-codec-rattle` | The status is 1 to 3 (prefix size) or 16, 17, 18, and `*len` is the payload length or unchanged, both as functions of `specs.vl.decode (drop pos buf)`. |
| `rattle_round_close_time`, `rattle_eff_close_time` | `xrpl-consensus-rattle` | Equal to `specs.timing.round` and `specs.timing.eff`. |
| `rattle_amm_swap_out(x, y, dx, fee, *out) -> bool` | `xrpl-txengine-rattle` | `true` iff both reserves are funded and `fee ≤ 1000`; then `*out` is `specs.amm.swap_out`, `*out < y`, and `x * y ≤ (x + dx) * (y - *out)`. Otherwise `*out` is unchanged. |
| `rattle_amm_swap_out_fold(x, y, fee, inputs, count) -> u64` | new | The XOR of the outputs of each input swapped alone: `specs.amm.fold`. A batch entry point, so that one C call does much work. |
| `rattle_offers_cross(..) -> bool` | `xrpl-orderbook-rattle` | Equal to `specs.crossing.cross`. |
| `rattle_vault_preview_deposit(a, A, S) -> u64` | `xrpl-vault-rattle` | `specs.vault.preview` with 0 for a refusal; a non-zero result is exactly an accepted deposit, and `result * A ≤ a * S`. |
| `rattle_sha512_half(prefix[4], first, n, second, m, out[32])` | `xrpl-light-rattle` | `out` is `sha512_half (prefix ++ first ++ second)` (FIPS 180-4, as that crate specifies it). |
| `rattle_verify_state_proof`, `rattle_verify_tx_proof` | `xrpl-light-rattle` | 0 and `*depth` set exactly if `specs.merkle.Included` holds; otherwise 1 to 10, `*depth` unchanged, and no depth satisfies `Included`. |
| `rattle_shamap_select_branch`, `rattle_shamap_shared_prefix_len` | `xrpl-shamap-rattle` | That crate's `NibbleSpec` clauses, restated. |
| `rattle_base58_encode_address`, `rattle_base58_decode_address` | `xrpl-base58-rattle` | That crate's `Encodes` clauses, restated; a failed decode leaves `out`. |

The first eight are this crate's own kernels. Their bodies follow the crates named above and are
proved again here, as impls of `FfiSpec`, since those crates are separate Bazel modules. Two
differ in shape for the C ABI: `encode_vl` writes to a three-byte array instead of a `Vec`, and
`swap_out_checked` turns `swap_out`'s three `requires` into a refusal. `proofs/VlTheorems.antt`
(round trip, canonicality, injectivity) and `proofs/TimingTheorems.antt` (monotone, idempotent,
bounded error) are those crates' theorems about the same specifications.

The last seven call the functions that the sibling crates proved, unchanged.

## How the native library is built, and what the `.a` is

Rattle does not emit its code as an ordinary ELF object. The steps, as Bazel runs them:

1. `rattle object -O3 --whole-program` writes `xrpl_ffi_native.program.rts`: the machine code of
   every crate, optimized as one program. It is Rattle's own object format, not ELF.
2. `rattle imports` writes `exports.imports.o`, an x86-64 ELF relocatable with one stub per export
   (`T rattle_encode_vl`, ..) and an `.init_array` entry that starts the library.
   `tools/build-native.sh` puts it in `librattle_xrpl_ffi.a`.
3. The system linker (`cc`, or `rustc` under cargo) links that archive into an executable or a
   shared object: the *image*.
4. `rattle link --unproved --image IMAGE xrpl_ffi_native.program.rts` adds the Rattle code to the
   image (sections `.rattle.text`, `.rattle.rodata`, ..). This is the *join*.

So the archive alone is not the kernels: **an image that isn't joined dies before `main`**
(observed: SIGSEGV). Any program that links the native backend needs step 4 after its link.
Under cargo, `rust-bridge/.cargo/config.toml` sets a runner (`tools/rattle-run.sh`) that joins a
test, example or binary on first run and then runs the joined file, so `cargo test` and
`cargo run` work as usual from `rust-bridge/`.

## The Rust bridge

```sh
tools/build-native.sh "$OUT"                  # in this folder, on the Linux build host
cd rust-bridge
export RATTLE_FFI_DIR="$OUT"
cargo test --features rattle-native           # the linked Rattle library
cargo test                                    # the rustc build of the same kernels
cargo check --target wasm32-unknown-unknown   # any other target: no FFI
./check.sh                                    # all of the above, and the benchmark
```

- `build.rs` sets `cfg(rattle_native)` only for `feature = "rattle-native"` on `x86_64` Linux, and
  then links `librattle_xrpl_ffi.a` whole. On any other target the feature does nothing.
- `src/native.rs` declares the 15 symbols and wraps them in a safe API. It is the only file with
  `unsafe`; without `rattle_native` the crate is `#![forbid(unsafe_code)]`.
- `src/portable.rs` is the same API over the kernels' Rust source: `../src/kernels.rs` in place,
  and byte-for-byte copies of the siblings' `nibble.rs`, `inner.rs`, `kernel.rs`, `alphabet.rs`,
  `base58.rs` in `src/vendored/`. `gen.py` writes those and `src/spec.rs` (the five traits without
  their clauses), and `gen.py --check` fails if a sibling has changed since.
- Both modules exist on x86-64 Linux, so `tests/e2e.rs` compares them there: 200,000 random
  scalar inputs, 4,000 rounds of byte inputs, and every single-byte corruption and truncation of
  a valid Merkle proof. They agreed on all of them.

## Benchmark: Rattle O3 against `rustc -O`

`cargo run --release --features rattle-native --example bench`, one thread, best of 10 or 20
runs, AMD EPYC (Genoa) virtual CPU. Both columns are the same source text; the example asserts
that the two backends return the same value for each row. Ratio is Rattle over `rustc`.

| Kernel | `rustc -O` | Rattle O3 | Ratio | Unit |
|---|---|---|---|---|
| `sha512_half`, 1 MiB | 261.70 | 379.96 | 1.45x | MiB/s |
| `sha512_half`, 516-byte inner node | 245.03 | 326.69 | 1.33x | MiB/s |
| `sha512_half`, 68-byte message | 2.69 | 3.18 | 1.18x | M hashes/s |
| `verify_state_proof`, depth 3 | 136.87 | 178.01 | 1.30x | K proofs/s |
| `shamap_shared_prefix_len` | 13.65 | 19.17 | 1.40x | M calls/s |
| `base58_encode_address` | 0.92 | 0.89 | 0.96x | M addresses/s |
| `amm_swap_out_fold`, 1M quotes | 288.06 | 122.18 | 0.42x | M swaps/s |
| `amm_swap_out`, one call each | 114.29 | 47.84 | 0.42x | M calls/s |
| `offers_cross`, one call each | 798.08 | 85.11 | 0.11x | M calls/s |
| `vault_preview_deposit`, one call each | 394.20 | 80.63 | 0.20x | M calls/s |
| `round_close_time`, one call each | 596.98 | 90.63 | 0.15x | M calls/s |
| `decode_vl`, one call each | 275.09 | 65.15 | 0.24x | M calls/s |

Reading it:

- On the byte-heavy kernels (SHA-512, proof verification, nibble comparison) Rattle O3 was 1.2x
  to 1.45x faster than `rustc -O`. A second run gave ratios within 10% of these (1.37x for the 1 MiB hash).
- Each call through the C ABI costs about 10 ns here (the last four rows are about 11 to 15 ns
  per call natively, against 1 to 4 ns inlined by `rustc`). For a kernel of a few instructions
  the call is the whole cost, so those rows measure the boundary, not the code.
- `amm_swap_out_fold` makes one call for a million swaps and is still 0.42x, so that gap is the
  generated code: two 128-bit divisions per swap. I did not look into why Rattle's are slower.
- This is a microbenchmark on one machine. `rustc` had no `target-cpu=native`.

## What is and isn't proved

- **Proved:** of the source of every kernel and every export, for all inputs: it returns, with no
  panic, overflow, division by zero or out-of-bounds index, and it meets the clauses above.
- **Trusted, native path:** Rattle's O3 code generator and the join. The build says so itself:
  "this code is specialized, so no theorem covers it", and `rattle_join` gives no verdict.
- **Trusted, `rustc` path:** `rustc`. It compiles the proved source, not proved machine code.
- **Assumed of a foreign caller**, since nothing can check it: every pointer is valid for its
  length, a buffer that a call writes doesn't overlap one that it reads, and a `bool` argument
  is 0 or 1. The safe Rust API in `rust-bridge` guarantees these.
- **Target width:** `src/lib.rt`, `xrpl-shamap-rattle` and `xrpl-base58-rattle` have no
  `#![targets(..)]`, so their proofs cover the `wasm32` build as well. `xrpl-light-rattle` is
  `#![targets("x86_64-linux")]`: its kernel compiles for 32-bit targets, but its proofs are for
  a 64-bit `usize` only, and no test was run on a 32-bit target.
- **Copies:** `deps/` and `rust-bridge/src/vendored/` are copies of the sibling crates at the
  time they were made. The build proves the copy in `deps/`; `gen.py --check` compares the
  vendored files with the siblings. If a sibling changes, rerun `tools/sync-deps.sh` and `gen.py`.

## Things learned

- An `extern "C" fn` in a proved library is proved like any function; exports need no `axioms`.
- `rattle_exports(crate = TOP)` exports the functions of `TOP` and of every crate below it, so one
  archive covers both crates here.
- A crate with only exports (no `extern` block) needs neither `cc_deps` nor `rust_deps`.
- An enum's variants are named bare in `Rattle.CRATE.types` (`UnexpectedEof`), while the enum in
  module `m` is `m-VlError`.
- A function with trait clauses gets one `IMPL-fn-returns-goal`; `grind (default_tactic, lemmas..)`
  inside an `elim` over the branches proves all its clauses at once.
- Writes to a fixed-size array become nested `set`s; a lemma by cases on a three-element list
  (`proofs/VlLemmas.antt`) turns them into `take` and `drop` facts by `refl`.
