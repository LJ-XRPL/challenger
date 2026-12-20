# xrpl-archive-rattle — status

Experimental, research-only. Not part of the Cargo workspace; nothing here is committed or pushed.

**State (2026-12-20): everything below is proved.** `bazel test //...` exits 0 with no `unproved`,
`proved = False` or `axioms` in `BUILD.bazel`, and `rustc` builds the same `.rs` modules as a
`no_std` library for nine targets with warnings denied.

Two kernels modelled on `crates/challenger-archive`: the account Bloom filter of `blooms.rs`, and
the header and segment-range framing of the `XRPP` pack container that `xrpla.rs` reads.

## Layout: one body of code, two compilers

| Path | What it is |
|---|---|
| `src/bloom.rs`, `src/pack.rs` | The code. Plain Rust, no Rattle syntax; both Rattle and `rustc` compile these exact files. |
| `src/lib.rt` | Rattle root. Carries what a `.rs` file may not: crate-wide `#![total]`, and each function's contract as a clause of the traits `BloomSpec` and `PackSpec`. The impls in the `.rs` files owe those clauses. |
| `src/theorems.rt` | Proof wrapper: seven functions that compose the `.rs` code, whose `ensures` are the laws. Rattle only. |
| `src/tests.rt` | Eleven run-time tests (Rust dialect, `#[partial]`). |
| `specs/Lib.antt` | The mathematical definitions the contracts are stated in. |
| `proofs/` | `Invariants.antt` (5 loop invariants and measures), `Lib.antt` (default tactic and 5 hand-answered goals), `BloomTheorems.antt`, `PackTheorems.antt`. |
| `rust/lib.rs`, `rust/tests.rs` | What `rustc` compiles. **Generated** by `rust/gen.py` from `src/lib.rt` and `src/tests.rt` (strips the `ensures` lines and Rattle-only marks, adds `no_std`, and `#[path]`s to `src/*.rs`). |
| `rust/check.sh`, `rust/Cargo.toml` | The `rustc` portability check, and a manifest for using the modules from Cargo. |

Because both compilers type-check the single impl against their copy of the trait, the two trait
copies cannot drift apart silently; `rust/gen.py --check` (run by `check.sh`) fails if the generated
files are stale. `gen.py` reads one `ensures` clause per line, so clauses in `lib.rt` stay on one line.

`src/lib.rt` has no `#![targets(..)]` line, so every proof holds for a 32-bit `usize` as well as a
64-bit one (this matters for `wasm32` and `armv7`).

## What is proved of the code

Every function of `bloom.rs` and `pack.rs` is proved **total**: it terminates, and no bounds
check, shift check, overflow check, division check or cast in it can fire, for all inputs. Each is
also proved to meet these contracts (`src/lib.rt`):

### `bloom` — `Bloom: BloomSpec`

The filter is a caller-owned `&mut [u8]` of any length; no function changes that length. A key is
20 bytes, and its five probes are its five little-endian 32-bit words. Probe `h` is bit `h % 8` of
byte `(h / 8) % len`.

| Function | Proved contract |
|---|---|
| `probe(key: &[u8; 20], i: usize) -> u32` | `result ≡ probe key i`: the little-endian word at bytes `4i ..`; `0` for `i ≥ 5` |
| `slot(len: usize, hash: u32) -> usize` | `result ≡ (hash / 8) % len` (`0` for `len = 0`); `0 < len → result < len` |
| `mask(hash: u32) -> u8` | `result ≡ 2 ^ (hash % 8)` |
| `set_bit(bits: &mut [u8], hash: u32)` | `bits.new ≡ put bits.old hash`: byte `slot` becomes `byte \| mask`, all else unchanged; an empty filter stays empty |
| `test_bit(bits: &[u8], hash: u32) -> bool` | `result ≡ has bits hash`: that bit is set, or the filter is empty |
| `insert(bits: &mut [u8], key: &[u8; 20])` | `bits.new ≡ ins bits.old key`: `put` of the five probes in order |
| `contains(bits: &[u8], key: &[u8; 20]) -> bool` | `result ≡ mem bits key`: all five probes are set |
| `union(dst: &mut [u8], src: &[u8]) -> bool` | length kept; `result ≡ (len dst = len src)`; on `true`, every byte `dst.new[j] ≡ dst.old[j] \| src[j]`; on `false`, `dst` is unchanged |

### `pack` — `Packs: PackSpec`

A header is 20 bytes: `XRPP`, version `1` as a little-endian `u16`, two reserved zero bytes, then
`first`, `last` and `segments`, each a little-endian `u32`. It is *well formed* (`valid`) when
`first ≤ last` and `1 ≤ segments ≤ last − first + 1`. A segment table is two slices of equal
length: each segment's first sequence, and its ledger count.

| Function | Proved contract |
|---|---|
| `le_byte(value: u32, k: u8) -> u8` | byte `k` of the little-endian form; the top byte for `k ≥ 3` |
| `le32_at(bytes: &[u8], at: usize) -> u32` | the little-endian word at `at .. at + 4`; `0` if those bytes are not all there (never read) |
| `header_valid(first, last, segments) -> bool` | `result ≡ valid first last segments` |
| `encode_pack_header(header: &PackHeader) -> [u8; 20]` | `result ≡ header_bytes first last segments` |
| `decode_pack_header(bytes: &[u8]) -> Option<PackHeader>` | `Some h` ⟹ `bytes ≡ header_bytes h` and `h` is well formed; `None` ⟹ `bytes` is not `header_bytes` of any well-formed header. So it accepts exactly the encoder's image on well-formed headers. |
| `ranges_contiguous(first: u32, last: u32, firsts: &[u32], counts: &[u32]) -> bool` | `result ≡ tiled first (last + 1) firsts counts`: equal lengths, the first segment starts at `first`, each starts where the one before ends, none is empty, and the last ends at `last` |
| `segment_of(firsts, counts, seq: u32) -> Option<usize>` | `Some i` ⟹ `i` is in range and `firsts[i] ≤ seq < firsts[i] + counts[i]`; `None` ⟹ no segment holds `seq` |

`ranges_contiguous` sums in `u64` and stops as soon as the running end passes `last + 1`, so no
table can overflow it; that is part of the totality proof.

## Theorems

### Executable laws (`src/theorems.rt`, proved of the compiled code)

| Function | Proved `ensures` |
|---|---|
| `no_false_negative(bits, key)` | **Zero false negatives.** After `insert(bits, key)`, `contains(bits, key)` is `true`. No precondition: every filter length (including 0) and every key. |
| `insert_keeps(bits, present, added)` | **Monotonicity.** `contains(bits, present)` before `insert(bits, added)` implies it after. The function returns that implication, proved `≡ true`. |
| `union_sound(left, right, key)` | **Union soundness.** If `union(left, right)` succeeds, `contains(left, key) ∨ contains(right, key)` before implies `contains(union, key)`. Returned as a boolean, proved `≡ true`. |
| `header_round_trip(header)` | for a well-formed header: `decode_pack_header(encode_pack_header(h)) ≡ Some h` |
| `header_refused(header)` | for a header that is not well formed: decoding its bytes gives `None` |
| `header_reencode(bytes)` | if `decode_pack_header(bytes)` is `Some(h)`, then `encode_pack_header(h) ≡ bytes` |
| `contiguous_covers(first, last, firsts, counts, seq)` | **Gap-free.** For `first ≤ seq ≤ last`: if `ranges_contiguous` accepts the table, `segment_of` finds a segment, and that segment holds `seq`. |

`header_round_trip` and `header_reencode` are round-trip bijectivity in both directions: encoding
is injective on well-formed headers, and the decoder accepts exactly the encoder's image of them.

### Specification theorems (`proofs/BloomTheorems.antt`)

- `mem_ins` — `mem (ins bits key) key ≡ true` (zero false negatives)
- `mem_ins_keep` — `mem bits present ≡ true → mem (ins bits added) present ≡ true` (monotonicity)
- `mem_union` — `IsUnion a b u → mem a key ≡ true ⊎ mem b key ≡ true → mem u key ≡ true` (union soundness)
- supporting: `has_put_same`, `has_put_keep` (one probe), `has_ins_same`, `has_ins_keep` (one
  key), `has_union`, `mem_upto_all`, `mem_upto_each`, `mem_upto_false`, `put_len`, `slot_lt`,
  `has_code`, `or_keeps`, `or_sets`, `or_right`

### Specification theorems (`proofs/PackTheorems.antt`)

- `header_inj` — two headers (fields below 2^32) with the same 20 bytes have the same fields
- `tiled_covers` — **no gap**: every sequence of `first ..= last` is in some segment
- `tiled_unique` — **no overlap**: a sequence is in at most one segment
- `tiled_adjacent` — **continuity**: segment `i + 1` starts at `firsts[i] + counts[i]`
- `tiled_first` — the first segment starts at `first`
- `tiled_inside` — every segment lies inside the range and is not empty
- `tiled_count` — `first + (number of segments) ≤ last + 1`: why a well-formed header has
  `segments ≤ last − first + 1`
- supporting: `tiled_len`, `tiled_le`, `tiled_len_false`, `tiled_past`, `tiled_step`,
  `le32_join`, `header_first`, `header_last`, `header_segments`, `header_ext`, `option_cases`

## `bazel test` result

On the Linux build host (x86-64, Bazel 9.3.1), with Rattle at `$HOME/rattle` (the
`local_path_override` in `MODULE.bazel` names `../rattle/rattle`):

```
$ bazel --output_base=/tmp/bazel-archive test //... --test_output=all --nocache_test_results
ok      xrpl_archive::tests::probes_are_little_endian_words
ok      xrpl_archive::tests::probe_bit_is_the_one_challenger_archive_sets
ok      xrpl_archive::tests::inserted_keys_are_contained
ok      xrpl_archive::tests::insert_sets_exactly_the_probe_bits
ok      xrpl_archive::tests::empty_filter_rules_nothing_out
ok      xrpl_archive::tests::union_holds_both_sides
ok      xrpl_archive::tests::header_bytes_are_the_xrpp_layout
ok      xrpl_archive::tests::header_round_trips_at_the_extremes
ok      xrpl_archive::tests::header_rejects_what_is_not_well_formed
ok      xrpl_archive::tests::contiguous_ranges_are_accepted
ok      xrpl_archive::tests::gaps_overlaps_and_bad_ends_are_refused
11 passed, 0 failed
INFO: Build completed successfully, 82 total actions
//:xrpl_archive_test                                                     PASSED in 0.1s
Executed 1 out of 1 test: 1 test passes.
```

Exit status 0, about 6 minutes from a cold output base. The build is what checks the proofs
(`Checking the theorem of //:xrpl_archive`). No source was edited after this run; the sources on
the build host and the ones checked in here have the same SHA-256 over
`src/ specs/ proofs/ rust/ BUILD.bazel MODULE.bazel .bazelrc .bazelversion`, and after the
mutation checks below the restored sources built again with exit 0.

### The build refuses broken code

Eleven deliberate changes, each applied alone to the build host's copy and reverted afterwards.
Every one made `bazel build //:xrpl_archive` fail with exit 1:

| Mutation | What the build reported |
|---|---|
| `set_bit`: `byte \| mask` → `byte ^ mask` (would clear bits) | `set_bit` goal `returns` (`bits.new ≡ put bits.old hash`) unproved |
| `contains`: start the loop at probe 1 | `contains` goal `loop-i-init` unproved |
| `slot`: `% len` → `% (len + 1)` (an out-of-bounds index) | `slot` goals `add-allowed` (overflow) and `returns` (`result < len`) unproved |
| `union`: `byte \| src[i]` → `byte & src[i]` | the proof of `union`'s loop invariant no longer goes through |
| `decode_pack_header`: drop the check of reserved byte 6 | `decode_pack_header` goal `returns` (`bytes ≡ header_bytes …`) unproved |
| `le32_at`: bound `at > len - 4` → `at > len` (an out-of-bounds read) | four `check_bound-allowed` goals unproved |
| `ranges_contiguous`: final `next == end` → `next <= end` (accepts a short end) | goal `returns` unproved |
| `ranges_contiguous`: drop `count == 0` (accepts empty segments) | goal `loop-i-preserved` unproved |
| `encode_pack_header`: swap two bytes of `last` | goal `returns`: "the goal does not follow" |
| `header_valid`: accept `segments == 0` | goal `returns`: "the goal does not follow" |
| a false lemma in `proofs/BloomTheorems.antt` (`IsUnion a b u → has u h ≡ has a h`) | `grind` found no proof |

## `rustc` portability check

`rust/check.sh`, on a host with `rustc 1.100.0`, for each target:
`rustc --edition 2024 --crate-type lib -D warnings --target T -C opt-level=2 -C panic=abort rust/lib.rs`

```
ok  lib   x86_64-unknown-linux-gnu
ok  lib   aarch64-unknown-linux-gnu
ok  lib   aarch64-apple-darwin
ok  lib   aarch64-apple-ios
ok  lib   aarch64-linux-android
ok  lib   riscv64gc-unknown-linux-gnu
ok  lib   armv7-unknown-linux-gnueabihf
ok  lib   wasm32-unknown-unknown
ok  lib   wasm32-wasip1
ok  no_std: src/*.rs name neither std nor alloc
test result: ok. 11 passed; 0 failed   (rustc --test, native x86_64, same vectors as src/tests.rt)
```

`rust/lib.rs` begins with `#![cfg_attr(not(test), no_std)]`, so each library build above is a
`no_std` build; only the test harness links `std`. Neither module allocates. `wasm32` and `armv7`
are 32-bit targets. `src/bloom.rs` and `src/pack.rs` name `crate::BloomSpec` / `crate::PackSpec`,
so they compile as modules of `rust/lib.rs` rather than as stand-alone crate roots.

## Limits and choices to know about

- **No hashing.** `challenger-archive` probes with the first five words of `SHA-256(account)`,
  each masked to 24 bits. Here the 20-byte key *is* those digest bytes; computing SHA-256 is the
  caller's. For a filter whose length is a power of two (the production 2 MiB filter is), bit
  `h % 8` of byte `(h / 8) % len` is the same bit as `h & (8 * len − 1)`. That equality is
  exercised by one test (`probe_bit_is_the_one_challenger_archive_sets`, 64-byte filter), not proved.
- **Any length, not one fixed size.** "Fixed-size" here means that a filter's length never
  changes; the functions take a slice of any length instead of a `[u8; 2097152]`. `BLOOM_BYTES`
  is exported as a constant only.
- **The empty filter contains every key.** With no bits, `contains` returns `true` and `insert`
  does nothing. That is the conservative answer for a filter whose `false` means "definitely
  absent", and it is what makes the zero-false-negative law hold with no precondition.
- **Union of different lengths.** `union` returns `false` and changes nothing; `union_sound`
  then returns `true` without claiming anything.
- **Laws as booleans.** `insert_keeps` and `union_sound` return the implication they are named
  after, and the proved contract is that this value is `true`. The same statements over lists
  are `mem_ins_keep` and `mem_union`.
- **Not false-positive bounds.** Nothing is proved about how often `contains` is `true` for a key
  that was never inserted.
- **Which header.** The 20 bytes are the fields that `parse_xrpp_directory` reads from the front
  of the 92-byte `XRPP` header: magic, version, `first`, `last`, segment count. Bytes 6 and 7 are
  treated as reserved and must be zero, which round-trip bijectivity needs; the production parser
  does not look at them, and their real meaning was not checked. The remaining 72 header bytes,
  the 56-byte segment records (offsets, lengths, digests), the index footer and the SHA-256 of the
  directory are not modelled.
- **Well-formedness is this crate's choice.** `first ≤ last` and `1 ≤ segments ≤ last − first + 1`
  follow from what the production parser enforces on the table (`tiled_count`), but it does not
  check them on the header alone.
- **Segment table as two slices.** `ranges_contiguous` takes first sequences and counts as
  `&[u32]` each, not the raw table bytes, and does not check offsets. The header's `segments`
  field is not tied to the table's length by any function here. Callers must validate `first <= last`
  via `decode_pack_header` before calling `ranges_contiguous`, since an empty slice pair satisfies
  the half-open tiling spec `tiled first (last + 1)` when `first == last + 1`.
- **`Option`, not `Result`.** `decode_pack_header` returns `None` for every refusal.
- **`PackHeader` derives only `Clone, Copy`.** Rattle's dialect has no `Debug` or `PartialEq`
  derive, and the file is shared.
- **No differential test** against `crates/challenger-archive`: its Bloom builder and directory
  parser are private functions inside async code, and the main workspace was not touched.
- **What the proofs are about.** Rattle proves its own compilation of the `.rs` files, for 32-bit
  and 64-bit address spaces. The `rustc` builds share the source but not the verdict: they rely on
  `rustc` giving that source the same meaning.
- **Trust.** Rattle is an unaudited research preview; see its `docs/THREAT_MODEL.md`.

## Side effects outside this directory

- A Bazel output base (`/tmp/bazel-archive`) and a few log and scratch files under `/tmp` on the
  build host, and scratch scripts under `/tmp` on the host that ran `rustc`.
- The `rustc` toolchain and its installed targets were not changed.
- Nothing in `crates/`, the main Cargo workspace or git was touched.

## Reproduce

```sh
# Proofs and tests (on the Linux build host, in a copy of this directory beside $HOME/rattle)
bazel test //...
# Fast iteration on open goals
bazel run //:xrpl_archive.dev -- --only bloom
# rustc portability (on any host with rustc and the targets, from this directory)
./rust/check.sh
```
