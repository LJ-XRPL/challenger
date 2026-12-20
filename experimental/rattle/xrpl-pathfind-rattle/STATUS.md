# xrpl-pathfind-rattle — status

Experimental, research-only. Rattle (`.rt`) kernels of the pure decisions behind path finding and path
execution in `crates/xrpl-validator/src/pathfind_rpc.rs` and `crates/xrpl-tx-engine/src/tx/flow/`, with AnTT
specifications and machine-checked proofs. Not part of the Cargo workspace; nothing here is wired into Challenger.

Last verified: 2026-12-20 02:14 UTC, on the Linux build host (Rattle checkout `3237c1496` at `$HOME/rattle`,
Bazel 9.3.1, isolated `--output_base=/tmp/bazel-pathfind`).

## Results

| Check | Command | Result |
|---|---|---|
| Proofs (library and its tests) | `bazel --output_base=/tmp/bazel-pathfind build //:xrpl_pathfind` | exit 0, "Build completed successfully", no axioms listed |
| Run-time tests | `bazel --output_base=/tmp/bazel-pathfind test //...` | `//:xrpl_pathfind_test PASSED`, 13 passed, 0 failed |
| Mutation checks (49 deliberate bugs) | `bazel run //:xrpl_pathfind.dev` on each mutant | 49 refused by the prover, 0 accepted |

`BUILD.bazel` has no `proved = False`, no `unproved` modules and no `axioms`. No contract was weakened and no
`requires` was strengthened to get a pass. All 10 functions are `#[total]`.

To reproduce, point `MODULE.bazel`'s `local_path_override` at `$HOME/rattle/rattle` and run the two commands above
from this folder.

## Naming

Amounts are `u64`, and every evaluation returns `(in_used, out)`.

A `Hop` is one hop of liquidity between two assets:

- a book hop (`amm == false`) is the funded part of one offer, which takes up to `liq_in` and delivers up to
  `liq_out`, at the rate `liq_in / liq_out` (the ledger's `TakerPays / TakerGets`);
- an AMM hop (`amm == true`) is a constant-product pool holding `liq_in` and `liq_out`, with a trading fee of
  `fee / 100000` (the ledger's `TradingFee` unit, where `1000` is 1%).

A path is a list of hops. In the proofs `m` is `in_max`, `oi` and `oo` are an offer's two sides, `pi` and `po` a
pool's two balances, and `s` and `d` are `send_max` and `deliver_min`.

## What is proved

Every function is `#[total]`: Rattle proves that it never panics, never overflows, never divides by zero, never
indexes out of bounds and terminates, for all inputs that meet its `requires`. Only `ceil_div` has one (`0 < d`).
Each `ensures` states that the result equals a function in `specs/`, so a theorem about that function is a theorem
about the compiled code.

### 1. `step` — `src/step.rt`, `specs/Step.antt`, `proofs/StepLemmas.antt`, `proofs/StepTheorems.antt`

Code: `wide_mul` (`a * b` in `u128`), `ceil_div`, `eval_book_step(in_max, offer_in, offer_out)`,
`eval_amm_step(in_max, pool_in, pool_out, fee)` and `eval_step(hop, in_max)`, proved equal to
`(book_in, book_out)`, `(amm_in, amm_out)` and `(step_in, step_out)`.

A book step consumes the whole offer if `in_max` covers it. Otherwise `out = floor(in_max * offer_out / offer_in)`
and `in_used = ceil(out * offer_in / offer_out)`. An AMM step takes the fee first,
`net = floor(in_max * (100000 - fee) / 100000)`, and then `out = floor(pool_out * net / (pool_in + net))`; it takes
all of `in_max`, or nothing if `out` is 0. A zero side, or a fee of 100% or more, moves nothing. All products are
taken in `u128`.

The contracts of `eval_book_step`, `eval_amm_step` and `eval_step` also carry `within_budget` and
`within_liquidity`, and `eval_book_step`'s carries `asked` and `no_value_created`, so those are proved directly on
the compiled code as well as on the specification.

| Theorem | Statement |
|---|---|
| `book_within_liquidity`, `amm_within_liquidity`, `step_within_liquidity` | output bound: `out ≤ offer_out`, `out ≤ pool_out`, `out ≤ hop.liq_out` |
| `amm_never_drained` | a pool with a balance never pays all of it out: `out < pool_out` |
| `book_within_budget`, `amm_within_budget`, `step_within_budget` | input bound: `in_used ≤ in_max` |
| `book_asked` | a book step never takes more than the offer asks: `in_used ≤ offer_in` |
| `book_no_value_created` | conservative rounding: `out * oi ≤ in_used * oo`, so the taker pays at least the offer's rate |
| `book_rounding_tight`, `book_in_least` | that rounding is exact: `in_used * oo < out * oi + oo`, and `in_used` is the least payment that covers `out` |
| `book_out_maximal` | the output is rounded down by less than one unit: `m * oo < (out + 1) * oi` when `m < oi` |
| `book_full` | an input that covers a live offer consumes exactly `(oi, oo)` |
| `amm_product_kept` | conservative rounding: `pi * po ≤ (pi + in_used) * (po - out)`, so the constant product never falls |
| `amm_no_better_than_spot` | `out * pi ≤ in_used * po`: the trader never beats the pool's spot rate |
| `amm_fee_charged`, `amm_fee_mono` | the net input is at most the `(100000 - fee) / 100000` share, and a higher fee never delivers more |
| `book_no_payment_for_nothing`, `amm_no_payment_for_nothing`, `step_no_payment_for_nothing` | `out ≡ 0` implies `in_used ≡ 0` |
| `book_dead_in`, `book_dead_out`, `amm_dead_in`, `amm_dead_out`, `amm_dead_fee` | a zero side, or a fee of 100% or more, moves `(0, 0)` |
| `book_mono`, `amm_mono`, `step_mono` | a larger `in_max` never delivers less |

Lemmas: `ceil_upper`, `ceil_tight`, `ceil_le`, `floor_mono`, `part_le_all`, `book_cases`, `amm_cases`,
`amm_formula`, `net_le`, `net_mono`, `swap_lt`, `swap_fits`, `swap_mono`, `product_core`.

### 2. `path` — `src/path.rt`, `specs/Path.antt`, `proofs/PathTheorems.antt`

Code: `eval_path(hops, send_max)`, proved equal to `(path_in, path_out)`; `check_slippage(in_used, send_max,
out_got, deliver_min)`, proved equal to `slippage_ok`; and `quote_path(hops, send_max, deliver_min)`, proved equal
to `quote`.

`eval_path` is one forward pass. The first hop is offered `send_max`, and every later hop is offered what the hop
before it delivered. `in_used` is what the first hop takes and `out_got` what the last hop delivers. A path that
delivers nothing takes nothing, a path of more than 6 hops moves nothing, and the empty path is a direct transfer.
`quote_path` returns `Some((in_used, out_got))` only if the slippage guard passes.

`eval_path`'s contract carries `within_send_max`, and `quote_path`'s carries `sent` (`i ≤ send_max`) and `delivered`
(`deliver_min ≤ o`) for every `Some (i, o)` that it returns, so the end-to-end limits are proved directly on the
compiled code.

| Theorem | Statement |
|---|---|
| `path_within_send_max` | end to end: `path_in hops s ≤ s` |
| `quote_sound` | end to end: a quote `Some (i, o)` is `(path_in, path_out)`, with `i ≤ send_max` and `deliver_min ≤ o` |
| `quote_none`, `quote_some` | no quote exactly when the path delivers less than `deliver_min` |
| `slippage_sound`, `slippage_complete`, `slippage_refutes` | the guard is `true` exactly when `in_used ≤ send_max` and `deliver_min ≤ out_got` |
| `path_guard` | a path always passes the `send_max` half, so its guard is the `deliver_min` test |
| `path_within_liquidity`, `flow_within_liquidity` | a path never delivers more than its last hop's `liq_out` |
| `flow_within_each` | at every hop on the way, what leaves it is within that hop's `liq_out` |
| `flow_append` | evaluating two paths in a row is evaluating their concatenation |
| `path_no_payment_for_nothing` | a path that delivers nothing takes nothing |
| `path_too_long` | more than 6 hops: `(0, 0)` |
| `path_direct` | the empty path: `(send_max, send_max)` |
| `flow_mono`, `path_mono` | a larger `send_max` never delivers less |

### 3. `select` — `src/select.rt`, `specs/Select.antt`, `proofs/SelectTheorems.antt`

Code: `best_path(paths, send_max)`, proved equal to `best_max`, and `cheapest_path(paths, send_max, deliver)`,
proved equal to `best_min`. Both return the index of the chosen path. They are the two readings of `update_best`
in `pathfind_rpc.rs`: the most delivered for a fixed budget, and the least spent for a fixed delivery.

The specifications are scans from the left over a list of candidates (`scan_max`, `scan_min`), generic in the
candidate type and in what a candidate takes and delivers. The theorems are proved once for the generic scans
(`max_best`, `max_empty`, `min_best`, `min_empty`) and then stated for paths.

| Theorem | Statement |
|---|---|
| `best_path_maximal` | if `best_max s paths ≡ Some k`, path `k` exists and delivers something, no path delivers more, and no path that delivers as much takes less |
| `best_path_none` | if it is `None`, every path delivers 0 |
| `best_path_in_range` | `k < length paths` |
| `cheapest_path_minimal` | if `best_min s d paths ≡ Some k`, path `k` exists, delivers something and at least `d`, and no path that does so takes less |
| `cheapest_path_none` | if it is `None`, no path delivers `d` and something |
| `cheapest_path_within_limits` | end to end: the chosen path has `path_in ≤ send_max` and `d ≤ path_out`, so it passes the slippage guard |
| `cheapest_path_in_range` | `k < length paths` |

Lemmas: `better_irrefl`, `better_trans`, `better_step`, `better_false`, `better_true`, `max_step`, `top_keeps`,
`top_beats_all`, `max_picks`, `max_none`, and the same for `cheaper` and `scan_min`.

## Run-time tests

`src/tests.rs` (13 tests) checks worked examples, the `u64` extremes, and every property above over small grids.
`selection_agrees_with_brute_force` compares both selectors with a direct search over 7 candidate paths for 120
budgets.

## Mutation checks

Each mutant was checked alone with `bazel run //:xrpl_pathfind.dev`, and the sources were then restored and rebuilt.
All 49 were refused.

- `step` (16): `ceil_div` rounding down; `wide_mul` multiplying in `u64` (overflow goal); either zero test of the
  book step removed; the whole offer charged as the whole budget; the book input rounded down; the output at the
  inverse rate; a partial fill charged the whole budget; no clamp to the offer; the `pool_in` test removed (division
  by zero); the fee bound removed (underflow); the fee not charged; the denominator without the input; a swap that
  delivers nothing still charged; the quote one unit too high; the two kinds of hop swapped.
- `path` (11): 7 hops allowed; no hop limit; the input taken from the last hop; a dry path still charged; every hop
  fed `send_max`; `send_max` reported as used; the guard with a strict `send_max`, a reversed `deliver_min`, `||`
  for `&&`, or no `send_max` test; `quote_path` ignoring the guard.
- `select` (10): a later path winning a tie; the tie-break reversed; the least output chosen; the index never
  advanced; `best_out` not updated; `deliver` not tested; a dry path eligible; the dearest path chosen; `found`
  never set; the first eligible path kept.
- Specification and code changed together, so that only the theorems can object (8): the book input rounded down
  (`book_no_value_created`); an AMM swap charged for nothing (`amm_no_payment_for_nothing`); the fee not charged
  (`amm_fee_charged`); no hop limit (`path_too_long`); a dry path still charged (`path_no_payment_for_nothing`);
  `||` in the guard (`quote_path`'s `delivered`, `slippage_sound`); a later path winning a tie (`better_irrefl`);
  `cheapest_path` ignoring `deliver` (`cheaper_true`). The name is a theorem that is false for the mutant. For the
  AMM charge, the fee, the hop limit and the dry path, the first error printed is a proof that no longer fits the
  changed definition, not a counterexample.
- False theorems (4): "a partial book fill takes the whole budget"; "AMM output strictly increases with input";
  "a path never delivers more than `send_max`"; "the chosen path takes the least of all paths".

## Limits

- Amounts are plain `u64` integers. The production code works on `STAmount` and `Number` (a mantissa and an
  exponent, with rounding modes) and on a packed `Quality`. This crate models the direction of each rounding and
  the exact rational rates, not `STAmount`'s normalization or the AMM's `Number` arithmetic.
- `eval_path` is a single forward pass. The payment engine runs a reverse pass and then a forward pass, so that no
  hop is offered more than the next can use. Here, when a later hop can't use all that an earlier hop delivered,
  the difference is not returned to the sender: `in_used` is what the first hop takes for `send_max`, which is an
  upper bound on what the engine would charge for the same delivery. No theorem states that the intermediate
  amounts are fully consumed.
- A book hop is one funded offer, not a whole order book with several offers at different rates. Transfer fees,
  trust-line limits, `tfPartialPayment`, `tfLimitQuality`, offer self-crossing and multi-path payments (several
  strands used together) are out of scope.
- The AMM fee is rounded down on the net input, which is against the trader. The ledger's
  `amm_swap_asset_in` applies the fee in `Number` arithmetic with its own rounding modes.
- `best_path` and `cheapest_path` choose among the given candidates for one `send_max`. They don't search for
  paths, and the theorems say nothing about paths that aren't in the list. On a tie the earliest candidate is
  returned; the code does that, but no theorem states it.
- There is no differential test against the production crate yet. The run-time tests check the kernels against
  their stated properties.
