# xrpl-checks-rattle — status

Verified XRPL Check (`CheckCash`, `CheckCancel`), Payment Channel (claim, close) and reserve
sponsorship owner-count accounting kernel, in pure Rattle (`.rt`) with AnTT specs and proofs.
Research-only; not part of the Cargo workspace.

- **State:** every goal proved. No axioms, no `proved = False`, no `unproved` modules, no holes.
- **Checked:** 2026-12-20, on a Linux build host, with the Rattle checkout at `$HOME/rattle`
  (`MODULE.bazel` points at its `rattle/` folder) and an isolated Bazel output base.
- **Target:** `#![targets("x86_64-linux")]`. All 18 functions are `#[total]`: they never panic,
  never overflow or underflow, and terminate.

## Results

| Command | Result |
|---|---|
| `bazel build //...` | exit 0 — "Build completed successfully" (this is the proof verdict) |
| `bazel test //...` | exit 0 — `//:xrpl_checks_test` PASSED, 16 passed, 0 failed |
| `bazel run //:xrpl_checks.dev` | "xrpl_checks passes its trial" |
| `tools/mutants.py` | 51 of 51 planted bugs refused by the prover |

## What is proved

Each row is an `ensures` clause that the build checks for all `u64` / `u32` inputs, or a theorem
in `proofs/` about the definitions in `specs/Lib.antt`. Arithmetic in clauses is on unbounded
naturals, and `-` stops at 0. `now` is the parent ledger's close time, and `None` is an absent
time field.

### 1. `check` (`src/check.rt`) — XRP checks

`check_cash(now, expiration, amount, deliver_min, send_max, src_liquid, dst_balance)` returns
`Ok((payout, new_src_liquid, new_dst_balance))` or a `CashError`. `src_liquid` is what the
check's writer can spend above the reserve.

**Expiration safety:**

| Where | Theorem |
|---|---|
| `check_cash.expiration_safe` | `result ≡ Ok (p, s, d) → specs.expired now expiration ≡ false` |
| `check_cash.not_after` | `result ≡ Ok .. → expiration ≡ Some exp → now < exp` — an expired check is never cashed |
| `check_cash.expired_error` | a well-formed cash of an expired check is `Err Expired` (or `Err BadAmount` for a zero amount) |
| `has_expired.passed`, `live`, `never` | `true` exactly when `exp ≤ now`; never without `Expiration` |
| `CheckTheorems.expiry_final` | once expired, expired at every later close time |
| `CheckTheorems.live_before`, `dead_from`, `no_expiration` | the same boundary on the definitions |

**Amount clamping and zero over-withdrawal:**

| Where | Theorem |
|---|---|
| `check_cash.clamped` | `0 < payout`, `payout ≤ send_max`, `payout ≤ src_liquid` |
| `check_cash.at_least` | with `DeliverMin`: `deliver_min ≤ payout` (so `deliver_min ≤ payout ≤ send_max`) |
| `check_cash.exact` | with `Amount`: `payout ≡ amount` |
| `check_cash.no_over_withdrawal` | `new_src + payout ≡ src_liquid` and `new_dst ≡ dst_balance + payout` |
| `check_cash.conserved` | `new_src + new_dst ≡ src_liquid + dst_balance` |
| `cash_flexible.clamped`, `most` | the `DeliverMin` payout is exactly `min(send_max, src_liquid)`, and at least the minimum |
| `cash_exact.paid` | the `Amount` payout is the amount, within both bounds |
| `deliverable.greatest` | nothing within both bounds is larger than `deliverable` |
| `cash_amount.malformed`, `one_field` | exactly one of `Amount` and `DeliverMin`, else `Err Malformed` |

Each of these functions also has `accepts` clauses, which fix the `Ok` value on every valid
input, and one clause per refusal (`bad_amount`, `over_send_max`, `unfunded`).

**`CheckCancel`:** `can_cancel(now, expiration, is_source, is_destination)`.

| Clause | Theorem |
|---|---|
| `expired_anyone` | an expired check can be cancelled by anyone |
| `source`, `destination` | the two parties can cancel at any time |
| `stranger` | a third party can't cancel a live check |
| `CheckTheorems.expired_cancellable`, `stranger_needs_expiry`, `parties_can_cancel` | the same on the definitions |

### 2. `paychan` (`src/paychan.rt`)

`claim(chan_amount, chan_balance, req_balance, dst_balance)` returns
`Ok((new_balance, payout, new_dst_balance))` or a `ChannelError`.

| Where | Theorem |
|---|---|
| `claim.monotone` | `chan_balance ≤ new_balance` and `new_balance ≤ chan_amount` |
| `claim.progress` | in fact `chan_balance < new_balance` and `0 < payout` |
| `claim.exact_delta` | `payout ≡ new_balance - chan_balance`, `chan_balance + payout ≡ new_balance`, `new_balance ≡ req_balance` |
| `claim.within_channel` | `chan_balance + payout ≤ chan_amount` — never more than the channel holds |
| `claim.credited`, `conserved` | `new_dst ≡ dst_balance + payout`; what leaves the channel reaches the destination |
| `claim.over_funds`, `no_rewind` | a claim over the amount, or not above what was paid, is `Err ChannelUnfunded` |
| `close.refund` | `refund + chan_balance ≡ chan_amount` and `new_src ≡ src_balance + refund` |
| `close.corrupt` | a `Balance` over the `Amount` is `Err ChannelCorrupt`, not an underflow |
| `claim_and_close.drained` | `chan_balance + payout + refund ≡ chan_amount` |
| `claim_and_close.conserved` | `new_dst + new_src + chan_balance ≡ dst_balance + src_balance + chan_amount` |
| `channel_expired.*` | strict (`t < now`) with `fixCleanup3_2_0`, inclusive (`t ≤ now`) before it |
| `closes_now.*` | `tfClose` is immediate only for the destination or a drained channel |
| `settle_expiration.never_extends`, `within_delay`, `not_past` | a close request never extends an expiration |
| `ChannelTheorems.strict_implies_legacy`, `rules_differ_at_mark`, `expiry_final`, `settle_idempotent`, `source_must_wait` | on the definitions |

**Zero overflow / underflow** is the `#[total]` verdict: every `+` and `-` in the three files
is a goal, and all are proved. Credits that would pass a `u64` return an error instead.

### 3. `sponsor` (`src/sponsor.rt`)

The state is `(owner_count, sponsored, sponsoring, remaining)`: the owner's `OwnerCount` and
`SponsoredOwnerCount`, the sponsor's `SponsoringOwnerCount`, and the agreement's
`RemainingOwnerCount`. The owner holds reserve for `owner_reserved = owner_count - sponsored`
objects, and `total_reserved = owner_reserved + sponsoring`.

| Function | Models | Clause | Theorem |
|---|---|---|---|
| `begin_sponsor` | a sponsored object is created (`adjust_owner_count_sponsored`, `+1`) | `one_more_reserved` | `total_reserved` grows by exactly 1 |
| | | `owner_pays_nothing` | `owner_reserved` is unchanged |
| | | `budget_conserved` | `sponsoring + remaining` is unchanged: budget becomes burden |
| | | `no_budget` | refused with `remaining ≡ 0` |
| `end_sponsor` | it is deleted (`-1`) | `one_less_reserved` | `total_reserved` shrinks by exactly 1 |
| | | `owner_gains_nothing`, `step` | `owner_reserved` unchanged; budget is not restored |
| `revoke_sponsor` | the sponsor is taken off a live object (`SponsorshipTransfer`, no new sponsor) | `conserved` | `total_reserved` is unchanged |
| | | `owner_takes_over` | `owner_reserved` grows by exactly 1 |
| | | `broken_state` | refused if `owner_count < sponsored` |
| `begin_then_end` | | `restored` | all three counts return to their values; one unit of budget is spent |
| `begin_then_revoke` | | `owner_pays`, `one_more_reserved` | the owner ends up paying for the one new object |

All three keep `sponsored ≤ owner_count` (`keeps_invariant`), fix the result on every valid
input (`accepts`), and return `None` rather than let a count wrap or clamp (zero underflow).

Theorems on the definitions (`proofs/SponsorTheorems.antt`): `begin_adds_one`,
`begin_spares_owner`, `end_removes_one`, `begin_end_cancel`, `revoke_conserves`,
`every_object_reserved_once` (with `sponsored ≡ sponsoring ≤ owner_count`, `total_reserved`
is the owner count), `shares_split`, and `revoke_needs_invariant` (a counterexample: without
`sponsored ≤ owner_count` a revoke would not conserve, so the guard is needed).

### How the proofs go

There are no loops, so `proofs/Invariants.antt` isn't needed, and the default tactic `auto`
closes every code goal. The first run left one goal open, `check_cash.expired_error`, because
the callee's contract didn't say that a well-formed request is never `Err Malformed`; the
`well_formed` clauses on `cash_exact`, `cash_flexible` and `cash_amount` were added for it. No
`requires` was strengthened and no clause weakened to get the build to pass.

## Design decisions worth reviewing

- **Only the XRP path of `CheckCash` is modeled.** IOU and MPT checks go through `flow` with
  transfer rates and trust-line limits; none of that is here, and nothing is a bit-exact port.
- **The DeliverMin payout follows `check.rs`:** `max(deliver_min, min(send_max, src_liquid))`,
  refused when the writer can't fund it. With the preclaim rule `deliver_min ≤ send_max` that
  is `min(send_max, src_liquid)` whenever it succeeds (`cash_flexible.most`).
- **Order of refusals in `check_cash`:** malformed and zero amounts (preflight), then expiry,
  then `SendMax` and funding, as in the transactor's preflight / preclaim / apply stages.
- **`src_liquid` is an input.** The reserve arithmetic of `xrp_liquid` (and its owner-count
  adjustment for a sponsored check) is outside the kernel, as are a check cashed by its own
  writer, the directory updates and the owner-count release, which `sponsor` covers separately.
- **The kernel refuses where the crate saturates or clamps.** `paychan.rs` credits with
  `saturating_add`, and `sponsor.rs` clamps counters to `[0, u32::MAX]` (`confineOwnerCount`).
  Saturating or clamping would silently break conservation, so here those cases are
  `ChannelOverflow`, `CreditOverflow` or `None`. With at most 10^17 drops in existence they
  can't happen on a real ledger; a caller that wants bit-exact behavior adds the clamp.
- **`begin_sponsor` / `end_sponsor` / `revoke_sponsor` are this kernel's names.** They stand
  for `adjust_owner_count_sponsored` with `+1` and `-1`, and for the no-new-sponsor branch of
  `SponsorshipTransfer`. One owner and one sponsor are modeled; an account that is both
  sponsored and sponsoring, multi-increment objects, `SponsoringAccountCount` and fee budgets
  are not.
- **`begin_sponsor` needs budget.** The crate lets a co-signed transaction proceed without a
  `Sponsorship` agreement; the kernel models only the case with one, where
  `RemainingOwnerCount` must cover the object.
- **`revoke_sponsor` refuses `owner_count < sponsored`**, a state the ledger should never hold.
  The crate has no such check; here it is what makes conservation hold unconditionally.
- **Channel signatures, public keys, deposit authorization and `tfRenew` are not modeled.**
  `claim` covers only the amounts, and `close` only the refund.

## Checks beyond the build

- **Planted bugs:** `tools/mutants.py` plants 51 bugs one at a time and runs the prover on
  each; all 51 are refused, each by an unproved goal (none by a syntax error). 19 are in
  `check` (for example a check live at its expiration, cash skipping the expiry check, paying
  only or under the minimum, no funds check, no debit, no credit, a stranger cancelling), 16 in
  `paychan` (a claim over the amount, a rewind, paying the whole balance instead of the delta,
  no corruption check, refunding the whole amount, the wrong expiry rule, an extended
  expiration), 13 in `sponsor` (no budget check, no overflow or underflow guard, each count
  left unchanged in turn, budget restored, a revoke from a broken state), and 3 in the
  definitions and theorems, which show that `specs/` and `proofs/` are checked too.
- **Not vacuous:** each `Ok` / `Some`-guarded clause is paired with an `accepts` clause that
  forces success on valid input, so the guarded clauses can't hold by never applying.
- **Tests:** 16 run-time tests, with exhaustive sweeps of small states for `check_cash`,
  `claim`, `claim_and_close` and the three sponsorship transitions.
- No counterexample to any stated property was found.

## Layout

| Path | Contents |
|---|---|
| `src/lib.rt` | modules, `CashError`, `ChannelError` |
| `src/check.rt` | `has_expired`, `deliverable`, `cash_exact`, `cash_flexible`, `cash_amount`, `check_cash`, `can_cancel` |
| `src/paychan.rt` | `channel_expired`, `claim`, `close`, `claim_and_close`, `closes_now`, `settle_expiration` |
| `src/sponsor.rt` | `begin_sponsor`, `end_sponsor`, `revoke_sponsor`, `begin_then_end`, `begin_then_revoke` |
| `src/tests.rs` | 16 run-time tests |
| `specs/Lib.antt` | the definitions that contracts use (trusted; 80 lines) |
| `proofs/Lib.antt` | the default tactic |
| `proofs/CheckTheorems.antt`, `ChannelTheorems.antt`, `SponsorTheorems.antt` | theorems on the definitions |
| `tools/mutants.py` | the mutation check |

## Reproduce

On a Linux build host with Rattle at `$HOME/rattle` (adjust the `local_path_override` in
`MODULE.bazel` if the checkout is elsewhere):

```sh
cd xrpl-checks-rattle
bazel --output_base=/tmp/bazel-checks build //...
bazel --output_base=/tmp/bazel-checks test //...
BAZEL="bazel --output_base=/tmp/bazel-checks" python3 tools/mutants.py
```
