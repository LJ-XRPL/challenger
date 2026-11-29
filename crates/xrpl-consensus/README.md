# xrpl-consensus

Sans-IO Ripple Consensus Protocol Algorithm (RCPA) state machine: open/establish/processing/accepted phases, avalanche voting on disputed transactions, close-time rounding, signed proposals (`PRP\0`) and validations (`VAL\0`), UNL quorum, and wrong-ledger detection.

It sits on layer 3. `Cargo.toml` depends only on `xrpl-crypto`, `xrpl-codec`, and `xrpl-shamap`. It does not depend on `xrpl-tx-engine`. Closing a ledger is a `LedgerExecutor` / `ConsensusAdaptor` call that returns a header (and, optionally, which transactions applied). `xrpl-validator` implements that trait in `ledger_store.rs` and feeds the resulting `ConsensusAction`s back in. The engine itself does not apply transactions.

Status: verified on in-process multi-validator clusters (`tests/multi_validator.rs`) and live XRPL Devnet/Mainnet peering & consensus following. Not yet externally audited.

## Module map

| File | Responsibility |
| --- | --- |
| `src/lib.rs` | Crate root and re-exports. |
| `src/adaptor.rs` | `ConsensusPhase`, `ConsensusMode`, `ConsensusAction`, `CloseLedgerRequest`, `CloseLedgerResult`, `LedgerExecutor`, `ConsensusAdaptor`, `ConsensusInfo`. |
| `src/engine.rs` | `ConsensusEngine` and the pure helpers `should_close_ledger`, `check_consensus`, `check_consensus_reached`, `is_leave_seq`. |
| `src/parms.rs` | `ConsensusParms`, avalanche cutoffs, `participants_needed`, `ConsensusState`. |
| `src/dispute.rs` | `TxSet`, `DisputedTx`, `SeqProxy`, `canonical_tx_order`. |
| `src/proposal.rs` | `Proposal`, `PeerProposal`, `SEQ_JOIN` / `SEQ_LEAVE` / `SEQ_FINAL`. |
| `src/validation.rs` | `SignedValidation`, `ValidationTracker`, `SeqEnforcer`, `calculate_quorum`, `ValStatus`. |
| `src/timing.rs` | Close-time rounding, resolution stepping, median clock offset, `ConsensusTimer`. |
| `src/trie.rs` | `LedgerTrie` / `LedgerHistory` for preferred-branch selection. |
| `src/error.rs` | `ConsensusError`. |

## Public API

Construct an engine on a last-closed ledger and drive it with wall-clock seconds plus a monotonic millisecond clock. Every method returns actions; nothing is sent on the network from this crate.

```rust,ignore
use xrpl_consensus::{
    ConsensusAction, ConsensusConfig, ConsensusEngine, ConsensusParms, LedgerExecutor,
};

let config = ConsensusConfig {
    validator_keys: Some((public_key, private_key)),
    parms: ConsensusParms::default(),
    trusted_unl: unl_keys,
    proposing: true,
    require_trusted_proposals: true,
    validation_cookie: 1,
    quorum_override: None,
};
let mut engine = ConsensusEngine::new(config, initial_lcl, now_s, now_mono_ms);

let actions = engine.timer_entry(now_s, now_mono_ms);
for action in actions {
    match action {
        ConsensusAction::CloseLedger(req) => {
            let outcome = executor.close_ledger_with_outcome(&req)?;
            let more = engine.on_ledger_closed_with_amendments(
                now_s,
                now_mono_ms,
                outcome.header,
                outcome.validation_amendments,
            )?;
            // `more` is `Vec<ConsensusAction>`, usually `BroadcastValidation`
            let _ = more;
        }
        ConsensusAction::BroadcastProposal(p) => { /* TMProposeSet */ }
        ConsensusAction::BroadcastValidation(v) => { /* TMValidation */ }
        ConsensusAction::AcquireTxSet(hash) => { /* ask peers */ }
        ConsensusAction::AcquireLedger { ledger_hash, ledger_seq } => { /* TMGetLedger */ }
        _ => {}
    }
}

engine.peer_proposal(now_s, peer_proposal)?;
engine.got_tx_set(now_s, tx_set);
engine.peer_validation(now_s, signed_validation)?;
engine.on_ledger_acquired(now_s, now_mono_ms, header);
```

Other entry points: `start_round`, `start_round_with_pseudo_txs`, `submit_open_tx`, `set_open_txs`, `set_open_pseudo_txs`, `simulate`, `drive_with_executor`, `consensus_info`, `disputes`, `should_pause`. `ConsensusAdaptor` adds `get_ledger` and `get_tx_set` on top of `LedgerExecutor`. The default `close_ledger_with_outcome` treats every ordered transaction as applied and returns no amendment votes; a real executor overrides it.

## Protocol rules

### Phases and modes

`ConsensusPhase` is `Open` (collect transactions), `Establish` (exchange proposals, resolve disputes and close time), `Processing` (executor builds the closed header), `Accepted` (validation broadcast, wait for the next `start_round`).

`ConsensusMode` is `Proposing`, `Observing`, `WrongLedger` (working on a ledger the UNL does not prefer; acquire the preferred one), or `SwitchedLedger` (acquired the preferred ledger; observe for this round). A node proposes only when `proposing` is set and `validator_keys` is `Some`. `ConsensusInfo::synched` is false in `WrongLedger`.

`timer_entry` is the clock. In `Open` it calls `should_close_ledger`. In `Establish` it rebroadcasts our proposal on `propose_interval_s` (default 12s), updates disputes, and calls `check_consensus`. `Processing` and `Accepted` do not advance on the timer alone; the caller must call `on_ledger_closed` / `on_ledger_closed_with_amendments` and later `start_round`.

`should_close_ledger` forces a close on abnormal timing (previous round outside -1s..600s, or more than 600s since the previous close). Otherwise it closes when more than half of the previous proposers have closed or validated, or, if the open ledger has no transactions, when both the open interval and the time since the previous close have reached the idle interval (floored by `ledger_min_close_ms` when `enforce_resolution_idle_floor` is set). With transactions it will not close before `ledger_min_close_ms` (default 2000) and then closes once open time is at least half the previous round time.

`check_consensus` returns `ConsensusState::No`, `Yes`, `MovedOn`, or `Expired`. It will not declare consensus before `ledger_min_consensus_ms` (1950). It waits for laggards when the current proposer count is under three quarters of the previous round. `Yes` is `check_consensus_reached` at `min_consensus_pct` (80), counting self when proposing. `MovedOn` is the same threshold on peers who have already finished, not counting self. `Expired` is the abandon timeout: previous agree time times `ledger_abandon_consensus_factor` (10), clamped to `[ledger_max_consensus_ms, ledger_abandon_consensus_ms]` (15s..120s). A stalled round is treated as reached.

### Avalanche and disputes

`ConsensusParms::default()` uses the progression documented in this crate: Init at 0% of the previous round with 50% agreement, Mid at 50% time / 65%, Late at 85% time / 75%, Stuck at 200% time / 85% (`AV_STUCK_CONSENSUS_PCT`). Close-time bins need `av_ct_consensus_pct` (75%). A stage needs `av_min_rounds` (2) before advancing. A stuck dispute is stalled after `av_stalled_rounds` (4) unchanged establish rounds. `participants_needed(n, percent)` is `max(1, ((n * percent) + (percent / 2)) / 100)`.

`ConsensusParms::rippled_modern()` keeps those timings but sets late agreement to 70% and stuck agreement to 95%. `xrpl-validator` does not call it; it uses `ConsensusParms::default()` and overrides only `ledger_idle_interval_ms` (3000) and `enforce_resolution_idle_floor` (false).

Disputed transactions live in a `TxSet` (`SHAMap` of `TransactionNoMeta`). `canonical_tx_order` sorts by `SeqProxy` (account sequence before ticket sequence) salted into the canonical transaction order the executor must apply. Our proposal position is the tx-set hash. `SEQ_JOIN` is 0. `SEQ_LEAVE` and `SEQ_FINAL` are `u32::MAX` (bow out). `is_leave_seq` tests that sentinel.

### Close time

Resolutions, in seconds, are `LEDGER_POSSIBLE_TIME_RESOLUTIONS`: 10, 20, 30, 60, 90, 120. Genesis resolution is 10. `DEFAULT_TIME_RESOLUTION` is 30. `round_close_time` rounds to the nearest multiple of the resolution and rounds an exact midpoint up. `0` is preserved as the disagreement sentinel. `eff_close_time` does the same, then clamps a non-zero result to at least `parent_close_time + 1`. `get_next_ledger_time_resolution` steps coarser (toward 120) every `DECREASE_LEDGER_TIME_RESOLUTION_EVERY` (1) ledger on disagreement, and finer (toward 10) every `INCREASE_LEDGER_TIME_RESOLUTION_EVERY` (8) ledgers on agreement. The median of initial (`propose_seq == 0`) close-time offsets is `median_close_offset`. If close-time consensus fails, the close request sets `close_time_agreed = false` and the effective close time is `parent_close_time + 1`; the executor is expected to set `LCF_NO_CONSENSUS_TIME` on the header.

### Proposals and validations

A proposal's signing image is the 76-byte `PRP\0` encoding (`Proposal::signing_bytes` / `signing_digest`). `PeerProposal::sign_new` signs it with the node key; `verify` checks the signature before `peer_proposal` accepts it. Stale proposals (older than `propose_freshness_s`, default 20) are dropped. If `require_trusted_proposals` is set, a proposal whose node id is not in the trusted UNL returns `ConsensusError::UntrustedValidator`. Up to 10 recent proposals per peer are kept for playback after a ledger switch.

A validation is a canonical `STValidation` (`VAL\0`). `SignedValidation::build_and_sign` builds one; `from_bytes` rejects payloads shorter than `MIN_VALIDATION_WIRE_BYTES` (50). `ValidationTracker::add` returns `ValStatus`: `Current`, `Stale`, `BadSeq`, `Multiple`, or `Conflicting`. `SeqEnforcer` rejects a sequence that does not advance inside `validation_set_expires_s` (600). Freshness windows are `validation_valid_wall_s` (300), `validation_valid_local_s` (180), `validation_valid_early_s` (180), and `validation_freshness_s` (20). `is_current_validation` uses signed arithmetic so underflow cannot make a stale validation look current.

UNL quorum is `calculate_quorum`: `max(ceil(0.8 * effective_unl), ceil(0.6 * full_unl))`, at least 1 when the UNL is non-empty, where effective size subtracts the negative UNL. `quorum_override` replaces that. A ledger emits `ConsensusAction::LedgerValidated` only when the quorum of trusted full validations is met, the header is known locally, and the sequence is newer than the last validated sequence. This crate does not compute amendment votes. The executor supplies them on `CloseLedgerResult::validation_amendments`. `on_ledger_closed_with_amendments` attaches that list to the signed validation only when `ledger_seq + 1` is a multiple of 256 and the list is non-empty, and only if the node is still `Proposing`, consensus did not fail, and `can_validate_seq` allows the sequence.

### Wrong ledger

`check_ledger` asks `ValidationTracker::get_preferred` for the UNL-preferred prior ledger (via `LedgerTrie`). If that hash is not our `prev_ledger_id`, the engine logs a wrong ledger, calls `leave_consensus` (bow out), clears disputes, and emits `AcquireLedger` unless the header is already cached. `start_round` does the same when the caller passes a prior-ledger id whose header is missing: mode becomes `WrongLedger` and an acquire is emitted. `on_ledger_acquired` with a matching hash moves `WrongLedger` to `SwitchedLedger` and replays stored proposals. `SwitchedLedger` does not propose for that round.

## Tests

`tests/multi_validator.rs` runs an in-process cluster (no sockets):

- five validators, three consecutive ledgers, quorum
- disputed-transaction avalanche (3-vs-2 and 4-vs-1)
- close-time disagreement sets the no-consensus-time flag and steps the resolution
- a minority on the wrong ledger bows out, acquires, and converges
- conflicting and stale validations are rejected by `ValidationTracker`
- a slow peer's minority transaction is dropped and the result matches the majority
- acquiring ledger `s+1` does not make an establish-phase node bow out

`src/parms.rs` checks the default avalanche table and `participants_needed`. Timing, proposal, and validation helpers have their own unit tests in those modules.

## Known limits

- This crate does not execute transactions, store ledgers, or speak the overlay. A wrong `LedgerExecutor` produces a wrong ledger hash even if the vote is right.
- Default avalanche cutoffs are 50/65/75/85, not `ConsensusParms::rippled_modern()` (late 70, stuck 95). The validator binary uses the default table.
- `quorum_override` bypasses the 80%/60% rule. The validator passes `--quorum` through as that override.
- Multi-month Mainnet UNL partition/dispute behavior has not been externally audited yet.
