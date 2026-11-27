# Spec 06: `xrpl-consensus` (`crates/xrpl-consensus`)

## Objective
Implement the Ripple Consensus Protocol Algorithm (RCPA) state machine, disputed transaction avalanche voting, close-time consensus rounding, UNL quorum tracking, and canonical `STValidation` signing and verification.

## Reference C++ `rippled` Files
- `include/xrpl/consensus/Consensus.h`
- `include/xrpl/consensus/ConsensusParms.h`
- `include/xrpl/consensus/DisputedTx.h`
- `src/libxrpl/protocol/STValidation.cpp`

## Requirements
1. **RCPA Consensus Phases (`ConsensusPhase`)**:
   - `Open`: Collect candidate transactions into open ledger until close timer (`ledgerIDLE_INTERVAL = 15s` or non-empty tx trigger `2s..5s`) or peer proposals trigger close.
   - `Establish`:
     - Generate initial `Proposal` (`propose_seq = 0`, candidate transaction set `SHAMap`, rounded `close_time`, `prev_ledger_hash`).
     - Receive peer `PeerProposal` messages from trusted UNL validators.
     - Create `DisputedTx` entries for any transaction present in some proposals and absent in others.
     - Update our vote (`yes`/`no`) on each `DisputedTx` using `rippled`'s time-stepped avalanche thresholds (`ConsensusParms`):
       - Initial threshold: `50%` (`minCONSENSUS_PCT`)
       - Stage 1 (`avINIT_CONSENSUS_PCT`): `50%`
       - Stage 2 (`avMID_CONSENSUS_PCT`): `65%`
       - Stage 3 (`avLATE_CONSENSUS_PCT`): `75%`
       - Stage 4 (`avSTUCK_CONSENSUS_PCT`): `85%`
     - Increment `propose_seq` and emit updated signed `Proposal` whenever our position or close time changes.
     - Transition to `Processing` once `>= 80%` (`minCONSENSUS_PCT` of active UNL) agree on identical transaction set hash and close time after minimum round time.
   - `Processing`:
     - Deterministically sort agreed transaction set (by canonical salted hash / sequence order), apply transactions to parent ledger via `xrpl-tx-engine`, close the ledger, and compute new `LedgerHeader` hash (`LWR\0`).
   - `Accepted`:
     - Construct and sign canonical `STValidation` (`HashPrefix::VALIDATION` `VAL\0`), broadcast via overlay, and track peer validations until `>= 80%` UNL quorum marks the ledger **Fully Validated**.
2. **Close-Time Consensus & Rounding**:
   - Implement `eff_close_time(close_time, resolution, parent_close_time)` matching `rippled`:
     - If `close_time <= parent_close_time`, return `parent_close_time + 1`.
     - Round to nearest multiple of `close_time_resolution` (default 10s..30s adaptive).
3. **Canonical `STValidation` & `Proposal` Signing**:
   - `Proposal` signing digest: `sha512_half(PRP\0 || propose_seq_u32 || close_time_u32 || prev_ledger_32 || position_hash_32)`.
   - `STValidation` binary serialization via `xrpl-codec` (`Flags`, `LedgerSequence`, `SigningTime`, `LedgerHash`, `ConsensusHash`, `Cookie`, `SigningPubKey`, `Signature`) signed with `HashPrefix::VALIDATION` (`VAL\0`).
4. **Wrong-Ledger / Fork Recovery (`LCL` Switch)**:
   - Detect if `>= 80%` of UNL validators validate a different ledger hash at `seq` than our local LCL, and automatically trigger ledger acquisition (`AcquireLedger`) to resync to the UNL consensus branch.
