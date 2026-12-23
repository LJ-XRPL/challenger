------------------------- MODULE ConsensusLifecycle -------------------------
(*
 * Formal TLA+ specification of the multi-round XRPL Consensus lifecycle
 * (Challenger `xrpl-consensus`).
 *
 * Models:
 *   - Multi-round `ConsensusPhase` transitions: `Open -> Establish -> Accepted -> Open`.
 *   - Validator-local `PhaseOpen` / `should_close_ledger` transition parity with
 *     `rippled`: per-validator `openElapsed[v]` and `hasOpenTxs[v]`,
 *     `get_nodes_after` (descendant validations) vs prior-ledger validation count,
 *     `PeerDriven` early close, `MinClose` (with open txs), and `IdleClose`.
 *   - `SwitchLCL` and `StartNextRound` cleanly clear stale `establishSupport`
 *     for the transitioning validator so acceptance can never count stale
 *     historical support.
 *   - Monotonic `SeqEnforcer` validation signing (`try_advance_monotonic`) across
 *     consecutive rounds and branch switches (never expires, never double-signs).
 *   - Non-blocking `MismatchedValidationSeq` (`ValStatus::BadSeq`): may fire
 *     repeatedly at any point without blocking subsequent consensus transitions,
 *     and never mutates validated tips, validation counts, or the preferred tip.
 *   - Incremental `valCounts` maintenance (explicit decrement-old / increment-new
 *     updates), verified against `ExpectedValCounts(valTip)` as an independent
 *     invariant oracle.
 *   - Separated branch identity and `ancestorAvailable` under `TruncatedTrieSpan`:
 *     when a branch's ancestor span is pruned (`~ancestorAvailable[b]`), the raw
 *     `LedgerTrie` candidate genuinely yields `ZeroHashTip`, and the `last_valid`
 *     / `curr_lcl` fallback prevents `preferredTip = ZeroHashTip`.
 *   - Both multi-validator quorum mode (`solo = FALSE`, requiring >= `Quorum`
 *     validators actively in `Establish`/`Accepted` on the same `(lclSeq, lclBranch)`)
 *     and solo-self-UNL mode (`solo = TRUE`).
 *
 * Safety Invariants & Properties Verified by TLC:
 *   - TypeOK
 *   - NoDoubleSignAcrossRounds
 *   - AcceptedRequiresQuorumOrSolo
 *   - SwitchLCLResetsToOpen
 *   - PhaseOpenCloseParity
 *   - ValidationCountsConsistent
 *   - TruncatedTrieSpanNonZeroPreferred
 *   - BadSeqNeverMutatesValidatedState (action property)
 *   - OpenToEstablishRequiresShouldClose (action property)
 *   - AcceptRoundRequiresActiveQuorum (action property)
 *)
EXTENDS Naturals, FiniteSets, Sequences, TLC

CONSTANTS
    Honest,         \* Set of honest validators
    Branches,       \* Set of competing ledger branch identifiers
    MaxRound,       \* Maximum ledger sequence modeled (e.g., 2)
    Quorum          \* Quorum threshold for non-solo acceptance

ASSUME
    /\ Cardinality(Honest) >= 1
    /\ Cardinality(Branches) >= 2
    /\ MaxRound >= 2
    /\ Quorum >= 1
    /\ Quorum <= Cardinality(Honest)

NoLcl == <<>>
LclPairs == (0..MaxRound) \X Branches
ZeroHashTip == <<1, "ZERO">>
Perms == Permutations(Honest)

\* Discrete open-phase close thresholds modeling `ledger_min_close_ms` (2s)
\* and `ledger_idle_interval_ms` (15s).
MinClose == 1
IdleClose == 2
PrevProposers == Cardinality(Honest) - 1

VARIABLES
    solo,               \* BOOLEAN: TRUE = solo self-UNL mode, FALSE = quorum mode
    phase,              \* [Honest -> {"Open", "Establish", "Accepted"}]
    lclSeq,             \* [Honest -> 0..MaxRound]
    lclBranch,          \* [Honest -> Branches]
    roundLcl,           \* [Honest -> LclPairs \cup {NoLcl}] LCL bound to Establish/Accepted
    justSwitched,       \* [Honest -> BOOLEAN] TRUE immediately after SwitchLCL until Establish
    establishSupport,   \* [0..(MaxRound-1) -> [Branches -> SUBSET Honest]] active support only
    acceptedWithQuorum, \* [Honest -> BOOLEAN] TRUE iff current Accepted state met quorum/solo
    seqWatermark,       \* [Honest -> 0..MaxRound] monotonic SeqEnforcer watermark
    signedHistory,      \* [Honest -> Seq(1..MaxRound)] chronological signed validation seqs
    openElapsed,        \* [Honest -> 0..IdleClose] validator-local discrete PhaseOpen timer
    hasOpenTxs,         \* [Honest -> BOOLEAN] validator-local queued open transactions flag
    valTip,             \* [Honest -> LclPairs] latest validated (seq, branch) per validator
    valCounts,          \* [LclPairs -> 0..Cardinality(Honest)] incrementally tracked counts
    trieTruncated,      \* BOOLEAN: whether any LedgerTrie branch span has been truncated
    ancestorAvailable,  \* [Branches -> BOOLEAN] separate ancestor availability per branch
    lastValidTip,       \* LclPairs \cup {NoLcl} deepest valid non-zero tip seen before truncation
    rawTrieCandidate,   \* LclPairs \cup {ZeroHashTip} raw trie candidate (may be ZeroHashTip!)
    preferredTip,       \* LclPairs \cup {ZeroHashTip} post-fallback preferred ledger tip
    lastStepBadSeq      \* BOOLEAN: TRUE iff the immediately preceding step was BadSeq rejection

vars == <<solo, phase, lclSeq, lclBranch, roundLcl, justSwitched,
          establishSupport, acceptedWithQuorum, seqWatermark, signedHistory,
          openElapsed, hasOpenTxs,
          valTip, valCounts, trieTruncated, ancestorAvailable,
          lastValidTip, rawTrieCandidate, preferredTip, lastStepBadSeq>>

\* Helper operators for `LedgerTrie` branch support and preferred tip calculation.
BranchSupportFor(tips, b) ==
    Cardinality({u \in Honest : tips[u][2] = b /\ tips[u][1] > 0})

ActiveBranches(tips) ==
    {b \in Branches : BranchSupportFor(tips, b) > 0}

MaxBranchSupport(tips) ==
    CHOOSE b \in ActiveBranches(tips) :
        \A other \in ActiveBranches(tips) :
            BranchSupportFor(tips, b) >= BranchSupportFor(tips, other)

MaxSeqOnBranch(tips, b) ==
    CHOOSE s \in 1..MaxRound :
        /\ (\E u \in Honest : tips[u] = <<s, b>>)
        /\ (\A u \in Honest : tips[u][2] = b => tips[u][1] <= s)

\* Raw `LedgerTrie` candidate: separates branch identity from `ancestorAvailable`.
\* When the best branch's ancestor span is missing (`~avail[bestB]`), the raw
\* lookup genuinely produces `ZeroHashTip`!
RawTrieCandidate(tips, avail) ==
    IF ActiveBranches(tips) = {}
    THEN ZeroHashTip
    ELSE LET bestB == MaxBranchSupport(tips)
             bestSeq == MaxSeqOnBranch(tips, bestB)
         IN IF ~avail[bestB]
            THEN ZeroHashTip
            ELSE <<bestSeq, bestB>>

\* Models `LedgerTrie::get_preferred` + `ValidationTracker::get_preferred` fallback:
\* if `RawTrieCandidate` produces `ZeroHashTip` (e.g. truncated span with missing
\* ancestor), falls back to `lastValid` (if present) or non-zero `currLcl` fallback.
ResolvePreferredTip(raw, lastValid, currLcl) ==
    IF raw # ZeroHashTip
    THEN raw
    ELSE IF lastValid # NoLcl
         THEN lastValid
         ELSE currLcl

\* Independent invariant oracle for validation counts (NOT used to compute `valCounts'`).
ExpectedValCounts(tips) ==
    [p \in LclPairs |-> Cardinality({u \in Honest : tips[u] = p})]

\* Helper operators for `PhaseOpen` / `should_close_ledger` (`engine.rs`).
ProposersClosed(v) ==
    Cardinality({u \in Honest \ {v} :
        phase[u] = "Establish" /\ lclSeq[u] = lclSeq[v] /\ lclBranch[u] = lclBranch[v]})

\* `ValidationTracker::get_nodes_after(prev_ledger)`: strictly counts descendants
\* (`valTip[u][1] > lclSeq[v]`) on the same branch, excluding prior-ledger validations.
GetNodesAfter(v) ==
    Cardinality({u \in Honest \ {v} :
        valTip[u][2] = lclBranch[v] /\ valTip[u][1] > lclSeq[v]})

\* Prior-ledger validations (`valTip[u] == <<lclSeq[v], lclBranch[v]>>`):
\* MUST NOT trigger early close in `phase_open`.
PriorLedgerValidations(v) ==
    Cardinality({u \in Honest \ {v} :
        valTip[u] = <<lclSeq[v], lclBranch[v]>>})

PeerDrivenClose(v) ==
    ProposersClosed(v) + GetNodesAfter(v) > (PrevProposers \div 2)

IdleCloseReady(v) ==
    ~hasOpenTxs[v] /\ openElapsed[v] >= IdleClose

MinCloseReady(v) ==
    hasOpenTxs[v] /\ openElapsed[v] >= MinClose

ShouldCloseLedger(v) ==
    PeerDrivenClose(v) \/ IdleCloseReady(v) \/ MinCloseReady(v)

TypeOK ==
    /\ solo \in BOOLEAN
    /\ phase \in [Honest -> {"Open", "Establish", "Accepted"}]
    /\ lclSeq \in [Honest -> 0..MaxRound]
    /\ lclBranch \in [Honest -> Branches]
    /\ roundLcl \in [Honest -> LclPairs \cup {NoLcl}]
    /\ justSwitched \in [Honest -> BOOLEAN]
    /\ establishSupport \in [0..(MaxRound - 1) -> [Branches -> SUBSET Honest]]
    /\ acceptedWithQuorum \in [Honest -> BOOLEAN]
    /\ seqWatermark \in [Honest -> 0..MaxRound]
    /\ \A v \in Honest :
         /\ signedHistory[v] \in Seq(1..MaxRound)
         /\ Len(signedHistory[v]) <= MaxRound
    /\ openElapsed \in [Honest -> 0..IdleClose]
    /\ hasOpenTxs \in [Honest -> BOOLEAN]
    /\ valTip \in [Honest -> LclPairs]
    /\ valCounts \in [LclPairs -> 0..Cardinality(Honest)]
    /\ trieTruncated \in BOOLEAN
    /\ ancestorAvailable \in [Branches -> BOOLEAN]
    /\ lastValidTip \in LclPairs \cup {NoLcl}
    /\ rawTrieCandidate \in LclPairs \cup {ZeroHashTip}
    /\ preferredTip \in LclPairs \cup {ZeroHashTip}
    /\ lastStepBadSeq \in BOOLEAN

Init ==
    /\ solo \in BOOLEAN
    /\ phase = [v \in Honest |-> "Open"]
    /\ lclSeq = [v \in Honest |-> 0]
    /\ lclBranch \in [Honest -> Branches]
    /\ roundLcl = [v \in Honest |-> NoLcl]
    /\ justSwitched = [v \in Honest |-> FALSE]
    /\ establishSupport = [s \in 0..(MaxRound - 1) |-> [b \in Branches |-> {}]]
    /\ acceptedWithQuorum = [v \in Honest |-> FALSE]
    /\ seqWatermark = [v \in Honest |-> 0]
    /\ signedHistory = [v \in Honest |-> <<>>]
    /\ openElapsed = [v \in Honest |-> 0]
    /\ hasOpenTxs = [v \in Honest |-> FALSE]
    /\ valTip = [v \in Honest |-> <<0, lclBranch[v]>>]
    /\ valCounts = ExpectedValCounts([v \in Honest |-> <<0, lclBranch[v]>>])
    /\ trieTruncated = FALSE
    /\ ancestorAvailable = [b \in Branches |-> TRUE]
    /\ lastValidTip = NoLcl
    /\ rawTrieCandidate = ZeroHashTip
    /\ preferredTip = <<0, CHOOSE b \in Branches : TRUE>>
    /\ lastStepBadSeq = FALSE

\* An open transaction arrives at validator `v` while in PhaseOpen (`submit_open_tx`).
SubmitOpenTx(v) ==
    /\ phase[v] = "Open"
    /\ lclSeq[v] < MaxRound
    /\ ~hasOpenTxs[v]
    /\ openElapsed[v] = 0
    /\ ~ShouldCloseLedger(v)
    /\ hasOpenTxs' = [hasOpenTxs EXCEPT ![v] = TRUE]
    /\ lastStepBadSeq' = FALSE
    /\ UNCHANGED <<solo, phase, lclSeq, lclBranch, roundLcl, justSwitched,
                   establishSupport, acceptedWithQuorum, seqWatermark, signedHistory,
                   openElapsed,
                   valTip, valCounts, trieTruncated, ancestorAvailable,
                   lastValidTip, rawTrieCandidate, preferredTip>>

\* Validator `v`'s open-phase timer advances by one discrete step (`timer_entry` -> `phase_open`).
TickOpenTimer(v) ==
    /\ phase[v] = "Open"
    /\ lclSeq[v] < MaxRound
    /\ openElapsed[v] < IdleClose
    /\ ~ShouldCloseLedger(v)
    /\ openElapsed' = [openElapsed EXCEPT ![v] = @ + 1]
    /\ lastStepBadSeq' = FALSE
    /\ UNCHANGED <<solo, phase, lclSeq, lclBranch, roundLcl, justSwitched,
                   establishSupport, acceptedWithQuorum, seqWatermark, signedHistory,
                   hasOpenTxs,
                   valTip, valCounts, trieTruncated, ancestorAvailable,
                   lastValidTip, rawTrieCandidate, preferredTip>>

\* Validator v closes its open ledger and enters Establish on its current (lclSeq, lclBranch),
\* strictly guarded by `ShouldCloseLedger(v)` (`engine.rs::phase_open` / `should_close_ledger`).
EnterEstablish(v) ==
    /\ phase[v] = "Open"
    /\ lclSeq[v] < MaxRound
    /\ ShouldCloseLedger(v)
    /\ phase' = [phase EXCEPT ![v] = "Establish"]
    /\ roundLcl' = [roundLcl EXCEPT ![v] = <<lclSeq[v], lclBranch[v]>>]
    /\ justSwitched' = [justSwitched EXCEPT ![v] = FALSE]
    /\ establishSupport' =
         [establishSupport EXCEPT ![lclSeq[v]][lclBranch[v]] = @ \cup {v}]
    /\ openElapsed' = [openElapsed EXCEPT ![v] = 0]
    /\ hasOpenTxs' = [hasOpenTxs EXCEPT ![v] = FALSE]
    /\ lastStepBadSeq' = FALSE
    /\ UNCHANGED <<solo, lclSeq, lclBranch, acceptedWithQuorum, seqWatermark, signedHistory,
                   valTip, valCounts, trieTruncated, ancestorAvailable,
                   lastValidTip, rawTrieCandidate, preferredTip>>

\* Validator v reaches consensus and transitions Establish -> Accepted for targetSeq = lclSeq[v] + 1.
\* Requires either solo mode or >= Quorum validators actively established on (lclSeq[v], lclBranch[v]).
\* Validation signing is guarded by monotonic SeqEnforcer (`targetSeq > seqWatermark[v]`).
\* `valCounts` is updated incrementally (decrement old pair, increment new pair).
AcceptRound(v) ==
    /\ phase[v] = "Establish"
    /\ lclSeq[v] < MaxRound
    /\ solo \/ Cardinality(establishSupport[lclSeq[v]][lclBranch[v]]) >= Quorum
    /\ LET targetSeq == lclSeq[v] + 1
           oldPair   == valTip[v]
           newPair   == <<targetSeq, lclBranch[v]>>
       IN /\ phase' = [phase EXCEPT ![v] = "Accepted"]
          /\ acceptedWithQuorum' = [acceptedWithQuorum EXCEPT ![v] = TRUE]
          /\ IF targetSeq > seqWatermark[v]
             THEN LET nextTips == [valTip EXCEPT ![v] = newPair]
                      raw      == RawTrieCandidate(nextTips, ancestorAvailable)
                      nextLast == IF raw # ZeroHashTip THEN raw ELSE lastValidTip
                  IN /\ seqWatermark' = [seqWatermark EXCEPT ![v] = targetSeq]
                     /\ signedHistory' = [signedHistory EXCEPT ![v] = Append(@, targetSeq)]
                     /\ valTip' = nextTips
                     /\ valCounts' =
                          IF oldPair = newPair
                          THEN valCounts
                          ELSE [valCounts EXCEPT ![oldPair] = @ - 1, ![newPair] = @ + 1]
                     /\ rawTrieCandidate' = raw
                     /\ lastValidTip' = nextLast
                     /\ preferredTip' = ResolvePreferredTip(raw, nextLast, <<lclSeq[v], lclBranch[v]>>)
             ELSE UNCHANGED <<seqWatermark, signedHistory, valTip, valCounts,
                              rawTrieCandidate, lastValidTip, preferredTip>>
    /\ lastStepBadSeq' = FALSE
    /\ UNCHANGED <<solo, lclSeq, lclBranch, roundLcl, justSwitched, establishSupport,
                   openElapsed, hasOpenTxs, trieTruncated, ancestorAvailable>>

\* Validator v advances from Accepted to Open for the next ledger sequence on the same branch.
\* Clears `v` from `establishSupport[lclSeq[v]][lclBranch[v]]` so stale support is never retained.
StartNextRound(v) ==
    /\ phase[v] = "Accepted"
    /\ lclSeq[v] < MaxRound
    /\ lclSeq' = [lclSeq EXCEPT ![v] = @ + 1]
    /\ phase' = [phase EXCEPT ![v] = "Open"]
    /\ roundLcl' = [roundLcl EXCEPT ![v] = NoLcl]
    /\ justSwitched' = [justSwitched EXCEPT ![v] = FALSE]
    /\ acceptedWithQuorum' = [acceptedWithQuorum EXCEPT ![v] = FALSE]
    /\ establishSupport' =
         [establishSupport EXCEPT ![lclSeq[v]][lclBranch[v]] = @ \ {v}]
    /\ openElapsed' = [openElapsed EXCEPT ![v] = 0]
    /\ hasOpenTxs' = [hasOpenTxs EXCEPT ![v] = FALSE]
    /\ lastStepBadSeq' = FALSE
    /\ UNCHANGED <<solo, lclBranch, seqWatermark, signedHistory,
                   valTip, valCounts, trieTruncated, ancestorAvailable,
                   lastValidTip, rawTrieCandidate, preferredTip>>

\* Validator v detects a wrong LCL and switches to a different (newSeq, newBranch).
\* Always resets phase to Open, clears round binding, and removes `v` from any
\* prior `establishSupport` slot so stale support cannot count toward future quorum.
SwitchLCL(v, newSeq, newBranch) ==
    /\ newSeq \in 0..(MaxRound - 1)
    /\ newBranch \in Branches
    /\ <<newSeq, newBranch>> # <<lclSeq[v], lclBranch[v]>>
    /\ lclSeq' = [lclSeq EXCEPT ![v] = newSeq]
    /\ lclBranch' = [lclBranch EXCEPT ![v] = newBranch]
    /\ phase' = [phase EXCEPT ![v] = "Open"]
    /\ roundLcl' = [roundLcl EXCEPT ![v] = NoLcl]
    /\ justSwitched' = [justSwitched EXCEPT ![v] = TRUE]
    /\ acceptedWithQuorum' = [acceptedWithQuorum EXCEPT ![v] = FALSE]
    /\ establishSupport' =
         [s \in 0..(MaxRound - 1) |-> [b \in Branches |-> establishSupport[s][b] \ {v}]]
    /\ openElapsed' = [openElapsed EXCEPT ![v] = 0]
    /\ hasOpenTxs' = [hasOpenTxs EXCEPT ![v] = FALSE]
    /\ lastStepBadSeq' = FALSE
    /\ UNCHANGED <<solo, seqWatermark, signedHistory,
                   valTip, valCounts, trieTruncated, ancestorAvailable,
                   lastValidTip, rawTrieCandidate, preferredTip>>

\* Models `ValidationTracker::add` rejecting a validation with a mismatched sequence
\* (`known_ledgers[h].ledger_seq != seq` or `SeqEnforcer` rejection -> `ValStatus::BadSeq`).
\* May fire repeatedly at ANY time without blocking subsequent consensus transitions;
\* must NOT mutate validated tips, validation counts, or preferred tip.
ReceiveMismatchedValidationSeq(v, claimedSeq) ==
    /\ claimedSeq \in 0..MaxRound
    /\ (claimedSeq # valTip[v][1] \/ claimedSeq <= seqWatermark[v])
    /\ lastStepBadSeq' = TRUE
    /\ UNCHANGED <<solo, phase, lclSeq, lclBranch, roundLcl, justSwitched,
                   establishSupport, acceptedWithQuorum, seqWatermark, signedHistory,
                   openElapsed, hasOpenTxs,
                   valTip, valCounts, trieTruncated, ancestorAvailable,
                   lastValidTip, rawTrieCandidate, preferredTip>>

\* Models `LedgerTrie` ancestry span truncation/pruning (`min_seq > 1`) on an active
\* branch `b`: sets `ancestorAvailable[b] = FALSE` so `RawTrieCandidate` genuinely
\* produces `ZeroHashTip`, and applies `ResolvePreferredTip` (`last_valid` / `curr_lcl`
\* fallback) so `preferredTip` never collapses to `ZeroHashTip`.
TruncateTrieSpan(b) ==
    /\ b \in ActiveBranches(valTip)
    /\ ancestorAvailable[b]
    /\ LET nextAvail == [ancestorAvailable EXCEPT ![b] = FALSE]
           raw       == RawTrieCandidate(valTip, nextAvail)
           fallback  == <<0, CHOOSE fb \in Branches : TRUE>>
       IN /\ trieTruncated' = TRUE
          /\ ancestorAvailable' = nextAvail
          /\ rawTrieCandidate' = raw
          /\ preferredTip' = ResolvePreferredTip(raw, lastValidTip, fallback)
    /\ lastStepBadSeq' = FALSE
    /\ UNCHANGED <<solo, phase, lclSeq, lclBranch, roundLcl, justSwitched,
                   establishSupport, acceptedWithQuorum, seqWatermark, signedHistory,
                   openElapsed, hasOpenTxs,
                   valTip, valCounts, lastValidTip>>

Next ==
    \/ \E v \in Honest : SubmitOpenTx(v)
    \/ \E v \in Honest : TickOpenTimer(v)
    \/ \E v \in Honest : EnterEstablish(v)
    \/ \E v \in Honest : AcceptRound(v)
    \/ \E v \in Honest : StartNextRound(v)
    \/ \E v \in Honest, s \in 0..(MaxRound - 1), b \in Branches : SwitchLCL(v, s, b)
    \/ \E b \in Branches : TruncateTrieSpan(b)
    \/ \E v \in Honest, s \in 0..MaxRound : ReceiveMismatchedValidationSeq(v, s)

Spec == Init /\ [][Next]_vars

\* SAFETY INVARIANT 1: An honest validator never signs two validations at the same
\* or lower sequence across consecutive rounds or branch switches (monotonic SeqEnforcer).
NoDoubleSignAcrossRounds ==
    \A v \in Honest :
        /\ \A i, j \in 1..Len(signedHistory[v]) :
             i < j => signedHistory[v][i] < signedHistory[v][j]
        /\ (Len(signedHistory[v]) = 0 => seqWatermark[v] = 0)
        /\ (Len(signedHistory[v]) > 0 =>
              seqWatermark[v] = signedHistory[v][Len(signedHistory[v])])

\* SAFETY INVARIANT 2: Entering Accepted requires either solo mode or >= Quorum
\* active validators on the same (lclSeq, lclBranch), and `establishSupport` NEVER
\* retains stale support from validators that switched LCL or started a new round.
AcceptedRequiresQuorumOrSolo ==
    /\ \A v \in Honest :
         phase[v] = "Accepted" => (lclSeq[v] < MaxRound /\ acceptedWithQuorum[v])
    /\ \A s \in 0..(MaxRound - 1), b \in Branches :
         \A v \in establishSupport[s][b] :
           phase[v] \in {"Establish", "Accepted"} /\ lclSeq[v] = s /\ lclBranch[v] = b

\* SAFETY INVARIANT 3: Switching LCL always resets the validator to Open and never
\* leaves a stale Establish or Accepted state bound to the old ledger.
SwitchLCLResetsToOpen ==
    \A v \in Honest :
        /\ (justSwitched[v] => phase[v] = "Open" /\ roundLcl[v] = NoLcl)
        /\ (phase[v] \in {"Establish", "Accepted"} =>
              roundLcl[v] = <<lclSeq[v], lclBranch[v]>>)

\* SAFETY INVARIANT 4: Validator-local `PhaseOpen` / `should_close_ledger` parity with `rippled`.
PhaseOpenCloseParity ==
    \A v \in Honest :
        phase[v] = "Open" =>
            /\ (~PeerDrivenClose(v) /\ ~hasOpenTxs[v] /\ openElapsed[v] < IdleClose =>
                  ~ShouldCloseLedger(v))
            /\ (~PeerDrivenClose(v) /\ hasOpenTxs[v] /\ openElapsed[v] < MinClose =>
                  ~ShouldCloseLedger(v))
            /\ (ProposersClosed(v) + GetNodesAfter(v) <= (PrevProposers \div 2)
                /\ PriorLedgerValidations(v) > (PrevProposers \div 2)
                /\ openElapsed[v] < MinClose =>
                  ~ShouldCloseLedger(v))

\* SAFETY INVARIANT 5: Incrementally maintained `valCounts` always matches the
\* independent `ExpectedValCounts(valTip)` oracle.
ValidationCountsConsistent ==
    valCounts = ExpectedValCounts(valTip)

\* SAFETY INVARIANT 6: Even when `RawTrieCandidate` produces `ZeroHashTip` due to a
\* truncated span with missing ancestor (`~ancestorAvailable[b]`), the `last_valid` /
\* `curr_lcl` fallback prevents `preferredTip` from collapsing to `ZeroHashTip`.
TruncatedTrieSpanNonZeroPreferred ==
    /\ preferredTip # ZeroHashTip
    /\ preferredTip \in LclPairs
    /\ (ActiveBranches(valTip) # {} => preferredTip[2] \in Branches)

\* SAFETY ACTION PROPERTY 7: Rejecting a `BadSeq` validation never mutates validated tips,
\* validation counts, preferred tip, or SeqEnforcer/consensus state.
BadSeqNeverMutatesValidatedState ==
    [][ lastStepBadSeq' =>
          UNCHANGED <<valTip, valCounts, preferredTip, seqWatermark, signedHistory,
                      establishSupport, phase, lclSeq, lclBranch>> ]_vars

\* SAFETY ACTION PROPERTY 8: Every `Open -> Establish` transition strictly obeys
\* `ShouldCloseLedger(v)` (`PhaseOpen` / `should_close_ledger` parity).
OpenToEstablishRequiresShouldClose ==
    [][ \A v \in Honest :
          (phase[v] = "Open" /\ phase'[v] = "Establish") => ShouldCloseLedger(v) ]_vars

\* SAFETY ACTION PROPERTY 9: Every `Establish -> Accepted` transition requires either
\* solo mode or >= Quorum active (non-stale) validators in `establishSupport`.
AcceptRoundRequiresActiveQuorum ==
    [][ \A v \in Honest :
          (phase[v] # "Accepted" /\ phase'[v] = "Accepted") =>
              (solo \/ Cardinality(establishSupport[lclSeq[v]][lclBranch[v]]) >= Quorum) ]_vars

=============================================================================
