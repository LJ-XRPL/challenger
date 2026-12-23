--------------------------- MODULE BonnevilleCrash ---------------------------
(*
 * Formal TLA+ crash-consistency, same-sequence replacement, atomic compaction
 * prepare, clean close, and checkpoint acyclicity model of Challenger
 * Bonneville flat-state storage
 * (`xrpl-bonneville/src/journal.rs`, `recover.rs`, `checkpoint.rs`,
 *  `compact.rs`, `store.rs`).
 *
 * Models:
 *   1. Write-ahead ledger commit sequence:
 *      WriteObjectLog -> BeginJournalWrite -> FinishJournalWrite -> FsyncJournal.
 *      Persisted durable entries are appended to an explicit bounded `journal`
 *      sequence of `[seq, commitEpoch, root, header, epoch]` records.
 *   2. Same-sequence `ReplaceLatestLedger` (fork recovery):
 *      Replaces the latest committed ledger at `committedSeq` with a new
 *      `(root, canonicalHeader)` — including identical `(seq, root)` with a
 *      DIFFERENT canonical header (empty-change replacement) — bumping
 *      `commitEpoch` monotonically and appending the replacement record to
 *      the persisted `journal`.
 *   3. Multi-substep compaction prepare & commit (`BeginCompactionStaging` ->
 *      `PrepareCompactionFail` / `PublishCompactedLogAndRemapArena` ->
 *      `WriteCompactTmp` -> `FinalizeCompactionCommit`):
 *      - Fallible staging I/O (`journal.read_all()`, `self.sync()`, segment
 *        staging) runs in `StagingIO` BEFORE mutating `self.log` or
 *        `self.arena`; `PrepareCompactionFail` (or a crash during `StagingIO`)
 *        cleans up `stagedOutputExists` and leaves the live log, arena
 *        pointers, and `compactionInFlight` untouched.
 *      - On success, `PublishCompactedLogAndRemapArena` atomically attaches
 *        compacted segments and remaps arena pointers, snapshots the CoW
 *        arena parent-edge map at `(compactionGen, epoch, commitEpoch)`, and
 *        sets `compactionInFlight = TRUE`.
 *      - Phase 2 (`WriteCompactTmp`) writes `checkpoint.tmp` off-lock;
 *        Phase 3 (`FinalizeCompactionCommit`) atomically renames if
 *        `pendingGen = compactionGen`.
 *   4. Foreground state checkpoint (`BeginStateCheckpoint` ->
 *      `FinishStateCheckpoint`) and clean shutdown (`CloseStore`):
 *      - `CloseStore` checks `checkpoint_epoch != Some(commit_epoch)` (not
 *        merely `(seq, root)`), ensuring a same-`(seq, root)` replacement
 *        header is never dropped on clean close.
 *   5. Foreground `reseed_bulk_load` (`ReseedBulkLoad`) concurrent with
 *      off-lock compaction Phase 2.
 *   6. Crash & recovery (`CrashAndRecover`) at ANY point, including during
 *      `StagingIO`, `Prepared`, `TmpWritten`, or `WritingTmp`:
 *      - Derives recovered state by scanning the persisted `journal` sequence
 *        from `checkpoint.bin`'s `ckptBinCommitEpoch` (choosing the latest
 *        matching record, including same-`(seq, root)` replacements), and
 *        verifies recovery against an independent `ghostCommitted` oracle.
 *      - Derives CoW arena acyclicity and bounded trie depth from actual
 *        graph reachability over the explicit `arenaParent` parent-edge map.
 *
 * Safety Properties Verified by TLC:
 *   - TypeOK
 *   - DurableMatchesCommitted
 *   - NoTornCommit
 *   - CheckpointIntegrity
 *   - CompactionGuardMutualExclusion
 *   - StaleCompactionNeverOverwritesCheckpoint
 *   - AtomicCompactionPrepare
 *   - NoLostReplacementHeader
 *   - CrashRecoveryPreservesCanonicalHeader
 *   - CheckpointAcyclicity
 *)
EXTENDS Naturals, Sequences

CONSTANTS
    MaxSeq,          \* Maximum ledger sequence per epoch (e.g., 2)
    MaxEpoch,        \* Maximum reseed_bulk_load epochs (e.g., 1)
    MaxGen,          \* Maximum compaction_gen counter (e.g., 2)
    MaxCommitEpoch,  \* Maximum monotonic commit_epoch per epoch (e.g., 3)
    MaxRoot,         \* Number of distinct abstract state roots (e.g., 2)
    MaxHeader,       \* Number of distinct canonical headers (e.g., 2)
    MaxTreeDepth     \* Number of explicit CoW arena nodes / max depth (e.g., 3)

ASSUME
    /\ MaxSeq \in Nat /\ MaxSeq >= 2
    /\ MaxEpoch \in Nat /\ MaxEpoch >= 1
    /\ MaxGen \in Nat /\ MaxGen >= MaxEpoch + 1
    /\ MaxCommitEpoch \in Nat /\ MaxCommitEpoch >= MaxSeq
    /\ MaxRoot \in Nat /\ MaxRoot >= 2
    /\ MaxHeader \in Nat /\ MaxHeader >= 2
    /\ MaxTreeDepth \in Nat /\ MaxTreeDepth >= 3 /\ MaxTreeDepth <= 64

CompactPhases == {"Idle", "StagingIO", "Prepared", "TmpWritten"}
StateCkptPhases == {"Idle", "WritingTmp"}
ArenaNodes == 1..MaxTreeDepth
EmptyArenaParent == [n \in ArenaNodes |-> 0]

JournalRecord ==
    [seq : 1..MaxSeq,
     commitEpoch : 1..MaxCommitEpoch,
     root : 1..MaxRoot,
     header : 1..MaxHeader,
     epoch : 0..MaxEpoch]

GhostRecord ==
    [seq : 0..MaxSeq,
     commitEpoch : 0..MaxCommitEpoch,
     root : 0..MaxRoot,
     header : 0..MaxHeader,
     epoch : 0..MaxEpoch]

\* Explicit parent-edge graph reachability helpers for CoW arena acyclicity & depth.
RECURSIVE WalkParent(_, _, _)
WalkParent(parent, node, steps) ==
    IF steps = 0 \/ node = 0 THEN node
    ELSE WalkParent(parent, parent[node], steps - 1)

NodeAcyclic(parent, n) ==
    WalkParent(parent, n, MaxTreeDepth) = 0

ArenaIsAcyclic(parent) ==
    \A n \in ArenaNodes : NodeAcyclic(parent, n)

RECURSIVE NodeDepth(_, _, _)
NodeDepth(parent, node, fuel) ==
    IF node = 0 \/ fuel = 0 THEN 0
    ELSE 1 + NodeDepth(parent, parent[node], fuel - 1)

MaxInSet(S) ==
    CHOOSE m \in S : \A x \in S : m >= x

ArenaDepth(parent, count) ==
    IF count = 0 THEN 0
    ELSE MaxInSet({ NodeDepth(parent, n, MaxTreeDepth) : n \in 1..count })

\* Explicit journal scan / replay from checkpoint base (choosing the latest
\* matching persisted record in `j` for `ep` with `commitEpoch > baseCe`).
MatchingJournalIndices(j, ep, minCe) ==
    { i \in 1..Len(j) : j[i].epoch = ep /\ j[i].commitEpoch > minCe }

ReplayFromCheckpoint(j, ep, hasValidCkpt, cSeq, cCe, cRoot, cHeader) ==
    LET baseSeq    == IF hasValidCkpt THEN cSeq    ELSE 0
        baseCe     == IF hasValidCkpt THEN cCe     ELSE 0
        baseRoot   == IF hasValidCkpt THEN cRoot   ELSE 0
        baseHeader == IF hasValidCkpt THEN cHeader ELSE 0
        idxs       == MatchingJournalIndices(j, ep, baseCe)
    IN IF idxs = {}
       THEN [seq |-> baseSeq,
             commitEpoch |-> baseCe,
             root |-> baseRoot,
             header |-> baseHeader]
       ELSE LET lastIdx == MaxInSet(idxs)
                rec     == j[lastIdx]
            IN [seq |-> rec.seq,
                commitEpoch |-> rec.commitEpoch,
                root |-> rec.root,
                header |-> rec.header]

VARIABLES
    committedSeq,          \* Highest durably committed ledger sequence in current epoch
    logWrittenSeq,         \* Highest sequence whose object records are in the object log
    journalLen,            \* Number of seq entries appended to journal.log (may be un-fsynced)
    fsyncedLen,            \* Number of durably fsynced seq entries in journal.log
    tornTail,              \* TRUE if a crash occurred mid-entry write (invalid CRC tail)
    journal,               \* Explicit bounded persisted journal sequence of JournalRecord
    ghostCommitted,        \* Independent ghost committed-history oracle
    recoveredSeq,          \* Last recovered sequence after a crash (0 if not yet crashed)
    hasRecovered,          \* TRUE immediately after CrashAndRecover until next durable mutation
    epoch,                 \* Current reseed_bulk_load epoch
    commitEpoch,           \* Monotonic FlatState.commit_epoch (bumped on commit & replace_latest)
    currentRoot,           \* Current tip state root hash (0 if committedSeq = 0)
    currentHeader,         \* Current tip canonical header (0 if committedSeq = 0)
    recoveredCommitEpoch,  \* Recovered commit_epoch after CrashAndRecover
    recoveredRoot,         \* Recovered root hash after CrashAndRecover
    recoveredHeader,       \* Recovered canonical header after CrashAndRecover
    closedCleanly,         \* TRUE after CloseStore until next mutation/crash
    liveLogVersion,        \* Live log segment attachment version (unchanged on failed prepare)
    arenaPointersVersion,  \* Live arena leaf-pointer version (must match liveLogVersion)
    arenaParent,           \* [ArenaNodes -> 0..MaxTreeDepth] explicit CoW parent-edge map
    arenaNext,             \* 0..MaxTreeDepth number of allocated nodes in live arena
    compactionGen,         \* Monotonic FlatState.compaction_gen
    compactionInFlight,    \* AtomicBool FlatState.compaction_commit_in_flight
    compactPhase,          \* Phase of compaction prepare & off-lock commit
    stagedOutputExists,    \* TRUE while staging compaction output files exist on disk
    pendingGen,            \* Generation captured in PendingCompactionCommit
    pendingEpoch,          \* Epoch captured in PendingCompactionCommit
    pendingSeq,            \* Ledger seq captured in PendingCompactionCommit
    pendingCommitEpoch,    \* commit_epoch captured in PendingCompactionCommit
    pendingRoot,           \* Root hash captured in PendingCompactionCommit
    pendingHeader,         \* Canonical header captured in PendingCompactionCommit
    pendingArenaParent,    \* Snapshot of arenaParent captured in PendingCompactionCommit
    pendingArenaNext,      \* Snapshot of arenaNext captured in PendingCompactionCommit
    compactTmpValid,       \* TRUE iff checkpoint.tmp holds complete compaction bytes
    compactTmpEpoch,       \* Epoch whose data was written into checkpoint.tmp
    stateCkptPhase,        \* Phase of foreground checkpoint_with()
    stateCkptGen,          \* compactionGen used for checkpoint.state.<gen>.tmp
    stateCkptEpoch,        \* Epoch captured by checkpoint_with()
    stateCkptSeq,          \* Ledger seq captured by checkpoint_with()
    stateCkptCommitEpoch,  \* commit_epoch captured by checkpoint_with()
    stateCkptRoot,         \* Root hash captured by checkpoint_with()
    stateCkptHeader,       \* Canonical header captured by checkpoint_with()
    stateCkptArenaParent,  \* Snapshot of arenaParent captured by checkpoint_with()
    stateCkptArenaNext,    \* Snapshot of arenaNext captured by checkpoint_with()
    stateTmpActive,        \* TRUE iff checkpoint.state.<stateCkptGen>.tmp is on disk
    ckptBinExists,         \* TRUE iff checkpoint.bin exists on disk
    ckptBinEpoch,          \* Epoch of current checkpoint.bin
    ckptBinSeq,            \* Ledger seq of current checkpoint.bin
    ckptBinCommitEpoch,    \* commit_epoch of current checkpoint.bin
    ckptBinRoot,           \* Root hash of current checkpoint.bin
    ckptBinHeader,         \* Canonical header of current checkpoint.bin
    ckptBinIntact,         \* TRUE iff checkpoint.bin is uncorrupted
    ckptBinArenaParent,    \* Persisted arenaParent in checkpoint.bin
    ckptBinArenaNext       \* Persisted arenaNext in checkpoint.bin

vars == <<
    committedSeq, logWrittenSeq, journalLen, fsyncedLen, tornTail, journal,
    ghostCommitted, recoveredSeq, hasRecovered, epoch, commitEpoch,
    currentRoot, currentHeader, recoveredCommitEpoch, recoveredRoot,
    recoveredHeader, closedCleanly, liveLogVersion, arenaPointersVersion,
    arenaParent, arenaNext, compactionGen, compactionInFlight, compactPhase,
    stagedOutputExists, pendingGen, pendingEpoch, pendingSeq,
    pendingCommitEpoch, pendingRoot, pendingHeader, pendingArenaParent,
    pendingArenaNext, compactTmpValid, compactTmpEpoch, stateCkptPhase,
    stateCkptGen, stateCkptEpoch, stateCkptSeq, stateCkptCommitEpoch,
    stateCkptRoot, stateCkptHeader, stateCkptArenaParent, stateCkptArenaNext,
    stateTmpActive, ckptBinExists, ckptBinEpoch, ckptBinSeq,
    ckptBinCommitEpoch, ckptBinRoot, ckptBinHeader, ckptBinIntact,
    ckptBinArenaParent, ckptBinArenaNext
>>

TypeOK ==
    /\ committedSeq \in 0..MaxSeq
    /\ logWrittenSeq \in 0..MaxSeq
    /\ journalLen \in 0..MaxSeq
    /\ fsyncedLen \in 0..MaxSeq
    /\ tornTail \in BOOLEAN
    /\ journal \in Seq(JournalRecord)
    /\ Len(journal) <= MaxCommitEpoch
    /\ ghostCommitted \in GhostRecord
    /\ recoveredSeq \in 0..MaxSeq
    /\ hasRecovered \in BOOLEAN
    /\ epoch \in 0..MaxEpoch
    /\ commitEpoch \in 0..MaxCommitEpoch
    /\ currentRoot \in 0..MaxRoot
    /\ currentHeader \in 0..MaxHeader
    /\ recoveredCommitEpoch \in 0..MaxCommitEpoch
    /\ recoveredRoot \in 0..MaxRoot
    /\ recoveredHeader \in 0..MaxHeader
    /\ closedCleanly \in BOOLEAN
    /\ liveLogVersion \in 0..MaxGen
    /\ arenaPointersVersion \in 0..MaxGen
    /\ arenaParent \in [ArenaNodes -> 0..MaxTreeDepth]
    /\ arenaNext \in 0..MaxTreeDepth
    /\ compactionGen \in 0..MaxGen
    /\ compactionInFlight \in BOOLEAN
    /\ compactPhase \in CompactPhases
    /\ stagedOutputExists \in BOOLEAN
    /\ pendingGen \in 0..MaxGen
    /\ pendingEpoch \in 0..MaxEpoch
    /\ pendingSeq \in 0..MaxSeq
    /\ pendingCommitEpoch \in 0..MaxCommitEpoch
    /\ pendingRoot \in 0..MaxRoot
    /\ pendingHeader \in 0..MaxHeader
    /\ pendingArenaParent \in [ArenaNodes -> 0..MaxTreeDepth]
    /\ pendingArenaNext \in 0..MaxTreeDepth
    /\ compactTmpValid \in BOOLEAN
    /\ compactTmpEpoch \in 0..MaxEpoch
    /\ stateCkptPhase \in StateCkptPhases
    /\ stateCkptGen \in 0..MaxGen
    /\ stateCkptEpoch \in 0..MaxEpoch
    /\ stateCkptSeq \in 0..MaxSeq
    /\ stateCkptCommitEpoch \in 0..MaxCommitEpoch
    /\ stateCkptRoot \in 0..MaxRoot
    /\ stateCkptHeader \in 0..MaxHeader
    /\ stateCkptArenaParent \in [ArenaNodes -> 0..MaxTreeDepth]
    /\ stateCkptArenaNext \in 0..MaxTreeDepth
    /\ stateTmpActive \in BOOLEAN
    /\ ckptBinExists \in BOOLEAN
    /\ ckptBinEpoch \in 0..MaxEpoch
    /\ ckptBinSeq \in 0..MaxSeq
    /\ ckptBinCommitEpoch \in 0..MaxCommitEpoch
    /\ ckptBinRoot \in 0..MaxRoot
    /\ ckptBinHeader \in 0..MaxHeader
    /\ ckptBinIntact \in BOOLEAN
    /\ ckptBinArenaParent \in [ArenaNodes -> 0..MaxTreeDepth]
    /\ ckptBinArenaNext \in 0..MaxTreeDepth

Init ==
    /\ committedSeq = 0
    /\ logWrittenSeq = 0
    /\ journalLen = 0
    /\ fsyncedLen = 0
    /\ tornTail = FALSE
    /\ journal = <<>>
    /\ ghostCommitted = [seq |-> 0, commitEpoch |-> 0, root |-> 0, header |-> 0, epoch |-> 0]
    /\ recoveredSeq = 0
    /\ hasRecovered = FALSE
    /\ epoch = 0
    /\ commitEpoch = 0
    /\ currentRoot = 0
    /\ currentHeader = 0
    /\ recoveredCommitEpoch = 0
    /\ recoveredRoot = 0
    /\ recoveredHeader = 0
    /\ closedCleanly = FALSE
    /\ liveLogVersion = 0
    /\ arenaPointersVersion = 0
    /\ arenaParent = EmptyArenaParent
    /\ arenaNext = 0
    /\ compactionGen = 0
    /\ compactionInFlight = FALSE
    /\ compactPhase = "Idle"
    /\ stagedOutputExists = FALSE
    /\ pendingGen = 0
    /\ pendingEpoch = 0
    /\ pendingSeq = 0
    /\ pendingCommitEpoch = 0
    /\ pendingRoot = 0
    /\ pendingHeader = 0
    /\ pendingArenaParent = EmptyArenaParent
    /\ pendingArenaNext = 0
    /\ compactTmpValid = FALSE
    /\ compactTmpEpoch = 0
    /\ stateCkptPhase = "Idle"
    /\ stateCkptGen = 0
    /\ stateCkptEpoch = 0
    /\ stateCkptSeq = 0
    /\ stateCkptCommitEpoch = 0
    /\ stateCkptRoot = 0
    /\ stateCkptHeader = 0
    /\ stateCkptArenaParent = EmptyArenaParent
    /\ stateCkptArenaNext = 0
    /\ stateTmpActive = FALSE
    /\ ckptBinExists = FALSE
    /\ ckptBinEpoch = 0
    /\ ckptBinSeq = 0
    /\ ckptBinCommitEpoch = 0
    /\ ckptBinRoot = 0
    /\ ckptBinHeader = 0
    /\ ckptBinIntact = TRUE
    /\ ckptBinArenaParent = EmptyArenaParent
    /\ ckptBinArenaNext = 0

\* Step 1: Write object records for next ledger into append-only object log.
WriteObjectLog ==
    /\ logWrittenSeq = committedSeq
    /\ logWrittenSeq < MaxSeq
    /\ commitEpoch < MaxCommitEpoch
    /\ ~tornTail
    /\ stateCkptPhase = "Idle"
    /\ logWrittenSeq' = logWrittenSeq + 1
    /\ closedCleanly' = FALSE
    /\ UNCHANGED <<
           committedSeq, journalLen, fsyncedLen, tornTail, journal, ghostCommitted,
           recoveredSeq, hasRecovered, epoch, commitEpoch, currentRoot, currentHeader,
           recoveredCommitEpoch, recoveredRoot, recoveredHeader,
           liveLogVersion, arenaPointersVersion, arenaParent, arenaNext,
           compactionGen, compactionInFlight, compactPhase, stagedOutputExists,
           pendingGen, pendingEpoch, pendingSeq, pendingCommitEpoch, pendingRoot,
           pendingHeader, pendingArenaParent, pendingArenaNext, compactTmpValid,
           compactTmpEpoch, stateCkptPhase, stateCkptGen, stateCkptEpoch,
           stateCkptSeq, stateCkptCommitEpoch, stateCkptRoot, stateCkptHeader,
           stateCkptArenaParent, stateCkptArenaNext, stateTmpActive,
           ckptBinExists, ckptBinEpoch, ckptBinSeq, ckptBinCommitEpoch,
           ckptBinRoot, ckptBinHeader, ckptBinIntact, ckptBinArenaParent,
           ckptBinArenaNext
       >>

\* Step 2a: Begin writing journal entry (torn tail before full write + CRC).
BeginJournalWrite ==
    /\ logWrittenSeq = committedSeq + 1
    /\ journalLen = committedSeq
    /\ ~tornTail
    /\ stateCkptPhase = "Idle"
    /\ tornTail' = TRUE
    /\ closedCleanly' = FALSE
    /\ UNCHANGED <<
           committedSeq, logWrittenSeq, journalLen, fsyncedLen, journal, ghostCommitted,
           recoveredSeq, hasRecovered, epoch, commitEpoch, currentRoot, currentHeader,
           recoveredCommitEpoch, recoveredRoot, recoveredHeader,
           liveLogVersion, arenaPointersVersion, arenaParent, arenaNext,
           compactionGen, compactionInFlight, compactPhase, stagedOutputExists,
           pendingGen, pendingEpoch, pendingSeq, pendingCommitEpoch, pendingRoot,
           pendingHeader, pendingArenaParent, pendingArenaNext, compactTmpValid,
           compactTmpEpoch, stateCkptPhase, stateCkptGen, stateCkptEpoch,
           stateCkptSeq, stateCkptCommitEpoch, stateCkptRoot, stateCkptHeader,
           stateCkptArenaParent, stateCkptArenaNext, stateTmpActive,
           ckptBinExists, ckptBinEpoch, ckptBinSeq, ckptBinCommitEpoch,
           ckptBinRoot, ckptBinHeader, ckptBinIntact, ckptBinArenaParent,
           ckptBinArenaNext
       >>

\* Step 2b: Complete writing journal entry with valid CRC (still in OS page cache).
FinishJournalWrite ==
    /\ tornTail
    /\ journalLen = committedSeq
    /\ logWrittenSeq = committedSeq + 1
    /\ stateCkptPhase = "Idle"
    /\ tornTail' = FALSE
    /\ journalLen' = journalLen + 1
    /\ closedCleanly' = FALSE
    /\ UNCHANGED <<
           committedSeq, logWrittenSeq, fsyncedLen, journal, ghostCommitted,
           recoveredSeq, hasRecovered, epoch, commitEpoch, currentRoot, currentHeader,
           recoveredCommitEpoch, recoveredRoot, recoveredHeader,
           liveLogVersion, arenaPointersVersion, arenaParent, arenaNext,
           compactionGen, compactionInFlight, compactPhase, stagedOutputExists,
           pendingGen, pendingEpoch, pendingSeq, pendingCommitEpoch, pendingRoot,
           pendingHeader, pendingArenaParent, pendingArenaNext, compactTmpValid,
           compactTmpEpoch, stateCkptPhase, stateCkptGen, stateCkptEpoch,
           stateCkptSeq, stateCkptCommitEpoch, stateCkptRoot, stateCkptHeader,
           stateCkptArenaParent, stateCkptArenaNext, stateTmpActive,
           ckptBinExists, ckptBinEpoch, ckptBinSeq, ckptBinCommitEpoch,
           ckptBinRoot, ckptBinHeader, ckptBinIntact, ckptBinArenaParent,
           ckptBinArenaNext
       >>

\* Step 3: Fsync journal.log — ledger commit is now durable.
\* Appends the durable record to `journal`, updates independent `ghostCommitted`,
\* and allocates a new CoW arena node pointing to a strictly older parent (or 0 for root).
FsyncJournal(newRoot, newHeader) ==
    /\ newRoot \in 1..MaxRoot
    /\ newHeader \in 1..MaxHeader
    /\ journalLen = committedSeq + 1
    /\ fsyncedLen = committedSeq
    /\ commitEpoch < MaxCommitEpoch
    /\ ~tornTail
    /\ stateCkptPhase = "Idle"
    /\ LET nextSeq == journalLen
           nextCe  == commitEpoch + 1
           rec     == [seq |-> nextSeq, commitEpoch |-> nextCe,
                       root |-> newRoot, header |-> newHeader, epoch |-> epoch]
       IN /\ fsyncedLen' = nextSeq
          /\ committedSeq' = nextSeq
          /\ commitEpoch' = nextCe
          /\ currentRoot' = newRoot
          /\ currentHeader' = newHeader
          /\ journal' = Append(journal, rec)
          /\ ghostCommitted' = rec
          /\ IF arenaNext = 0
             THEN /\ arenaNext' = 1
                  /\ arenaParent' = arenaParent
             ELSE IF arenaNext < MaxTreeDepth
             THEN /\ arenaNext' = arenaNext + 1
                  /\ arenaParent' = [arenaParent EXCEPT ![arenaNext + 1] = arenaNext]
             ELSE UNCHANGED <<arenaNext, arenaParent>>
    /\ hasRecovered' = FALSE
    /\ recoveredSeq' = 0
    /\ recoveredCommitEpoch' = 0
    /\ recoveredRoot' = 0
    /\ recoveredHeader' = 0
    /\ closedCleanly' = FALSE
    /\ UNCHANGED <<
           logWrittenSeq, journalLen, tornTail,
           epoch,
           liveLogVersion, arenaPointersVersion,
           compactionGen, compactionInFlight, compactPhase, stagedOutputExists,
           pendingGen, pendingEpoch, pendingSeq, pendingCommitEpoch, pendingRoot,
           pendingHeader, pendingArenaParent, pendingArenaNext, compactTmpValid,
           compactTmpEpoch, stateCkptPhase, stateCkptGen, stateCkptEpoch,
           stateCkptSeq, stateCkptCommitEpoch, stateCkptRoot, stateCkptHeader,
           stateCkptArenaParent, stateCkptArenaNext, stateTmpActive,
           ckptBinExists, ckptBinEpoch, ckptBinSeq, ckptBinCommitEpoch,
           ckptBinRoot, ckptBinHeader, ckptBinIntact, ckptBinArenaParent,
           ckptBinArenaNext
       >>

\* Same-sequence `replace_latest_ledger` (`store.rs:1578`):
\* Replaces the tip at `committedSeq` with `(newRoot, newHeader)`, explicitly allowing:
\*   - identical `(committedSeq, currentRoot)` with a DIFFERENT canonical header
\*     (empty-change header replacement), OR
\*   - a different state root and canonical header.
\* Monotonically bumps `commitEpoch`, appends the replacement record to `journal`,
\* updates `ghostCommitted`, and optionally allocates a CoW arena branch node.
ReplaceLatestLedger(newRoot, newHeader, parentChoice) ==
    /\ committedSeq >= 1
    /\ logWrittenSeq = committedSeq
    /\ journalLen = committedSeq
    /\ commitEpoch < MaxCommitEpoch
    /\ ~tornTail
    /\ stateCkptPhase = "Idle"
    /\ newRoot \in 1..MaxRoot
    /\ newHeader \in 1..MaxHeader
    /\ (newRoot # currentRoot \/ newHeader # currentHeader)
    /\ parentChoice \in (IF arenaNext > 0 THEN 1..arenaNext ELSE {0})
    /\ LET nextCe == commitEpoch + 1
           rec    == [seq |-> committedSeq, commitEpoch |-> nextCe,
                      root |-> newRoot, header |-> newHeader, epoch |-> epoch]
       IN /\ commitEpoch' = nextCe
          /\ currentRoot' = newRoot
          /\ currentHeader' = newHeader
          /\ journal' = Append(journal, rec)
          /\ ghostCommitted' = rec
          /\ IF arenaNext < MaxTreeDepth /\ arenaNext > 0
             THEN /\ arenaNext' = arenaNext + 1
                  /\ arenaParent' = [arenaParent EXCEPT ![arenaNext + 1] = parentChoice]
             ELSE UNCHANGED <<arenaNext, arenaParent>>
    /\ hasRecovered' = FALSE
    /\ recoveredSeq' = 0
    /\ recoveredCommitEpoch' = 0
    /\ recoveredRoot' = 0
    /\ recoveredHeader' = 0
    /\ closedCleanly' = FALSE
    /\ UNCHANGED <<
           committedSeq, logWrittenSeq, journalLen, fsyncedLen, tornTail,
           epoch,
           liveLogVersion, arenaPointersVersion,
           compactionGen, compactionInFlight, compactPhase, stagedOutputExists,
           pendingGen, pendingEpoch, pendingSeq, pendingCommitEpoch, pendingRoot,
           pendingHeader, pendingArenaParent, pendingArenaNext, compactTmpValid,
           compactTmpEpoch, stateCkptPhase, stateCkptGen, stateCkptEpoch,
           stateCkptSeq, stateCkptCommitEpoch, stateCkptRoot, stateCkptHeader,
           stateCkptArenaParent, stateCkptArenaNext, stateTmpActive,
           ckptBinExists, ckptBinEpoch, ckptBinSeq, ckptBinCommitEpoch,
           ckptBinRoot, ckptBinHeader, ckptBinIntact, ckptBinArenaParent,
           ckptBinArenaNext
       >>

\* Foreground state checkpoint step 1 (FlatState::checkpoint_with):
\* Rejected whenever `compactionInFlight` is TRUE; writes `checkpoint.state.<gen>.tmp`.
BeginStateCheckpoint ==
    /\ committedSeq >= 1
    /\ ~compactionInFlight
    /\ stateCkptPhase = "Idle"
    /\ ~tornTail
    /\ stateCkptPhase' = "WritingTmp"
    /\ stateCkptGen' = compactionGen
    /\ stateCkptEpoch' = epoch
    /\ stateCkptSeq' = committedSeq
    /\ stateCkptCommitEpoch' = commitEpoch
    /\ stateCkptRoot' = currentRoot
    /\ stateCkptHeader' = currentHeader
    /\ stateCkptArenaParent' = arenaParent
    /\ stateCkptArenaNext' = arenaNext
    /\ stateTmpActive' = TRUE
    /\ UNCHANGED <<
           committedSeq, logWrittenSeq, journalLen, fsyncedLen, tornTail, journal,
           ghostCommitted, recoveredSeq, hasRecovered, epoch, commitEpoch,
           currentRoot, currentHeader, recoveredCommitEpoch, recoveredRoot,
           recoveredHeader, closedCleanly, liveLogVersion, arenaPointersVersion,
           arenaParent, arenaNext, compactionGen, compactionInFlight, compactPhase,
           stagedOutputExists, pendingGen, pendingEpoch, pendingSeq,
           pendingCommitEpoch, pendingRoot, pendingHeader, pendingArenaParent,
           pendingArenaNext, compactTmpValid, compactTmpEpoch,
           ckptBinExists, ckptBinEpoch, ckptBinSeq, ckptBinCommitEpoch,
           ckptBinRoot, ckptBinHeader, ckptBinIntact, ckptBinArenaParent,
           ckptBinArenaNext
       >>

\* Foreground state checkpoint step 2: atomically renames `checkpoint.state.<gen>.tmp` -> `checkpoint.bin`.
FinishStateCheckpoint ==
    /\ stateCkptPhase = "WritingTmp"
    /\ stateCkptPhase' = "Idle"
    /\ stateTmpActive' = FALSE
    /\ ckptBinExists' = TRUE
    /\ ckptBinEpoch' = stateCkptEpoch
    /\ ckptBinSeq' = stateCkptSeq
    /\ ckptBinCommitEpoch' = stateCkptCommitEpoch
    /\ ckptBinRoot' = stateCkptRoot
    /\ ckptBinHeader' = stateCkptHeader
    /\ ckptBinIntact' = stateTmpActive
    /\ ckptBinArenaParent' = stateCkptArenaParent
    /\ ckptBinArenaNext' = stateCkptArenaNext
    /\ stateCkptGen' = 0
    /\ stateCkptEpoch' = 0
    /\ stateCkptSeq' = 0
    /\ stateCkptCommitEpoch' = 0
    /\ stateCkptRoot' = 0
    /\ stateCkptHeader' = 0
    /\ stateCkptArenaParent' = EmptyArenaParent
    /\ stateCkptArenaNext' = 0
    /\ UNCHANGED <<
           committedSeq, logWrittenSeq, journalLen, fsyncedLen, tornTail, journal,
           ghostCommitted, recoveredSeq, hasRecovered, epoch, commitEpoch,
           currentRoot, currentHeader, recoveredCommitEpoch, recoveredRoot,
           recoveredHeader, closedCleanly, liveLogVersion, arenaPointersVersion,
           arenaParent, arenaNext, compactionGen, compactionInFlight, compactPhase,
           stagedOutputExists, pendingGen, pendingEpoch, pendingSeq,
           pendingCommitEpoch, pendingRoot, pendingHeader, pendingArenaParent,
           pendingArenaNext, compactTmpValid, compactTmpEpoch
       >>

\* Clean shutdown (`FlatState::close` in `checkpoint.rs:755`):
\* Uses `checkpoint_epoch != Some(commit_epoch)` (NOT just `(seq, root)`) so that
\* a same-`(seq, root)` `replace_latest_ledger` header change triggers a fresh
\* checkpoint before closing!
CloseStore ==
    /\ committedSeq >= 1
    /\ logWrittenSeq = committedSeq
    /\ journalLen = committedSeq
    /\ ~tornTail
    /\ ~compactionInFlight
    /\ compactPhase = "Idle"
    /\ stateCkptPhase = "Idle"
    /\ closedCleanly' = TRUE
    /\ IF ~ckptBinExists \/ ckptBinCommitEpoch # commitEpoch
       THEN /\ ckptBinExists' = TRUE
            /\ ckptBinEpoch' = epoch
            /\ ckptBinSeq' = committedSeq
            /\ ckptBinCommitEpoch' = commitEpoch
            /\ ckptBinRoot' = currentRoot
            /\ ckptBinHeader' = currentHeader
            /\ ckptBinIntact' = TRUE
            /\ ckptBinArenaParent' = arenaParent
            /\ ckptBinArenaNext' = arenaNext
       ELSE UNCHANGED <<
                ckptBinExists, ckptBinEpoch, ckptBinSeq, ckptBinCommitEpoch,
                ckptBinRoot, ckptBinHeader, ckptBinIntact, ckptBinArenaParent,
                ckptBinArenaNext
            >>
    /\ UNCHANGED <<
           committedSeq, logWrittenSeq, journalLen, fsyncedLen, tornTail, journal,
           ghostCommitted, recoveredSeq, hasRecovered, epoch, commitEpoch,
           currentRoot, currentHeader, recoveredCommitEpoch, recoveredRoot,
           recoveredHeader, liveLogVersion, arenaPointersVersion, arenaParent,
           arenaNext, compactionGen, compactionInFlight, compactPhase,
           stagedOutputExists, pendingGen, pendingEpoch, pendingSeq,
           pendingCommitEpoch, pendingRoot, pendingHeader, pendingArenaParent,
           pendingArenaNext, compactTmpValid, compactTmpEpoch, stateCkptPhase,
           stateCkptGen, stateCkptEpoch, stateCkptSeq, stateCkptCommitEpoch,
           stateCkptRoot, stateCkptHeader, stateCkptArenaParent,
           stateCkptArenaNext, stateTmpActive
       >>

\* Compaction Phase 1a — Begin fallible staging I/O (`compact.rs:488-509`):
\* Runs `journal.read_all()`, `self.sync()`, and stages compacted output files
\* BEFORE any mutation to `self.log`, `self.arena`, or `compactionInFlight`.
BeginCompactionStaging ==
    /\ committedSeq >= 1
    /\ compactionGen < MaxGen
    /\ liveLogVersion < MaxGen
    /\ compactPhase = "Idle"
    /\ ~compactionInFlight
    /\ stateCkptPhase = "Idle"
    /\ compactPhase' = "StagingIO"
    /\ stagedOutputExists' = TRUE
    /\ UNCHANGED <<
           committedSeq, logWrittenSeq, journalLen, fsyncedLen, tornTail, journal,
           ghostCommitted, recoveredSeq, hasRecovered, epoch, commitEpoch,
           currentRoot, currentHeader, recoveredCommitEpoch, recoveredRoot,
           recoveredHeader, closedCleanly, liveLogVersion, arenaPointersVersion,
           arenaParent, arenaNext, compactionGen, compactionInFlight,
           pendingGen, pendingEpoch, pendingSeq, pendingCommitEpoch, pendingRoot,
           pendingHeader, pendingArenaParent, pendingArenaNext, compactTmpValid,
           compactTmpEpoch, stateCkptPhase, stateCkptGen, stateCkptEpoch,
           stateCkptSeq, stateCkptCommitEpoch, stateCkptRoot, stateCkptHeader,
           stateCkptArenaParent, stateCkptArenaNext, stateTmpActive,
           ckptBinExists, ckptBinEpoch, ckptBinSeq, ckptBinCommitEpoch,
           ckptBinRoot, ckptBinHeader, ckptBinIntact, ckptBinArenaParent,
           ckptBinArenaNext
       >>

\* Compaction Phase 1a — Explicit I/O failure & cleanup path:
\* Removes staged output files and returns to `Idle` without ever mutating
\* `liveLogVersion`, `arenaPointersVersion`, or `compactionInFlight`.
PrepareCompactionFail ==
    /\ compactPhase = "StagingIO"
    /\ stagedOutputExists
    /\ compactPhase' = "Idle"
    /\ stagedOutputExists' = FALSE
    /\ UNCHANGED <<
           committedSeq, logWrittenSeq, journalLen, fsyncedLen, tornTail, journal,
           ghostCommitted, recoveredSeq, hasRecovered, epoch, commitEpoch,
           currentRoot, currentHeader, recoveredCommitEpoch, recoveredRoot,
           recoveredHeader, closedCleanly, liveLogVersion, arenaPointersVersion,
           arenaParent, arenaNext, compactionGen, compactionInFlight,
           pendingGen, pendingEpoch, pendingSeq, pendingCommitEpoch, pendingRoot,
           pendingHeader, pendingArenaParent, pendingArenaNext, compactTmpValid,
           compactTmpEpoch, stateCkptPhase, stateCkptGen, stateCkptEpoch,
           stateCkptSeq, stateCkptCommitEpoch, stateCkptRoot, stateCkptHeader,
           stateCkptArenaParent, stateCkptArenaNext, stateTmpActive,
           ckptBinExists, ckptBinEpoch, ckptBinSeq, ckptBinCommitEpoch,
           ckptBinRoot, ckptBinHeader, ckptBinIntact, ckptBinArenaParent,
           ckptBinArenaNext
       >>

\* Compaction Phase 1b — Publication & pointer remapping (`prepare_compaction_commit`, on-lock):
\* Only after fallible staging I/O succeeds does it attach compacted segments,
\* atomically remap arena leaf pointers (`liveLogVersion` & `arenaPointersVersion`
\* advance together), snapshot `(compactionGen, epoch, commitEpoch, root, header,
\* arenaParent, arenaNext)`, and set `compaction_commit_in_flight = TRUE`.
PublishCompactedLogAndRemapArena ==
    /\ compactPhase = "StagingIO"
    /\ stagedOutputExists
    /\ committedSeq >= 1
    /\ compactionGen < MaxGen
    /\ liveLogVersion < MaxGen
    /\ ~compactionInFlight
    /\ stateCkptPhase = "Idle"
    /\ liveLogVersion' = liveLogVersion + 1
    /\ arenaPointersVersion' = arenaPointersVersion + 1
    /\ compactionInFlight' = TRUE
    /\ compactPhase' = "Prepared"
    /\ stagedOutputExists' = FALSE
    /\ pendingGen' = compactionGen
    /\ pendingEpoch' = epoch
    /\ pendingSeq' = committedSeq
    /\ pendingCommitEpoch' = commitEpoch
    /\ pendingRoot' = currentRoot
    /\ pendingHeader' = currentHeader
    /\ pendingArenaParent' = arenaParent
    /\ pendingArenaNext' = arenaNext
    /\ UNCHANGED <<
           committedSeq, logWrittenSeq, journalLen, fsyncedLen, tornTail, journal,
           ghostCommitted, recoveredSeq, hasRecovered, epoch, commitEpoch,
           currentRoot, currentHeader, recoveredCommitEpoch, recoveredRoot,
           recoveredHeader, closedCleanly, arenaParent, arenaNext, compactionGen,
           compactTmpValid, compactTmpEpoch, stateCkptPhase, stateCkptGen,
           stateCkptEpoch, stateCkptSeq, stateCkptCommitEpoch, stateCkptRoot,
           stateCkptHeader, stateCkptArenaParent, stateCkptArenaNext,
           stateTmpActive, ckptBinExists, ckptBinEpoch, ckptBinSeq,
           ckptBinCommitEpoch, ckptBinRoot, ckptBinHeader, ckptBinIntact,
           ckptBinArenaParent, ckptBinArenaNext
       >>

\* Compaction Phase 2 (`PendingCompactionCommit::write_checkpoint_tmp`, OFF-LOCK):
\* Interleaves concurrently with ReseedBulkLoad, foreground commits, or ReplaceLatestLedger;
\* writes ONLY to `checkpoint.tmp`.
WriteCompactTmp ==
    /\ compactPhase = "Prepared"
    /\ compactPhase' = "TmpWritten"
    /\ compactTmpValid' = TRUE
    /\ compactTmpEpoch' = pendingEpoch
    /\ UNCHANGED <<
           committedSeq, logWrittenSeq, journalLen, fsyncedLen, tornTail, journal,
           ghostCommitted, recoveredSeq, hasRecovered, epoch, commitEpoch,
           currentRoot, currentHeader, recoveredCommitEpoch, recoveredRoot,
           recoveredHeader, closedCleanly, liveLogVersion, arenaPointersVersion,
           arenaParent, arenaNext, compactionGen, compactionInFlight,
           stagedOutputExists, pendingGen, pendingEpoch, pendingSeq,
           pendingCommitEpoch, pendingRoot, pendingHeader, pendingArenaParent,
           pendingArenaNext, stateCkptPhase, stateCkptGen, stateCkptEpoch,
           stateCkptSeq, stateCkptCommitEpoch, stateCkptRoot, stateCkptHeader,
           stateCkptArenaParent, stateCkptArenaNext, stateTmpActive,
           ckptBinExists, ckptBinEpoch, ckptBinSeq, ckptBinCommitEpoch,
           ckptBinRoot, ckptBinHeader, ckptBinIntact, ckptBinArenaParent,
           ckptBinArenaNext
       >>

\* Compaction Phase 3 (`finalize_compaction_commit`, on-lock):
\* If `pendingGen = compactionGen`, atomically installs `checkpoint.tmp -> checkpoint.bin`,
\* sets `checkpoint_epoch = Some(pendingCommitEpoch)`, and bumps `compactionGen`.
\* If stale (`pendingGen # compactionGen`), removes `checkpoint.tmp` WITHOUT touching
\* `checkpoint.bin` and clears `compaction_commit_in_flight`.
FinalizeCompactionCommit ==
    /\ compactPhase = "TmpWritten"
    /\ stateCkptPhase = "Idle"
    /\ compactPhase' = "Idle"
    /\ compactionInFlight' = FALSE
    /\ compactTmpValid' = FALSE
    /\ compactTmpEpoch' = 0
    /\ pendingGen' = 0
    /\ pendingEpoch' = 0
    /\ pendingSeq' = 0
    /\ pendingCommitEpoch' = 0
    /\ pendingRoot' = 0
    /\ pendingHeader' = 0
    /\ pendingArenaParent' = EmptyArenaParent
    /\ pendingArenaNext' = 0
    /\ IF pendingGen = compactionGen
       THEN /\ ckptBinExists' = TRUE
            /\ ckptBinEpoch' = compactTmpEpoch
            /\ ckptBinSeq' = pendingSeq
            /\ ckptBinCommitEpoch' = pendingCommitEpoch
            /\ ckptBinRoot' = pendingRoot
            /\ ckptBinHeader' = pendingHeader
            /\ ckptBinIntact' = compactTmpValid
            /\ ckptBinArenaParent' = pendingArenaParent
            /\ ckptBinArenaNext' = pendingArenaNext
            /\ compactionGen' = compactionGen + 1
       ELSE UNCHANGED <<
                ckptBinExists, ckptBinEpoch, ckptBinSeq, ckptBinCommitEpoch,
                ckptBinRoot, ckptBinHeader, ckptBinIntact, ckptBinArenaParent,
                ckptBinArenaNext, compactionGen
            >>
    /\ UNCHANGED <<
           committedSeq, logWrittenSeq, journalLen, fsyncedLen, tornTail, journal,
           ghostCommitted, recoveredSeq, hasRecovered, epoch, commitEpoch,
           currentRoot, currentHeader, recoveredCommitEpoch, recoveredRoot,
           recoveredHeader, closedCleanly, liveLogVersion, arenaPointersVersion,
           arenaParent, arenaNext, stagedOutputExists,
           stateCkptPhase, stateCkptGen, stateCkptEpoch, stateCkptSeq,
           stateCkptCommitEpoch, stateCkptRoot, stateCkptHeader,
           stateCkptArenaParent, stateCkptArenaNext, stateTmpActive
       >>

\* Early drop/cancellation of PendingCompactionCommit clears compaction_commit_in_flight.
DropPendingCompaction ==
    /\ compactPhase \in {"Prepared", "TmpWritten"}
    /\ compactPhase' = "Idle"
    /\ compactionInFlight' = FALSE
    /\ compactTmpValid' = FALSE
    /\ compactTmpEpoch' = 0
    /\ pendingGen' = 0
    /\ pendingEpoch' = 0
    /\ pendingSeq' = 0
    /\ pendingCommitEpoch' = 0
    /\ pendingRoot' = 0
    /\ pendingHeader' = 0
    /\ pendingArenaParent' = EmptyArenaParent
    /\ pendingArenaNext' = 0
    /\ UNCHANGED <<
           committedSeq, logWrittenSeq, journalLen, fsyncedLen, tornTail, journal,
           ghostCommitted, recoveredSeq, hasRecovered, epoch, commitEpoch,
           currentRoot, currentHeader, recoveredCommitEpoch, recoveredRoot,
           recoveredHeader, closedCleanly, liveLogVersion, arenaPointersVersion,
           arenaParent, arenaNext, compactionGen, stagedOutputExists,
           stateCkptPhase, stateCkptGen, stateCkptEpoch, stateCkptSeq,
           stateCkptCommitEpoch, stateCkptRoot, stateCkptHeader,
           stateCkptArenaParent, stateCkptArenaNext, stateTmpActive,
           ckptBinExists, ckptBinEpoch, ckptBinSeq, ckptBinCommitEpoch,
           ckptBinRoot, ckptBinHeader, ckptBinIntact, ckptBinArenaParent,
           ckptBinArenaNext
       >>

\* Foreground `reseed_bulk_load` (reset_empty + bulk_load, on-lock):
\* May run while an off-lock compaction commit is in flight!
\* Bumps compactionGen, clears old checkpoint.bin, resets persisted `journal` to
\* the fresh epoch's base record, and starts a fresh epoch at committedSeq = 1.
ReseedBulkLoad ==
    /\ epoch < MaxEpoch
    /\ compactionGen < MaxGen
    /\ stateCkptPhase = "Idle"
    /\ LET nextEpoch == epoch + 1
           baseRec   == [seq |-> 1, commitEpoch |-> 1, root |-> 1,
                         header |-> 1, epoch |-> nextEpoch]
       IN /\ epoch' = nextEpoch
          /\ compactionGen' = compactionGen + 1
          /\ committedSeq' = 1
          /\ logWrittenSeq' = 1
          /\ journalLen' = 1
          /\ fsyncedLen' = 1
          /\ tornTail' = FALSE
          /\ journal' = <<baseRec>>
          /\ ghostCommitted' = baseRec
          /\ recoveredSeq' = 0
          /\ hasRecovered' = FALSE
          /\ commitEpoch' = 1
          /\ currentRoot' = 1
          /\ currentHeader' = 1
          /\ recoveredCommitEpoch' = 0
          /\ recoveredRoot' = 0
          /\ recoveredHeader' = 0
          /\ closedCleanly' = FALSE
          /\ arenaParent' = EmptyArenaParent
          /\ arenaNext' = 1
          /\ ckptBinExists' = FALSE
          /\ ckptBinEpoch' = nextEpoch
          /\ ckptBinSeq' = 0
          /\ ckptBinCommitEpoch' = 0
          /\ ckptBinRoot' = 0
          /\ ckptBinHeader' = 0
          /\ ckptBinIntact' = TRUE
          /\ ckptBinArenaParent' = EmptyArenaParent
          /\ ckptBinArenaNext' = 0
          /\ stateTmpActive' = FALSE
    /\ UNCHANGED <<
           liveLogVersion, arenaPointersVersion,
           compactionInFlight, compactPhase, stagedOutputExists,
           pendingGen, pendingEpoch, pendingSeq, pendingCommitEpoch, pendingRoot,
           pendingHeader, pendingArenaParent, pendingArenaNext, compactTmpValid,
           compactTmpEpoch, stateCkptPhase, stateCkptGen, stateCkptEpoch,
           stateCkptSeq, stateCkptCommitEpoch, stateCkptRoot, stateCkptHeader,
           stateCkptArenaParent, stateCkptArenaNext
       >>

\* Crash at ANY step (including during `StagingIO`, `Prepared`, `TmpWritten`,
\* or `WritingTmp`): drops un-fsynced journal tail, torn journal entry, staged
\* compaction output files, and volatile in-flight handles.
\* Recovery loads `checkpoint.bin` (if intact, acyclic per graph traversal, and
\* current epoch) and scans the persisted `journal` sequence for entries with
\* `commitEpoch > ckptBinCommitEpoch`, selecting the latest matching record.
CrashAndRecover ==
    /\ LET validCkpt ==
               /\ ckptBinExists
               /\ ckptBinEpoch = epoch
               /\ ckptBinIntact
               /\ ArenaIsAcyclic(ckptBinArenaParent)
           replayed ==
               ReplayFromCheckpoint(
                   journal, epoch, validCkpt,
                   ckptBinSeq, ckptBinCommitEpoch, ckptBinRoot, ckptBinHeader)
       IN /\ recoveredSeq' = replayed.seq
          /\ recoveredCommitEpoch' = replayed.commitEpoch
          /\ recoveredRoot' = replayed.root
          /\ recoveredHeader' = replayed.header
    /\ hasRecovered' = TRUE
    /\ journalLen' = fsyncedLen
    /\ logWrittenSeq' = fsyncedLen
    /\ tornTail' = FALSE
    /\ closedCleanly' = FALSE
    /\ compactionInFlight' = FALSE
    /\ compactPhase' = "Idle"
    /\ stagedOutputExists' = FALSE
    /\ compactTmpValid' = FALSE
    /\ compactTmpEpoch' = 0
    /\ pendingGen' = 0
    /\ pendingEpoch' = 0
    /\ pendingSeq' = 0
    /\ pendingCommitEpoch' = 0
    /\ pendingRoot' = 0
    /\ pendingHeader' = 0
    /\ pendingArenaParent' = EmptyArenaParent
    /\ pendingArenaNext' = 0
    /\ stateCkptPhase' = "Idle"
    /\ stateTmpActive' = FALSE
    /\ stateCkptGen' = 0
    /\ stateCkptEpoch' = 0
    /\ stateCkptSeq' = 0
    /\ stateCkptCommitEpoch' = 0
    /\ stateCkptRoot' = 0
    /\ stateCkptHeader' = 0
    /\ stateCkptArenaParent' = EmptyArenaParent
    /\ stateCkptArenaNext' = 0
    /\ UNCHANGED <<
           committedSeq, fsyncedLen, journal, ghostCommitted,
           epoch, commitEpoch, currentRoot, currentHeader,
           liveLogVersion, arenaPointersVersion, arenaParent, arenaNext,
           compactionGen,
           ckptBinExists, ckptBinEpoch, ckptBinSeq, ckptBinCommitEpoch,
           ckptBinRoot, ckptBinHeader, ckptBinIntact, ckptBinArenaParent,
           ckptBinArenaNext
       >>

Next ==
    \/ WriteObjectLog
    \/ BeginJournalWrite
    \/ FinishJournalWrite
    \/ \E r \in 1..MaxRoot, h \in 1..MaxHeader : FsyncJournal(r, h)
    \/ \E r \in 1..MaxRoot, h \in 1..MaxHeader, p \in 0..MaxTreeDepth :
          ReplaceLatestLedger(r, h, p)
    \/ BeginStateCheckpoint
    \/ FinishStateCheckpoint
    \/ CloseStore
    \/ BeginCompactionStaging
    \/ PrepareCompactionFail
    \/ PublishCompactedLogAndRemapArena
    \/ WriteCompactTmp
    \/ FinalizeCompactionCommit
    \/ DropPendingCompaction
    \/ ReseedBulkLoad
    \/ CrashAndRecover

Spec == Init /\ [][Next]_vars

\* SAFETY 1: Durable fsynced journal length ALWAYS equals committedSeq.
DurableMatchesCommitted ==
    fsyncedLen = committedSeq

\* SAFETY 2: After any crash & recovery, recoveredSeq never exceeds committedSeq.
NoTornCommit ==
    /\ recoveredSeq <= committedSeq
    /\ journalLen >= fsyncedLen
    /\ logWrittenSeq >= fsyncedLen

\* SAFETY 3: Whenever checkpoint.bin exists, it is uncorrupted, belongs to the
\* current reseed epoch (never overwritten by stale off-lock compaction), and
\* never describes an uncommitted ledger or future commitEpoch.
CheckpointIntegrity ==
    ckptBinExists =>
        /\ ckptBinIntact
        /\ ckptBinEpoch = epoch
        /\ ckptBinSeq <= committedSeq
        /\ ckptBinCommitEpoch <= commitEpoch

\* SAFETY 4: `compaction_commit_in_flight` guarantees mutual exclusion between
\* in-flight compaction commit and foreground `checkpoint_with` writes.
CompactionGuardMutualExclusion ==
    /\ (compactPhase \in {"Prepared", "TmpWritten"}) => compactionInFlight
    /\ ~(compactionInFlight /\ stateCkptPhase = "WritingTmp")

\* SAFETY 5: A stale off-lock compaction from a prior epoch always fails the
\* generation check and never contaminates `checkpoint.bin`.
StaleCompactionNeverOverwritesCheckpoint ==
    ((compactPhase \in {"Prepared", "TmpWritten"}) /\ pendingEpoch # epoch) =>
        pendingGen < compactionGen

\* SAFETY 6: Compaction preparation is atomic with respect to fallible staging I/O:
\* live log segments and arena leaf pointers never diverge, staging I/O never
\* leaks `compactionInFlight`, and `stagedOutputExists` is cleaned up when `Idle`.
AtomicCompactionPrepare ==
    /\ liveLogVersion = arenaPointersVersion
    /\ (compactPhase \in {"Idle", "StagingIO"}) => ~compactionInFlight
    /\ (compactPhase = "Idle") => ~stagedOutputExists

\* SAFETY 7: Clean shutdown (`CloseStore`) and up-to-date checkpoints NEVER lose a
\* same-`(seq, root)` replacement canonical header because freshness is tracked by
\* monotonic `commitEpoch`.
NoLostReplacementHeader ==
    /\ (closedCleanly =>
            /\ ckptBinExists
            /\ ckptBinEpoch = epoch
            /\ ckptBinCommitEpoch = ghostCommitted.commitEpoch
            /\ ckptBinSeq = ghostCommitted.seq
            /\ ckptBinRoot = ghostCommitted.root
            /\ ckptBinHeader = ghostCommitted.header)
    /\ ((ckptBinExists /\ ckptBinCommitEpoch = ghostCommitted.commitEpoch) =>
            /\ ckptBinSeq = ghostCommitted.seq
            /\ ckptBinRoot = ghostCommitted.root
            /\ ckptBinHeader = ghostCommitted.header)

\* SAFETY 8: Crash recovery at ANY point — derived by actually scanning the
\* persisted `journal` sequence from `checkpoint.bin` — preserves the exact
\* canonical header, root hash, sequence, and commit_epoch recorded by the
\* independent `ghostCommitted` oracle.
CrashRecoveryPreservesCanonicalHeader ==
    /\ LET validCkpt ==
               /\ ckptBinExists
               /\ ckptBinEpoch = epoch
               /\ ckptBinIntact
               /\ ArenaIsAcyclic(ckptBinArenaParent)
           replayed ==
               ReplayFromCheckpoint(
                   journal, epoch, validCkpt,
                   ckptBinSeq, ckptBinCommitEpoch, ckptBinRoot, ckptBinHeader)
       IN /\ replayed.seq = ghostCommitted.seq
          /\ replayed.commitEpoch = ghostCommitted.commitEpoch
          /\ replayed.root = ghostCommitted.root
          /\ replayed.header = ghostCommitted.header
    /\ (hasRecovered =>
            /\ recoveredSeq = ghostCommitted.seq
            /\ recoveredCommitEpoch = ghostCommitted.commitEpoch
            /\ recoveredRoot = ghostCommitted.root
            /\ recoveredHeader = ghostCommitted.header)

\* SAFETY 9: Both the live CoW arena and any persisted `checkpoint.bin` are
\* strictly acyclic with bounded trie depth `<= MaxTreeDepth <= 64`, derived
\* directly from graph reachability over the explicit parent-edge map.
CheckpointAcyclicity ==
    /\ ArenaIsAcyclic(arenaParent)
    /\ ArenaDepth(arenaParent, arenaNext) <= MaxTreeDepth
    /\ (ckptBinExists =>
            /\ ArenaIsAcyclic(ckptBinArenaParent)
            /\ ArenaDepth(ckptBinArenaParent, ckptBinArenaNext) <= MaxTreeDepth)

=============================================================================
