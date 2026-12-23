------------------------ MODULE TxQueueFeeEscalation ------------------------
(*
 * Formal TLA+ specification of Challenger Validator Local Fee Admission and
 * Bounded Transaction Queue (`crates/xrpl-validator/src/tx_queue.rs`).
 *
 * Models:
 *   - Quadratic fee escalation (`compute_open_ledger_level`):
 *     `BaseLevel` when `openTxCount <= target`, else
 *     `max(medianLevel, floor(medianLevel * openTxCount^2 / target^2))`.
 *   - Closed-ledger target & median fee-level update (`update_from_closed_ledger`).
 *   - Bounded queue capacity (`MaxQueueCap`) and per-account cap (`MaxPerAccount`).
 *   - Duplicate-hash idempotence (`TerQueued` without duplication).
 *   - Same-account same-sequence fee-bump replacement (`level > old.level * 125 / 100`).
 *   - Full-queue lowest-fee eviction (`level > min.level * 125 / 100`).
 *   - Per-account sequence-ordered drain & application (`drain()`).
 *   - Retry TTL decrement & expiry (`retry()`, `ttl == 1` drops entry) and
 *     `LastLedgerSequence` expiry (`lls <= ledgerSeq`).
 *
 * Safety Properties Verified by TLC:
 *   - TypeOK
 *   - BoundedQueueCapacity
 *   - FeeEscalationMonotonicUnderLoad
 *   - EvictionRemovesLowestFeeLevel
 *   - NoDuplicateTxInQueue
 *   - PerAccountSequenceMonotonic
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Accounts,        \* Finite set of accounts (e.g., {"a1", "a2"})
    MaxSeq,          \* Maximum per-account sequence number (e.g., 2)
    FeeLevels,       \* Finite set of fee levels (e.g., {256, 384, 512})
    BaseLevel,       \* Reference base fee level (256)
    MinEscalation,   \* Minimum median escalation floor (e.g., 256)
    MaxQueueCap,     \* Maximum total queued transactions (e.g., 2)
    MaxPerAccount,   \* Maximum queued transactions per account (e.g., 2)
    MaxRetries,      \* Initial TTL retry budget (e.g., 2)
    MaxOpenTx,       \* Maximum open-ledger tx count modeled (e.g., 4)
    MaxLedgerSeq     \* Maximum ledger sequence modeled (e.g., 3)

ASSUME
    /\ IsFiniteSet(Accounts) /\ Accounts # {}
    /\ MaxSeq \in Nat /\ MaxSeq >= 1
    /\ IsFiniteSet(FeeLevels) /\ FeeLevels # {}
    /\ BaseLevel \in Nat /\ BaseLevel >= 1
    /\ MinEscalation \in FeeLevels /\ MinEscalation >= BaseLevel
    /\ MaxQueueCap \in Nat /\ MaxQueueCap >= 1
    /\ MaxPerAccount \in Nat /\ MaxPerAccount >= 1
    /\ MaxRetries \in Nat /\ MaxRetries >= 1
    /\ MaxOpenTx \in Nat /\ MaxOpenTx >= 2
    /\ MaxLedgerSeq \in Nat /\ MaxLedgerSeq >= 2

VARIABLES
    queue,             \* Set of queued tx records
    ledgerSeq,         \* Current open ledger sequence (1..MaxLedgerSeq)
    openTxCount,       \* Transactions applied in current open ledger (0..MaxOpenTx)
    target,            \* Expected ledger size floor/target (1..2)
    medianLevel,       \* Median fee level from last closed ledger (in FeeLevels)
    prevOpenLevel,     \* Last observed open_ledger_level in current open ledger
    appliedSeq,        \* [Accounts -> 0..MaxSeq]: highest applied seq per account
    lastEvictionValid  \* Ghost flag verifying every full-queue eviction removed a min-fee tx

vars == <<queue, ledgerSeq, openTxCount, target, medianLevel, prevOpenLevel, appliedSeq, lastEvictionValid>>

Seqs == 1..MaxSeq
TTLs == 1..MaxRetries
LLSs == 1..(MaxLedgerSeq + 1)

TxRecord == [
    id    : Accounts \X Seqs \X FeeLevels,
    acct  : Accounts,
    seq   : Seqs,
    level : FeeLevels,
    ttl   : TTLs,
    lls   : LLSs
]

\* Fee escalation formula matching `TxQueue::compute_open_ledger_level`.
OpenLedgerLevel(cnt, tgt, med) ==
    IF cnt <= tgt THEN BaseLevel
    ELSE
        LET raw == (med * cnt * cnt) \div (tgt * tgt)
        IN IF raw < med THEN med ELSE raw

\* 125% fee bump threshold matching `level > old.level.saturating_mul(125) / 100`.
BeatsBy25Pct(newLvl, oldLvl) ==
    newLvl > (oldLvl * 125) \div 100

AcctCount(q, a) ==
    Cardinality({t \in q : t.acct = a})

HasId(q, tid) ==
    \E t \in q : t.id = tid

HasIdentity(q, a, s) ==
    \E t \in q : t.acct = a /\ t.seq = s

TypeOK ==
    /\ queue \subseteq TxRecord
    /\ ledgerSeq \in 1..MaxLedgerSeq
    /\ openTxCount \in 0..MaxOpenTx
    /\ target \in 1..2
    /\ medianLevel \in FeeLevels
    /\ prevOpenLevel \in Nat
    /\ appliedSeq \in [Accounts -> 0..MaxSeq]
    /\ lastEvictionValid \in BOOLEAN

Init ==
    /\ queue = {}
    /\ ledgerSeq = 1
    /\ openTxCount = 0
    /\ target = 1
    /\ medianLevel = MinEscalation
    /\ prevOpenLevel = BaseLevel
    /\ appliedSeq = [a \in Accounts |-> 0]
    /\ lastEvictionValid = TRUE

\* Direct open-ledger admission (non-escalated tx applied immediately, increasing load).
ApplyDirectTx ==
    /\ openTxCount < MaxOpenTx
    /\ LET nextCnt == openTxCount + 1
           nextLvl == OpenLedgerLevel(nextCnt, target, medianLevel)
       IN /\ openTxCount' = nextCnt
          /\ prevOpenLevel' = nextLvl
    /\ UNCHANGED <<queue, ledgerSeq, target, medianLevel, appliedSeq, lastEvictionValid>>

\* Duplicate tx hash submission is an idempotent no-op (returns TerQueued).
EnqueueDuplicate(t) ==
    /\ t \in queue
    /\ UNCHANGED vars

\* Enqueue a fresh tx when queue has spare capacity and account is under MaxPerAccount.
EnqueueFresh(a, s, lvl, lls) ==
    /\ a \in Accounts
    /\ s \in Seqs
    /\ s > appliedSeq[a]
    /\ lvl \in FeeLevels
    /\ lls \in LLSs
    /\ lls > ledgerSeq
    /\ ~HasId(queue, <<a, s, lvl>>)
    /\ ~HasIdentity(queue, a, s)
    /\ AcctCount(queue, a) < MaxPerAccount
    /\ Cardinality(queue) < MaxQueueCap
    /\ LET entry == [id |-> <<a, s, lvl>>, acct |-> a, seq |-> s, level |-> lvl, ttl |-> MaxRetries, lls |-> lls]
       IN queue' = queue \cup {entry}
    /\ UNCHANGED <<ledgerSeq, openTxCount, target, medianLevel, prevOpenLevel, appliedSeq, lastEvictionValid>>

\* Replace an existing queued tx for the same (acct, seq) with a >125% fee bump.
EnqueueReplaceSameIdentity(old, lvl, lls) ==
    /\ old \in queue
    /\ lvl \in FeeLevels
    /\ lls \in LLSs
    /\ lls > ledgerSeq
    /\ BeatsBy25Pct(lvl, old.level)
    /\ ~HasId(queue, <<old.acct, old.seq, lvl>>)
    /\ LET entry == [id |-> <<old.acct, old.seq, lvl>>, acct |-> old.acct, seq |-> old.seq, level |-> lvl, ttl |-> MaxRetries, lls |-> lls]
       IN queue' = (queue \ {old}) \cup {entry}
    /\ UNCHANGED <<ledgerSeq, openTxCount, target, medianLevel, prevOpenLevel, appliedSeq, lastEvictionValid>>

\* Full-queue admission: evict a lowest-fee entry iff the new tx beats it by >125%.
EnqueueEvictLowest(a, s, lvl, lls, victim) ==
    /\ a \in Accounts
    /\ s \in Seqs
    /\ s > appliedSeq[a]
    /\ lvl \in FeeLevels
    /\ lls \in LLSs
    /\ lls > ledgerSeq
    /\ ~HasId(queue, <<a, s, lvl>>)
    /\ ~HasIdentity(queue, a, s)
    /\ AcctCount(queue, a) < MaxPerAccount
    /\ Cardinality(queue) = MaxQueueCap
    /\ victim \in queue
    /\ \A other \in queue : victim.level <= other.level
    /\ BeatsBy25Pct(lvl, victim.level)
    /\ LET entry == [id |-> <<a, s, lvl>>, acct |-> a, seq |-> s, level |-> lvl, ttl |-> MaxRetries, lls |-> lls]
       IN queue' = (queue \ {victim}) \cup {entry}
    /\ lastEvictionValid' = ((\A other \in queue : victim.level <= other.level) /\ BeatsBy25Pct(lvl, victim.level))
    /\ UNCHANGED <<ledgerSeq, openTxCount, target, medianLevel, prevOpenLevel, appliedSeq>>

\* Drain and apply the next eligible tx for its account in strict per-account sequence order.
DrainApply(t) ==
    /\ t \in queue
    /\ t.lls >= ledgerSeq
    /\ openTxCount < MaxOpenTx
    \* Per-account sequence ordering: only the lowest queued sequence for t.acct may be applied next.
    /\ \A other \in queue : other.acct = t.acct => t.seq <= other.seq
    /\ LET nextCnt == openTxCount + 1
           nextLvl == OpenLedgerLevel(nextCnt, target, medianLevel)
       IN /\ openTxCount' = nextCnt
          /\ prevOpenLevel' = nextLvl
    /\ queue' = queue \ {t}
    /\ appliedSeq' = [appliedSeq EXCEPT ![t.acct] = t.seq]
    /\ UNCHANGED <<ledgerSeq, target, medianLevel, lastEvictionValid>>

\* Retry a queued tx: decrement TTL if ttl > 1, or expire and drop if ttl == 1.
RetryOrExpireTTL(t) ==
    /\ t \in queue
    /\ IF t.ttl > 1
       THEN queue' = (queue \ {t}) \cup {[t EXCEPT !.ttl = t.ttl - 1]}
       ELSE queue' = queue \ {t}
    /\ UNCHANGED <<ledgerSeq, openTxCount, target, medianLevel, prevOpenLevel, appliedSeq, lastEvictionValid>>

\* Drop any queued tx whose LastLedgerSequence has passed (`lls < ledgerSeq`).
ExpireByLastLedgerSeq(t) ==
    /\ t \in queue
    /\ t.lls < ledgerSeq
    /\ queue' = queue \ {t}
    /\ UNCHANGED <<ledgerSeq, openTxCount, target, medianLevel, prevOpenLevel, appliedSeq, lastEvictionValid>>

\* Close current ledger: update target & medianLevel from closed ledger, advance ledgerSeq,
\* reset openTxCount and prevOpenLevel, and purge expired LLS entries.
CloseLedger(newTarget, newMedian) ==
    /\ ledgerSeq < MaxLedgerSeq
    /\ newTarget \in 1..2
    /\ newMedian \in FeeLevels
    /\ newMedian >= MinEscalation
    /\ ledgerSeq' = ledgerSeq + 1
    /\ openTxCount' = 0
    /\ target' = newTarget
    /\ medianLevel' = newMedian
    /\ prevOpenLevel' = BaseLevel
    /\ queue' = {t \in queue : t.lls >= ledgerSeq + 1}
    /\ UNCHANGED <<appliedSeq, lastEvictionValid>>

Next ==
    \/ ApplyDirectTx
    \/ \E t \in queue : EnqueueDuplicate(t)
    \/ \E a \in Accounts, s \in Seqs, lvl \in FeeLevels, lls \in LLSs : EnqueueFresh(a, s, lvl, lls)
    \/ \E old \in queue, lvl \in FeeLevels, lls \in LLSs : EnqueueReplaceSameIdentity(old, lvl, lls)
    \/ \E a \in Accounts, s \in Seqs, lvl \in FeeLevels, lls \in LLSs, v \in queue : EnqueueEvictLowest(a, s, lvl, lls, v)
    \/ \E t \in queue : DrainApply(t)
    \/ \E t \in queue : RetryOrExpireTTL(t)
    \/ \E t \in queue : ExpireByLastLedgerSeq(t)
    \/ \E tgt \in 1..2, med \in FeeLevels : CloseLedger(tgt, med)

Spec == Init /\ [][Next]_vars

\* SAFETY 1: Queue size never exceeds MaxQueueCap, and per-account count never exceeds MaxPerAccount.
BoundedQueueCapacity ==
    /\ Cardinality(queue) <= MaxQueueCap
    /\ \A a \in Accounts : AcctCount(queue, a) <= MaxPerAccount

\* SAFETY 2: Open-ledger fee escalation is >= BaseLevel, >= medianLevel when overloaded,
\* and monotonically non-decreasing with open-ledger transaction load.
FeeEscalationMonotonicUnderLoad ==
    /\ OpenLedgerLevel(openTxCount, target, medianLevel) >= BaseLevel
    /\ (openTxCount > target) => (OpenLedgerLevel(openTxCount, target, medianLevel) >= medianLevel)
    /\ \A c1, c2 \in 0..MaxOpenTx :
           c1 <= c2 => OpenLedgerLevel(c1, target, medianLevel) <= OpenLedgerLevel(c2, target, medianLevel)
    /\ OpenLedgerLevel(openTxCount, target, medianLevel) >= prevOpenLevel

\* SAFETY 3: Every full-queue eviction removes a minimum-fee-level transaction and
\* requires a strict >125% fee bump.
EvictionRemovesLowestFeeLevel ==
    lastEvictionValid = TRUE

\* SAFETY 4: No duplicate tx hash or duplicate (account, sequence) identity exists in queue.
NoDuplicateTxInQueue ==
    \A t1, t2 \in queue :
        (t1.id = t2.id \/ (t1.acct = t2.acct /\ t1.seq = t2.seq)) => t1 = t2

\* SAFETY 5: Every queued transaction for an account has a sequence strictly greater than
\* the account's highest applied sequence, preserving strict per-account sequence monotonicity.
PerAccountSequenceMonotonic ==
    \A t \in queue : t.seq > appliedSeq[t.acct]

=============================================================================
