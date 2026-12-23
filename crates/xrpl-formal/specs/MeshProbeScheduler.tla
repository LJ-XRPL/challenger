------------------------- MODULE MeshProbeScheduler -------------------------
(*
 * Formal TLA+ specification of the Challenger Mesh Active Health-Probe
 * Scheduler (`crates/challenger-mesh/src/main.rs`).
 *
 * Models:
 *   1. Sorted `(last_probe_attempt_at, last_probe_cycle)` admission with
 *      variable admissions per cycle and explicit timeout permit occupancy:
 *      - Each probe cycle has `availPermits = MaxPermitsPerCycle - occupiedPermits`
 *        free semaphore permits, where `occupiedPermits \in 0..(MaxPermitsPerCycle - 1)`
 *        tracks permits still occupied by lingering timed-out probes from prior
 *        cycles.
 *      - **Fairness / Minimum-Service Assumption**: Per-probe bounded timeouts
 *        guarantee that at least `MinPermitsPerCycle = 1` semaphore permit is
 *        available at the start of every probe cycle (i.e., `occupiedPermits <=
 *        MaxPermitsPerCycle - 1`), and each cycle admits a variable subset `S`
 *        of size `1..availPermits` in strictly ascending
 *        `(max(last_probe_attempt_at, last_checked_at), last_probe_cycle)` order.
 *      - Wall-clock `clock` (initialized to 1, modeling Unix timestamps > 0)
 *        may either advance (`clock + 1`) OR stutter (`clock`) across
 *        consecutive `cycleSeq` increments, genuinely exercising tied
 *        wall-clock timestamps disambiguated by `last_probe_cycle`.
 *   2. `url_generation` stale-probe discard:
 *      - Probes snapshot `(url, url_generation)` at dispatch time.
 *      - A node may concurrently re-register with a new URL (`ToggleUrl`):
 *        this increments `url_generation`, resets `healthy = FALSE`
 *        (MESH-CRIT-02), and preserves `last_probe_attempt_at` and
 *        `last_probe_cycle` so URL toggling cannot jump the admission queue.
 *      - When the in-flight probe completes, `last_probe_attempt_at` and
 *        `last_probe_cycle` are ALWAYS advanced, and if
 *        `probedGen # urlGen[n] \/ probedUrl # url[n]` the stale health result
 *        is discarded without overwriting `healthy[n]`.
 *
 * Safety Properties Verified by TLC:
 *   - TypeOK
 *   - NoStaleHealthOverwrite
 *   - NoUrlTogglePriorityJump
 *   - NoSlowLorisStarvation
 *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Nodes,              \* Set of registered mesh nodes (e.g., {"n1", "n2", "n3"})
    Urls,               \* Set of possible node URLs (e.g., {"u1", "u2"})
    MaxPermitsPerCycle, \* Semaphore permits per probe cycle (< |Nodes| to test contention)
    MaxCycles,          \* Maximum probe cycles modeled (e.g., 4)
    MaxUrlGen           \* Maximum URL generation bumps per node (e.g., 2)

ASSUME
    /\ Cardinality(Nodes) >= 2
    /\ Cardinality(Urls) >= 2
    /\ MaxPermitsPerCycle \in Nat
    /\ MaxPermitsPerCycle >= 1
    /\ MaxPermitsPerCycle < Cardinality(Nodes)
    /\ MaxCycles \in Nat /\ MaxCycles >= 2
    /\ MaxUrlGen \in Nat /\ MaxUrlGen >= 1

MinPermitsPerCycle == 1
ProbeOutcomes == {"ok", "unhealthy", "timeout"}
DefaultUrl == CHOOSE u \in Urls : TRUE
NodePerms == Permutations(Nodes)

VARIABLES
    cycleSeq,            \* Monotonic probe_cycles_total counter (0..MaxCycles)
    clock,               \* Logical wall-clock seconds (1..MaxCycles+1); may stutter across cycles
    occupiedPermits,     \* Permits held by lingering timed-out probes (0..MaxPermitsPerCycle-1)
    cycleInFlight,       \* BOOLEAN: TRUE while probes for current cycle are in flight
    admitted,            \* SUBSET Nodes admitted in current in-flight cycle
    probedUrl,           \* [Nodes -> Urls] URL snapshotted at dispatch time
    probedGen,           \* [Nodes -> 0..MaxUrlGen] url_generation snapshotted at dispatch
    url,                 \* [Nodes -> Urls] current registered URL
    urlGen,              \* [Nodes -> 0..MaxUrlGen] current monotonic url_generation
    healthy,             \* [Nodes -> BOOLEAN] current directory health flag
    healthUrl,           \* [Nodes -> Urls] URL that produced current healthy=TRUE
    healthUrlGen,        \* [Nodes -> 0..MaxUrlGen] url_generation that produced healthy=TRUE
    lastCheckedAt,       \* [Nodes -> 0..MaxCycles+1] last non-stale probe completion timestamp
    lastProbeAttemptAt,  \* [Nodes -> 0..MaxCycles+1] last probe attempt timestamp (preserved on URL toggle)
    lastProbeCycle,      \* [Nodes -> 0..MaxCycles] last probe cycle (preserved on URL toggle)
    maxAttemptAt,        \* [Nodes -> 0..MaxCycles+1] ghost high-water mark of lastProbeAttemptAt
    maxProbeCycle,       \* [Nodes -> 0..MaxCycles] ghost high-water mark of lastProbeCycle
    probeCount           \* [Nodes -> 0..MaxCycles] total completed probe attempts per node

vars == <<
    cycleSeq, clock, occupiedPermits, cycleInFlight, admitted, probedUrl, probedGen,
    url, urlGen, healthy, healthUrl, healthUrlGen,
    lastCheckedAt, lastProbeAttemptAt, lastProbeCycle,
    maxAttemptAt, maxProbeCycle, probeCount
>>

Max2(a, b) == IF a >= b THEN a ELSE b
Min2(a, b) == IF a <= b THEN a ELSE b

\* Scheduling priority key `(max(last_probe_attempt_at, last_checked_at), last_probe_cycle)`.
AttemptTs(n) == Max2(lastProbeAttemptAt[n], lastCheckedAt[n])

\* Lexicographic `<` on scheduling priority pairs `(attempt_ts, last_probe_cycle)`.
PriorityLt(a, b) ==
    \/ AttemptTs(a) < AttemptTs(b)
    \/ (AttemptTs(a) = AttemptTs(b) /\ lastProbeCycle[a] < lastProbeCycle[b])

TypeOK ==
    /\ cycleSeq \in 0..MaxCycles
    /\ clock \in 1..(MaxCycles + 1)
    /\ occupiedPermits \in 0..(MaxPermitsPerCycle - 1)
    /\ cycleInFlight \in BOOLEAN
    /\ admitted \subseteq Nodes
    /\ Cardinality(admitted) + occupiedPermits <= MaxPermitsPerCycle
    /\ probedUrl \in [Nodes -> Urls]
    /\ probedGen \in [Nodes -> 0..MaxUrlGen]
    /\ url \in [Nodes -> Urls]
    /\ urlGen \in [Nodes -> 0..MaxUrlGen]
    /\ healthy \in [Nodes -> BOOLEAN]
    /\ healthUrl \in [Nodes -> Urls]
    /\ healthUrlGen \in [Nodes -> 0..MaxUrlGen]
    /\ lastCheckedAt \in [Nodes -> 0..(MaxCycles + 1)]
    /\ lastProbeAttemptAt \in [Nodes -> 0..(MaxCycles + 1)]
    /\ lastProbeCycle \in [Nodes -> 0..MaxCycles]
    /\ maxAttemptAt \in [Nodes -> 0..(MaxCycles + 1)]
    /\ maxProbeCycle \in [Nodes -> 0..MaxCycles]
    /\ probeCount \in [Nodes -> 0..MaxCycles]

Init ==
    /\ cycleSeq = 0
    /\ clock = 1
    /\ occupiedPermits = 0
    /\ cycleInFlight = FALSE
    /\ admitted = {}
    /\ url = [n \in Nodes |-> CHOOSE u \in Urls : TRUE]
    /\ probedUrl = url
    /\ probedGen = [n \in Nodes |-> 0]
    /\ urlGen = [n \in Nodes |-> 0]
    /\ healthy = [n \in Nodes |-> FALSE]
    /\ healthUrl = url
    /\ healthUrlGen = [n \in Nodes |-> 0]
    /\ lastCheckedAt = [n \in Nodes |-> 0]
    /\ lastProbeAttemptAt = [n \in Nodes |-> 0]
    /\ lastProbeCycle = [n \in Nodes |-> 0]
    /\ maxAttemptAt = [n \in Nodes |-> 0]
    /\ maxProbeCycle = [n \in Nodes |-> 0]
    /\ probeCount = [n \in Nodes |-> 0]

\* Start a probe cycle (`run_probe_cycle_with` dispatch phase):
\* Admits a variable subset `S` of size `MinPermitsPerCycle..availPermits`
\* (where `availPermits = MaxPermitsPerCycle - occupiedPermits`) respecting
\* strict sorted `(attempt_ts, last_probe_cycle)` order: no unadmitted node `b`
\* may have a strictly smaller priority key than any admitted node `a`.
\* Snapshots `(url, urlGen)` for every admitted node.
StartProbeCycle(S) ==
    /\ ~cycleInFlight
    /\ cycleSeq < MaxCycles
    /\ S \subseteq Nodes
    /\ LET availPermits == MaxPermitsPerCycle - occupiedPermits
       IN /\ Cardinality(S) >= MinPermitsPerCycle
          /\ Cardinality(S) <= availPermits
    /\ \A a \in S, b \in Nodes \ S : ~PriorityLt(b, a)
    /\ cycleInFlight' = TRUE
    /\ admitted' = S
    /\ probedUrl' = [n \in Nodes |-> IF n \in S THEN url[n] ELSE DefaultUrl]
    /\ probedGen' = [n \in Nodes |-> IF n \in S THEN urlGen[n] ELSE 0]
    /\ UNCHANGED <<
           cycleSeq, clock, occupiedPermits, url, urlGen, healthy, healthUrl,
           healthUrlGen, lastCheckedAt, lastProbeAttemptAt, lastProbeCycle,
           maxAttemptAt, maxProbeCycle, probeCount
       >>

\* A lingering timed-out probe from a prior cycle releases its semaphore permit.
ReleaseTimedOutPermit ==
    /\ ~cycleInFlight
    /\ occupiedPermits > 0
    /\ occupiedPermits' = occupiedPermits - 1
    /\ UNCHANGED <<
           cycleSeq, clock, cycleInFlight, admitted, probedUrl, probedGen,
           url, urlGen, healthy, healthUrl, healthUrlGen,
           lastCheckedAt, lastProbeAttemptAt, lastProbeCycle,
           maxAttemptAt, maxProbeCycle, probeCount
       >>

\* Concurrent operator URL change (`register_node` with `url_changed = true`):
\* May happen between cycles OR while a probe is in flight!
\*   - Increments `urlGen[n]`, switches `url[n]`, resets `healthy[n] = FALSE`.
\*   - Preserves `lastProbeAttemptAt[n] = max(lastProbeAttemptAt[n], lastCheckedAt[n])`
\*     and `lastProbeCycle[n]` so URL toggling NEVER jumps the probe admission queue.
ToggleUrl(n, newUrl) ==
    /\ n \in Nodes
    /\ newUrl \in Urls
    /\ newUrl # url[n]
    /\ urlGen[n] < MaxUrlGen
    /\ url' = [url EXCEPT ![n] = newUrl]
    /\ urlGen' = [urlGen EXCEPT ![n] = @ + 1]
    /\ healthy' = [healthy EXCEPT ![n] = FALSE]
    /\ healthUrl' = [healthUrl EXCEPT ![n] = DefaultUrl]
    /\ healthUrlGen' = [healthUrlGen EXCEPT ![n] = 0]
    /\ lastProbeAttemptAt' = [lastProbeAttemptAt EXCEPT ![n] = Max2(@, lastCheckedAt[n])]
    /\ maxAttemptAt' = [maxAttemptAt EXCEPT ![n] = Max2(@, Max2(lastProbeAttemptAt[n], lastCheckedAt[n]))]
    /\ UNCHANGED <<
           cycleSeq, clock, occupiedPermits, cycleInFlight, admitted, probedUrl,
           probedGen, lastCheckedAt, lastProbeCycle,
           maxProbeCycle, probeCount
       >>

\* Complete all in-flight probes for the current cycle (`run_probe_cycle_with` commit phase):
\*   - Advances `cycleSeq`; `clock` may either advance (`clock + 1`) OR stutter (`clock`)
\*     so tied wall-clock timestamps with distinct `cycleSeq` values are exercised.
\*   - Timed-out probes may leave up to `Min2(Cardinality(timedOut), MaxPermitsPerCycle - 1)`
\*     permits occupied into the next cycle (modeling bounded timeout occupancy).
\*   - For every admitted node `n \in admitted`:
\*       1. ALWAYS advances `lastProbeAttemptAt[n]`, `lastProbeCycle[n]`, and `probeCount[n]`
\*          (even on timeout or stale-result discard!).
\*       2. If `urlGen[n] # probedGen[n] \/ url[n] # probedUrl[n]`: DISCARDS the stale
\*          outcome (never overwrites `healthy[n]`).
\*       3. Otherwise: applies `outcome[n]` (`"ok"` -> `healthy = TRUE`, else `FALSE`)
\*          and records `(healthUrl, healthUrlGen, lastCheckedAt)`.
FinishProbeCycle(outcomes, tickClock, nextOccupied) ==
    /\ cycleInFlight
    /\ outcomes \in [admitted -> ProbeOutcomes]
    /\ tickClock \in BOOLEAN
    /\ LET timedOutCount == Cardinality({n \in admitted : outcomes[n] = "timeout"})
           maxLingering  == Min2(timedOutCount, MaxPermitsPerCycle - 1)
           nextCycle     == cycleSeq + 1
           checkedAt     == IF tickClock /\ clock <= MaxCycles THEN clock + 1 ELSE clock
       IN /\ nextOccupied \in 0..maxLingering
          /\ cycleSeq' = nextCycle
          /\ clock' = checkedAt
          /\ occupiedPermits' = nextOccupied
          /\ cycleInFlight' = FALSE
          /\ admitted' = {}
          /\ lastProbeAttemptAt' = [n \in Nodes |->
                 IF n \in admitted THEN Max2(lastProbeAttemptAt[n], checkedAt)
                 ELSE lastProbeAttemptAt[n]]
          /\ lastProbeCycle' = [n \in Nodes |->
                 IF n \in admitted THEN Max2(lastProbeCycle[n], nextCycle)
                 ELSE lastProbeCycle[n]]
          /\ maxAttemptAt' = [n \in Nodes |->
                 IF n \in admitted THEN Max2(maxAttemptAt[n], Max2(lastProbeAttemptAt[n], checkedAt))
                 ELSE maxAttemptAt[n]]
          /\ maxProbeCycle' = [n \in Nodes |->
                 IF n \in admitted THEN Max2(maxProbeCycle[n], Max2(lastProbeCycle[n], nextCycle))
                 ELSE maxProbeCycle[n]]
          /\ probeCount' = [n \in Nodes |->
                 IF n \in admitted THEN probeCount[n] + 1
                 ELSE probeCount[n]]
          /\ lastCheckedAt' = [n \in Nodes |->
                 IF n \in admitted /\ urlGen[n] = probedGen[n] /\ url[n] = probedUrl[n]
                 THEN checkedAt
                 ELSE lastCheckedAt[n]]
          /\ healthy' = [n \in Nodes |->
                 IF n \in admitted /\ urlGen[n] = probedGen[n] /\ url[n] = probedUrl[n]
                 THEN (outcomes[n] = "ok")
                 ELSE healthy[n]]
          /\ healthUrl' = [n \in Nodes |->
                 IF n \in admitted /\ urlGen[n] = probedGen[n] /\ url[n] = probedUrl[n]
                 THEN IF outcomes[n] = "ok" THEN probedUrl[n] ELSE DefaultUrl
                 ELSE healthUrl[n]]
          /\ healthUrlGen' = [n \in Nodes |->
                 IF n \in admitted /\ urlGen[n] = probedGen[n] /\ url[n] = probedUrl[n]
                 THEN IF outcomes[n] = "ok" THEN probedGen[n] ELSE 0
                 ELSE healthUrlGen[n]]
          /\ probedUrl' = [n \in Nodes |-> DefaultUrl]
          /\ probedGen' = [n \in Nodes |-> 0]
    /\ UNCHANGED <<url, urlGen>>

Next ==
    \/ \E S \in SUBSET Nodes : StartProbeCycle(S)
    \/ ReleaseTimedOutPermit
    \/ \E n \in Nodes, u \in Urls : ToggleUrl(n, u)
    \/ \E outcomes \in [admitted -> ProbeOutcomes],
          tick \in BOOLEAN,
          occ \in 0..(MaxPermitsPerCycle - 1) :
            FinishProbeCycle(outcomes, tick, occ)

Spec == Init /\ [][Next]_vars

\* SAFETY 1: A stale probe result (from an older `url_generation` or URL) NEVER
\* overwrites a node's health status: any node marked `healthy = TRUE` was verified
\* against its CURRENT `(url, url_generation)`.
NoStaleHealthOverwrite ==
    \A n \in Nodes :
        healthy[n] => (healthUrlGen[n] = urlGen[n] /\ healthUrl[n] = url[n])

\* SAFETY 2: URL toggling NEVER reduces `(last_probe_attempt_at, last_probe_cycle)`
\* or resets a previously probed node back to priority `(0, 0)` to jump ahead of
\* less-recently-probed nodes.
NoUrlTogglePriorityJump ==
    \A n \in Nodes :
        /\ lastProbeAttemptAt[n] >= maxAttemptAt[n]
        /\ lastProbeCycle[n] >= maxProbeCycle[n]
        /\ (probeCount[n] > 0) => (lastProbeAttemptAt[n] >= 1 /\ lastProbeCycle[n] >= 1)

\* SAFETY 3: Sorted `(last_probe_attempt_at, last_probe_cycle)` admission guarantees
\* strict bounded-wait starvation freedom across all nodes even under variable
\* per-cycle admissions (`1..MaxPermitsPerCycle`), lingering timeout permit
\* occupancy, clock stuttering (tied `last_probe_attempt_at`), and URL toggling:
\* under the minimum-service assumption (`MinPermitsPerCycle = 1` permit free per
\* cycle), no node can go unprobed for more than
\* `floor((|Nodes| - 1) / MinPermitsPerCycle) = |Nodes| - 1` consecutive cycles.
NoSlowLorisStarvation ==
    \A n \in Nodes :
        cycleSeq - lastProbeCycle[n] <= (Cardinality(Nodes) - 1) \div MinPermitsPerCycle

=============================================================================
