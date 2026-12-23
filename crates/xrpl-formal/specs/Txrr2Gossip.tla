--------------------------- MODULE Txrr2Gossip ---------------------------
(*
 * Formal TLA+ specification of Challenger `txrr2=1` Hybrid Push-Pull
 * Transaction Gossip, Non-Blocking Bulk Shedding, and Prospective Compact TxSet
 * Reconstruction (`xrpl-overlay/src/manager.rs`, `xrpl-overlay/src/peer.rs`,
 * `xrpl-validator/src/node.rs`).
 *
 * Models:
 *   1. Dynamic per-relay eager peer selection (`manager.rs::relay_transaction`):
 *      - Excludes peers already known to hold the transaction (`knownPeers`).
 *      - Among eligible `txrr2=1` peers: if `|eligible| <= EagerFanoutK`,
 *        eager-pushes to all eligible peers; otherwise selects `EagerFanoutK \div 2`
 *        lowest-RTT peers plus `EagerFanoutK - (EagerFanoutK \div 2)` rotated
 *        peers for eager push, and routes remaining eligible peers to lazy
 *        8-byte short-ID announcements (`TMHaveShortTxs`).
 *   2. Bounded announcement retention, enqueue success vs shedding, re-announcement
 *      cycles, and one-shot anti-amplification pull serving (`take_announced`):
 *      - Per-peer outstanding announcements are bounded by `MaxAnnouncedCap`.
 *      - Enqueueing a short-ID announcement to a lazy peer may either succeed
 *        (adding to `announced[p]` and incrementing `announcedCount[p][tx]`) or
 *        fail / shed (leaving `announced[p]` unchanged).
 *      - Outstanding announcements may be evicted (`EvictAnnounced`) or
 *        re-announced in subsequent relay cycles up to `MaxReannounce`.
 *      - `TMGetShortTxs` (`PullShortTx`) is served at most once per outstanding
 *        announcement; unannounced or duplicate pull requests are rejected.
 *   3. Non-blocking bulk lane shedding with deferred `seen_txs` commit:
 *      - Inbound transactions arriving when `Cardinality(bulkQueue) = BulkQueueCap`
 *        are shed immediately without blocking AND without inserting into
 *        `seenTxs`.
 *      - `seenTxs` is committed ONLY upon successful queue admission
 *        (`SendEventOutcome::Sent`), so a shed transaction is never permanently
 *        suppressed and can be admitted on a subsequent push/pull once the
 *        bulk queue drains.
 *   4. Prospective XLS-txrr2 `TMCompactTxSet` reconstruction & Merkle root
 *      integrity (SPECIFICATION-ONLY — NOT YET IMPLEMENTED IN RUST):
 *      - Models the prospective XLS-txrr2 compact transaction-set protocol
 *        property that a receiver accepts a reconstructed set ONLY when its
 *        Merkle root matches the announced root.
 *
 * Safety Properties Verified by TLC:
 *   - TypeOK
 *   - NoDroppedTxOnShed
 *   - BoundedPullAmplification
 *   - CompactTxSetRootIntegrity (prospective XLS-txrr2 protocol spec property)
 *   - BoundedEagerFanout
 *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Peers,           \* Set of txrr2=1 peers (e.g., {"p1", "p2", "p3"})
    Txs,             \* Set of abstract transaction IDs (e.g., {"t1", "t2"})
    EagerFanoutK,    \* Maximum eager-push fanout k (bounded by tx_relay_fanout, e.g., 2)
    BulkQueueCap,    \* Inbound bulk lane capacity before shedding (e.g., 1)
    MaxAnnouncedCap, \* Per-peer bounded announcement retention cap (e.g., 1)
    MaxReannounce    \* Maximum announcement/re-announcement cycles per (peer, tx) (e.g., 2)

ASSUME
    /\ Cardinality(Peers) >= 2
    /\ Cardinality(Txs) >= 1
    /\ EagerFanoutK \in Nat /\ EagerFanoutK >= 1 /\ EagerFanoutK <= Cardinality(Peers)
    /\ BulkQueueCap \in Nat /\ BulkQueueCap >= 1
    /\ MaxAnnouncedCap \in Nat /\ MaxAnnouncedCap >= 1
    /\ MaxReannounce \in Nat /\ MaxReannounce >= 1

\* Deterministic RTT ordering over Peers (models `handle.latency()` sorting in `manager.rs`).
PeerRtt(p) ==
    CASE p = "p1" -> 1
      [] p = "p2" -> 2
      [] OTHER    -> 3

TxPerms == Permutations(Txs)

VARIABLES
    lastEligiblePeers,    \* Eligible peers (Peers \ knownPeers) on most recent relay
    lastKnownPeers,       \* Known/excluded peers on most recent relay
    lastEagerPeers,       \* Dynamically selected eager-push subset on most recent relay
    lastLazyPeers,        \* Dynamically selected lazy short-ID subset on most recent relay
    relayedTxs,           \* Set of txs relayed at least once by the sender
    announced,            \* [Peers -> SUBSET Txs] currently outstanding announced short IDs
    announcedCount,       \* [Peers -> [Txs -> 0..MaxReannounce]] total successful announcements
    totalAnnouncements,   \* Global cap on total short-ID announcements (keeps state space tractable)
    pullServed,           \* [Peers -> [Txs -> 0..MaxReannounce]] total TMTransactions served
    bulkQueue,            \* SUBSET Txs currently queued in receiver's bulk lane
    admittedTxs,          \* SUBSET Txs successfully admitted (SendEventOutcome::Sent)
    seenTxs,              \* SUBSET Txs committed to deferred seen_txs dedup set
    shedTxs,              \* SUBSET Txs that experienced bulk shedding at least once
    compactActive,        \* BOOLEAN: TRUE if a prospective TMCompactTxSet is in flight
    compactAnnouncedRoot, \* SUBSET Txs: collision-free Merkle root of announced compact set
    compactReconstructed, \* SUBSET Txs: candidate reconstructed tx set at receiver
    compactAccepted,      \* BOOLEAN: TRUE if receiver accepted the compact tx set
    compactAcceptedRoot,  \* SUBSET Txs: root of accepted compact tx set
    compactAcceptedSet    \* SUBSET Txs: full reconstructed tx set accepted by receiver

vars == <<
    lastEligiblePeers, lastKnownPeers, lastEagerPeers, lastLazyPeers,
    relayedTxs, announced, announcedCount, totalAnnouncements, pullServed,
    bulkQueue, admittedTxs, seenTxs, shedTxs,
    compactActive, compactAnnouncedRoot, compactReconstructed,
    compactAccepted, compactAcceptedRoot, compactAcceptedSet
>>

\* Valid dynamic eager-push selection matching `manager.rs::relay_transaction`:
\*   - `eligible = Peers \ known`
\*   - If `|eligible| <= EagerFanoutK`: `eager = eligible`
\*   - Else: `eager = lowRtt \cup rotated`, where `|lowRtt| = EagerFanoutK \div 2`
\*     contains the lowest-RTT peers in `eligible`, and `rotated \subseteq eligible \ lowRtt`
\*     has size `EagerFanoutK - |lowRtt|` (modeling hash-rotated peer selection).
ValidDynamicEagerSelection(eligible, eager) ==
    IF Cardinality(eligible) <= EagerFanoutK
    THEN eager = eligible
    ELSE LET lowRttCount == EagerFanoutK \div 2
         IN /\ eager \subseteq eligible
            /\ Cardinality(eager) = EagerFanoutK
            /\ \E lowRtt \in SUBSET eager :
                   /\ Cardinality(lowRtt) = lowRttCount
                   /\ \A a \in lowRtt, b \in eligible \ lowRtt :
                          PeerRtt(a) <= PeerRtt(b)

TypeOK ==
    /\ lastEligiblePeers \subseteq Peers
    /\ lastKnownPeers \subseteq Peers
    /\ lastEagerPeers \subseteq Peers
    /\ lastLazyPeers \subseteq Peers
    /\ relayedTxs \subseteq Txs
    /\ announced \in [Peers -> SUBSET Txs]
    /\ \A p \in Peers : Cardinality(announced[p]) <= MaxAnnouncedCap
    /\ announcedCount \in [Peers -> [Txs -> 0..MaxReannounce]]
    /\ totalAnnouncements \in 0..(MaxReannounce + 1)
    /\ pullServed \in [Peers -> [Txs -> 0..MaxReannounce]]
    /\ bulkQueue \subseteq Txs
    /\ Cardinality(bulkQueue) <= BulkQueueCap
    /\ admittedTxs \subseteq Txs
    /\ seenTxs \subseteq Txs
    /\ shedTxs \subseteq Txs
    /\ compactActive \in BOOLEAN
    /\ compactAnnouncedRoot \subseteq Txs
    /\ compactReconstructed \subseteq Txs
    /\ compactAccepted \in BOOLEAN
    /\ compactAcceptedRoot \subseteq Txs
    /\ compactAcceptedSet \subseteq Txs

Init ==
    /\ lastEligiblePeers = {}
    /\ lastKnownPeers = {}
    /\ lastEagerPeers = {}
    /\ lastLazyPeers = {}
    /\ relayedTxs = {}
    /\ announced = [p \in Peers |-> {}]
    /\ announcedCount = [p \in Peers |-> [tx \in Txs |-> 0]]
    /\ totalAnnouncements = 0
    /\ pullServed = [p \in Peers |-> [tx \in Txs |-> 0]]
    /\ bulkQueue = {}
    /\ admittedTxs = {}
    /\ seenTxs = {}
    /\ shedTxs = {}
    /\ compactActive = FALSE
    /\ compactAnnouncedRoot = {}
    /\ compactReconstructed = {}
    /\ compactAccepted = FALSE
    /\ compactAcceptedRoot = {}
    /\ compactAcceptedSet = {}

\* Relay (or re-announce) a transaction via `txrr2=1` dynamic hybrid push-pull:
\*   - Excludes `known` peers (origin peer + wire dedup filter).
\*   - Dynamically selects `eager` (lowest-RTT subset + rotated peers, bounded by
\*     `EagerFanoutK`) and `lazy = eligible \ eager`.
\*   - For each `p \in lazy`: models enqueue success (`p \in enqueued`, bounded
\*     by `MaxAnnouncedCap` and `MaxReannounce`) vs enqueue failure/shedding
\*     (`p \in lazy \ enqueued`, leaving `announced[p]` unchanged).
RelayOrReannounceTx(tx, known, eager, enqueued) ==
    /\ tx \in Txs
    /\ known \subseteq Peers
    /\ LET eligible == Peers \ known
           lazy     == eligible \ eager
       IN /\ ValidDynamicEagerSelection(eligible, eager)
          /\ enqueued \subseteq lazy
          /\ \A p \in enqueued :
                 /\ tx \notin announced[p]
                 /\ Cardinality(announced[p]) < MaxAnnouncedCap
                 /\ announcedCount[p][tx] < MaxReannounce
          /\ totalAnnouncements + Cardinality(enqueued) <= MaxReannounce + 1
          \* Avoid no-op re-announcements when tx was already relayed and nothing changes.
          /\ (tx \notin relayedTxs \/ enqueued # {})
          /\ lastKnownPeers' = known
          /\ lastEligiblePeers' = eligible
          /\ lastEagerPeers' = eager
          /\ lastLazyPeers' = lazy
          /\ relayedTxs' = relayedTxs \cup {tx}
          /\ announced' = [p \in Peers |->
                 IF p \in enqueued THEN announced[p] \cup {tx} ELSE announced[p]]
          /\ announcedCount' = [p \in Peers |->
                 IF p \in enqueued
                 THEN [announcedCount[p] EXCEPT ![tx] = @ + 1]
                 ELSE announcedCount[p]]
          /\ totalAnnouncements' = totalAnnouncements + Cardinality(enqueued)
    /\ UNCHANGED <<
           pullServed, bulkQueue, admittedTxs, seenTxs, shedTxs,
           compactActive, compactAnnouncedRoot, compactReconstructed,
           compactAccepted, compactAcceptedRoot, compactAcceptedSet
       >>

\* Bounded announcement retention eviction (TTL / FIFO capacity eviction):
\* Drops an outstanding short-ID announcement from `announced[p]` without serving a pull.
EvictAnnounced(p, tx) ==
    /\ p \in Peers
    /\ tx \in announced[p]
    /\ announced' = [announced EXCEPT ![p] = @ \ {tx}]
    /\ lastEligiblePeers' = {}
    /\ lastKnownPeers' = {}
    /\ lastEagerPeers' = {}
    /\ lastLazyPeers' = {}
    /\ UNCHANGED <<
           relayedTxs, announcedCount, totalAnnouncements, pullServed,
           bulkQueue, admittedTxs, seenTxs, shedTxs,
           compactActive, compactAnnouncedRoot, compactReconstructed,
           compactAccepted, compactAcceptedRoot, compactAcceptedSet
       >>

\* PullShortTx (`TMGetShortTxs` -> `TMTransactions`):
\* One-shot `take_announced(short_id)` lookup:
\*   - If `tx \in announced[p]`: removes `tx` from `announced[p]` and serves 1 response.
\*   - If `tx \notin announced[p]` (unannounced, evicted, or duplicate pull): rejects
\*     with 0 frames served.
PullShortTx(p, tx) ==
    /\ p \in Peers
    /\ tx \in Txs
    /\ IF tx \in announced[p]
       THEN /\ announced' = [announced EXCEPT ![p] = @ \ {tx}]
            /\ pullServed' = [pullServed EXCEPT ![p][tx] = @ + 1]
       ELSE UNCHANGED <<announced, pullServed>>
    /\ lastEligiblePeers' = {}
    /\ lastKnownPeers' = {}
    /\ lastEagerPeers' = {}
    /\ lastLazyPeers' = {}
    /\ UNCHANGED <<
           relayedTxs, announcedCount, totalAnnouncements,
           bulkQueue, admittedTxs, seenTxs, shedTxs,
           compactActive, compactAnnouncedRoot, compactReconstructed,
           compactAccepted, compactAcceptedRoot, compactAcceptedSet
       >>

\* Inbound transaction arrives at receiver's non-blocking bulk lane (from eager push or pull):
\*   - Already in `seenTxs`: duplicate suppressed.
\*   - Bulk queue has capacity: admitted (`SendEventOutcome::Sent`) and `seenTxs` committed.
\*   - Bulk queue is full: shed immediately (`SendEventOutcome::Shed`) WITHOUT committing
\*     to `seenTxs`, so a subsequent push/pull after draining can still admit `tx`!
ReceiveInboundTx(tx) ==
    /\ tx \in relayedTxs
    /\ tx \notin seenTxs
    /\ IF Cardinality(bulkQueue) < BulkQueueCap /\ tx \notin bulkQueue
       THEN /\ bulkQueue' = bulkQueue \cup {tx}
            /\ admittedTxs' = admittedTxs \cup {tx}
            /\ seenTxs' = seenTxs \cup {tx}
            /\ UNCHANGED shedTxs
       ELSE /\ shedTxs' = shedTxs \cup {tx}
            /\ UNCHANGED <<bulkQueue, admittedTxs, seenTxs>>
    /\ lastEligiblePeers' = {}
    /\ lastKnownPeers' = {}
    /\ lastEagerPeers' = {}
    /\ lastLazyPeers' = {}
    /\ UNCHANGED <<
           relayedTxs, announced, announcedCount, totalAnnouncements, pullServed,
           compactActive, compactAnnouncedRoot, compactReconstructed,
           compactAccepted, compactAcceptedRoot, compactAcceptedSet
       >>

\* Validator drains an admitted transaction from the bulk lane, freeing queue capacity.
DrainBulkQueue(tx) ==
    /\ tx \in bulkQueue
    /\ bulkQueue' = bulkQueue \ {tx}
    /\ lastEligiblePeers' = {}
    /\ lastKnownPeers' = {}
    /\ lastEagerPeers' = {}
    /\ lastLazyPeers' = {}
    /\ UNCHANGED <<
           relayedTxs, announced, announcedCount, totalAnnouncements, pullServed,
           admittedTxs, seenTxs, shedTxs,
           compactActive, compactAnnouncedRoot, compactReconstructed,
           compactAccepted, compactAcceptedRoot, compactAcceptedSet
       >>

\* [Prospective XLS-txrr2 protocol spec — not yet implemented in Rust]
\* Announce a `TMCompactTxSet` carrying a Merkle root over a non-empty transaction set.
AnnounceCompactTxSet(txSet) ==
    /\ ~compactActive
    /\ txSet \subseteq Txs
    /\ txSet # {}
    /\ compactActive' = TRUE
    /\ compactAnnouncedRoot' = txSet
    /\ compactReconstructed' = {}
    /\ compactAccepted' = FALSE
    /\ compactAcceptedRoot' = {}
    /\ compactAcceptedSet' = {}
    /\ lastEligiblePeers' = {}
    /\ lastKnownPeers' = {}
    /\ lastEagerPeers' = {}
    /\ lastLazyPeers' = {}
    /\ UNCHANGED <<
           relayedTxs, announced, announcedCount, totalAnnouncements, pullServed,
           bulkQueue, admittedTxs, seenTxs, shedTxs
       >>

\* [Prospective XLS-txrr2 protocol spec — not yet implemented in Rust]
\* Receiver collects a transaction into its candidate reconstruction.
CollectCompactTx(tx) ==
    /\ compactActive
    /\ ~compactAccepted
    /\ tx \in Txs
    /\ tx \notin compactReconstructed
    /\ compactReconstructed' = compactReconstructed \cup {tx}
    /\ lastEligiblePeers' = {}
    /\ lastKnownPeers' = {}
    /\ lastEagerPeers' = {}
    /\ lastLazyPeers' = {}
    /\ UNCHANGED <<
           relayedTxs, announced, announcedCount, totalAnnouncements, pullServed,
           bulkQueue, admittedTxs, seenTxs, shedTxs,
           compactActive, compactAnnouncedRoot,
           compactAccepted, compactAcceptedRoot, compactAcceptedSet
       >>

\* [Prospective XLS-txrr2 protocol spec — not yet implemented in Rust]
\* Receiver verifies the reconstructed `TMCompactTxSet` against the announced Merkle root.
VerifyCompactTxSet ==
    /\ compactActive
    /\ ~compactAccepted
    /\ IF compactReconstructed = compactAnnouncedRoot
       THEN /\ compactAccepted' = TRUE
            /\ compactAcceptedRoot' = compactAnnouncedRoot
            /\ compactAcceptedSet' = compactReconstructed
            /\ UNCHANGED <<compactActive, compactAnnouncedRoot, compactReconstructed>>
       ELSE /\ compactActive' = FALSE
            /\ compactAnnouncedRoot' = {}
            /\ compactReconstructed' = {}
            /\ UNCHANGED <<compactAccepted, compactAcceptedRoot, compactAcceptedSet>>
    /\ lastEligiblePeers' = {}
    /\ lastKnownPeers' = {}
    /\ lastEagerPeers' = {}
    /\ lastLazyPeers' = {}
    /\ UNCHANGED <<
           relayedTxs, announced, announcedCount, totalAnnouncements, pullServed,
           bulkQueue, admittedTxs, seenTxs, shedTxs
       >>

Next ==
    \/ \E tx \in Txs, known \in SUBSET Peers :
           LET eligible == Peers \ known
           IN \E eager \in SUBSET eligible :
                  /\ ValidDynamicEagerSelection(eligible, eager)
                  /\ \E enq \in SUBSET (eligible \ eager) :
                         RelayOrReannounceTx(tx, known, eager, enq)
    \/ \E p \in Peers, tx \in Txs : EvictAnnounced(p, tx)
    \/ \E p \in Peers, tx \in Txs : PullShortTx(p, tx)
    \/ \E tx \in Txs : ReceiveInboundTx(tx)
    \/ \E tx \in Txs : DrainBulkQueue(tx)
    \/ \E s \in SUBSET Txs : AnnounceCompactTxSet(s)
    \/ \E tx \in Txs : CollectCompactTx(tx)
    \/ VerifyCompactTxSet

Spec == Init /\ [][Next]_vars

\* SAFETY 1: Non-blocking bulk shedding NEVER marks an unadmitted transaction as seen.
\* Every transaction in `seenTxs` was genuinely admitted (`SendEventOutcome::Sent`),
\* and any shed-only transaction remains outside `seenTxs` so it can be re-received.
NoDroppedTxOnShed ==
    /\ seenTxs \subseteq admittedTxs
    /\ \A tx \in shedTxs : (tx \notin admittedTxs) => (tx \notin seenTxs)

\* SAFETY 2: Anti-amplification per outstanding announcement + bounded retention:
\*   - Outstanding announcements per peer never exceed `MaxAnnouncedCap`.
\*   - Total pulls served for `(p, tx)` never exceeds total successful announcements
\*     (at most 1 pull response per outstanding announcement across re-announcement
\*     cycles, and 0 if never announced).
\*   - While `tx` is currently in `announced[p]`, at least one announcement remains
\*     unconsumed (`pullServed[p][tx] < announcedCount[p][tx]`).
BoundedPullAmplification ==
    \A p \in Peers :
        /\ Cardinality(announced[p]) <= MaxAnnouncedCap
        /\ \A tx \in Txs :
               /\ pullServed[p][tx] <= announcedCount[p][tx]
               /\ (tx \in announced[p]) => (pullServed[p][tx] < announcedCount[p][tx])

\* SAFETY 3 (PROSPECTIVE XLS-txrr2 PROTOCOL SPECIFICATION PROPERTY — NOT YET
\* IMPLEMENTED IN RUST):
\* Specifies the required root-integrity invariant for future `TMCompactTxSet`
\* reconstruction: a reconstructed set may be accepted ONLY when its full
\* transaction set matches the announced Merkle root with zero missing/extra txs.
CompactTxSetRootIntegrity ==
    compactAccepted =>
        /\ compactAcceptedSet = compactAcceptedRoot
        /\ compactAcceptedRoot = compactAnnouncedRoot
        /\ compactAcceptedSet # {}

\* SAFETY 4: Dynamic per-relay eager push fanout never exceeds `EagerFanoutK`,
\* excludes all `lastKnownPeers`, and partitions `lastEligiblePeers` cleanly into
\* disjoint eager and lazy subsets.
BoundedEagerFanout ==
    /\ Cardinality(lastEagerPeers) <= EagerFanoutK
    /\ lastEagerPeers \cap lastLazyPeers = {}
    /\ lastEagerPeers \cap lastKnownPeers = {}
    /\ lastLazyPeers \cap lastKnownPeers = {}
    /\ lastEagerPeers \cup lastLazyPeers = lastEligiblePeers

=============================================================================
