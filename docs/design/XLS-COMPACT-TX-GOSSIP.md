<pre>
  xls: draft
  title: Hybrid Push-Pull Compact Transaction Gossip (txrr2)
  description: Hybrid push-pull P2P transaction relay using per-link salted 8-byte short IDs to cut XRPL Mainnet duplicate transaction gossip bandwidth by ~90% with zero consensus changes.
  author: Luke Judges (@LJ-XRPL)
  proposal-from: https://github.com/LJ-XRPL/challenger/blob/main/docs/design/XLS-COMPACT-TX-GOSSIP.md
  status: Proposal
  category: System
  created: 2026-12-21
</pre>

# Hybrid Push-Pull Compact Transaction Gossip (`txrr2`)

## 1. Abstract

Live peer-edge telemetry from XRPL Mainnet hubs shows that **96.6%–98.0%** of all inbound `TMTransaction` traffic on a well-connected node is redundant duplicate data — burning **~1.2 GB/hr to 2.8 GB/hr (~0.9–2.0 TB/month) per node** in duplicate inbound bandwidth, TLS decryption, and framing overhead.

This **System** XLS specifies **`txrr2`**, an opt-in, backward-compatible **hybrid push-pull compact transaction gossip** extension for the XRPL overlay (`XRPL/2.3+`, negotiated via `X-Protocol-Ctl: txrr2=1`). By combining:

1. **Bounded eager push (`k = 4` peers)** — 2 lowest-RTT + 2 hash-rotated active `txrr2=1` peers via 5 ms micro-batched `TMTransactions` (`mt=64`), and
2. **Lazy 8-byte per-link salted short-ID announcements** — `TMHaveShortTxs` (`mt=65`) with on-demand batch pulls (`TMGetShortTxs`, `mt=66` → `TMTransactions`, `mt=64`) to the remaining `N - k` peers,

`txrr2` eliminates **~90% of XRPL Mainnet P2P transaction bandwidth** on a 50-peer hub (and **~94%** on a 100-peer mega-hub) while preserving p50 propagation latency, requiring **zero ledger amendments or consensus changes**, and degrading transparently to unmodified `rippled` peers.

---

## 2. Motivation & Empirical Mainnet Evidence

Measured directly at the peer socket boundary (`xrpl-overlay` peer-edge deduplication filter) on two independent XRPL Mainnet nodes on 2026-12-21 (live public feed: https://challenger.sh/gossip):

| Node | Active TLS 1.3 Peers | Unique `TMTransaction` RX | Duplicate `TMTransaction` RX | Duplicate Ratio | Unique Bytes | Wasted Duplicate Bytes |
|---|---:|---:|---:|---:|---:|---:|
| **Mainnet Validator** | 45 | `51,708` | `1,497,757` | **96.66%** | `20.8 MB` | **`573.0 MB`** |
| **EU Mega-Hub (Falkenstein)** | 84 | `51,045` | `2,470,699` | **97.98%** | `20.6 MB` | **`944.0 MB`** |

On an 84-peer mainnet hub, every unique ~404-byte XRPL transaction is delivered **~49 times**. Across the global XRPL Mainnet P2P topology, flood-gossip burns **tens of terabytes per day** in duplicate transaction bytes, inflating hub egress costs, saturating NICs during high-TPS bursts, and creating head-of-line pressure on consensus frames (`TMProposeSet`, `TMValidation`).

### Limitations of Existing `txrr=1` in `XRPLF/rippled`
Verified against `XRPLF/rippled` `develop`:

1. **Disabled by default**: `Config::txReduceRelayEnable` (`src/xrpld/core/Config.h`) defaults to `false`, leaving Mainnet hubs in 100% flood-gossip mode.
2. **High eager-push floor (`20` peers / `25%`)**: Even when enabled, `txReduceRelayMinPeers = 20` and `txRelayPercentage = 25` (`Config.h`, `OverlayImpl::relayChecked`) still eager-push `20–25` full copies on 50–100 peer hubs (vs `k = 4` in `txrr2`).
3. **1,000 ms batch timer**: `OverlayImpl::Timer::onTimer` flushes `sendTxQueue()` only once per second (`1,000 ms`), adding up to a full second of lazy-announcement delay (vs `20 ms / 64 IDs` in `txrr2`).
4. **32-byte raw hashes & unguarded pull**: `TMHaveTransactions` (`mt=63`) sends full 32-byte SHA-512Half hashes (4x larger than needed) and `PeerImp::handleHaveTransactions` pulls missing transactions via `TMGetObjectByHash(otTRANSACTIONS)` without remove-on-pull anti-amplification enforcement.

---

## 3. Specification

### 3.1 Handshake Negotiation (`X-Protocol-Ctl`)
During the `XRPL/2.3` HTTP Upgrade peer handshake, supporting nodes advertise `txrr2=1` in `X-Protocol-Ctl`:

```http
X-Protocol-Ctl: ledgerreplay=1;txrr=1;txrr2=1
```

- `txrr2` is active on a peer link **if and only if both peers** advertise `txrr2=1`.
- Compatibility with `XRPLF/rippled`'s `getFeatureValue()` (`src/xrpld/overlay/detail/Handshake.cpp`, regex `feature + "=([^;\\s]+)"`): `txrr2=1` does not collide with `txrr=1` on unmodified `rippled` nodes.
- If either peer omits `txrr2=1`, the link MUST NOT transmit `mtHAVE_SHORT_TXS` or `mtGET_SHORT_TXS` and falls back to standard `TMTransaction` relay.
- **Important `rippled` interop requirement**: Nodes negotiating `txrr2=1` MUST accept **`mtTRANSACTIONS` (`64`)** on that link even if legacy `txrr=1` (`txReduceRelayEnabled()`) is disabled.

### 3.2 Per-Link Salted 64-Bit Short Transaction IDs
To prevent cross-peer collision grinding and cross-link correlation while cutting announcement overhead by **4x** (32 bytes → 8 bytes):

1. Immediately after TLS handshake completion, both peers derive a link-local 128-bit SipHash key `K_link` from the negotiated 32-byte `Hash256` / `UInt256` TLS session cookie (`sharedValue` in `XRPLF/rippled`'s `makeSharedValue()` in `src/xrpld/overlay/detail/Handshake.cpp`, computed as `SHA-512Half(SHA-512(SSL_get_finished) ^ SHA-512(SSL_get_peer_finished))`):
   ```text
   K_link = SHA-512Half("TXRR2_SHORTID\0" || sharedValue)[0..16]
   ```
2. For any transaction with 32-byte canonical XRPL transaction hash `tx_hash`, its 8-byte link short ID is:
   ```text
   short_id = SipHash-2-4(K_link, tx_hash)   // 64-bit unsigned, little-endian on wire
   ```
3. Because `K_link` is secret and unique per TLS session, an external attacker cannot precompute collisions. Over 10,000 open-ledger transactions on a single link, the accidental birthday collision probability is $< 2.7 \times 10^{-12}$.

### 3.3 Wire Format (`include/xrpl/proto/xrpl.proto`)
Two new overlay message types are assigned immediately after `mtHAVE_TRANSACTIONS = 63` and `mtTRANSACTIONS = 64` (verified unused and unreserved in `XRPLF/rippled` `include/xrpl/proto/xrpl.proto`):

```protobuf
// mtHAVE_SHORT_TXS = 65 (hard max payload: 8 KiB)
// Announces 8-byte per-link salted short IDs of transactions available on this peer.
message TMHaveShortTxs {
    // Packed concatenation of 8-byte little-endian uint64 short IDs.
    // MUST satisfy: short_ids.size() % 8 == 0 && short_ids.size() <= 4096 (max 512 IDs).
    // Empty announcements omit the field on the wire and are ignored by receivers.
    optional bytes short_ids = 1;
}

// mtGET_SHORT_TXS = 66 (hard max payload: 4 KiB)
// Requests full transactions for missing 8-byte short IDs previously announced by this peer.
message TMGetShortTxs {
    // Packed concatenation of 8-byte little-endian uint64 short IDs.
    // MUST satisfy: short_ids.size() % 8 == 0 && short_ids.size() <= 2048 (max 256 IDs).
    // Empty requests omit the field on the wire and are ignored by receivers.
    optional bytes short_ids = 1;
}
```

- Using singular `optional bytes short_ids = 1` satisfies every pre-parse `MessageLimits` / `ProtocolMessage_test` invariant in `XRPLF/rippled` (`src/xrpld/overlay/detail/MessageLimits.h`: no repeated packable scalars, no nested messages, bounded payload).
- Responses to `TMGetShortTxs` MUST use the existing **`mtTRANSACTIONS = 64`** (`TMTransactions`) message.

### 3.4 Hybrid Push-Pull Relay Behavior

When a node validates and accepts a **new, previously unseen** transaction `T` (passing the same structural, signature, and canonical-hash admission checks required for `TMTransaction` relay):

1. **Origin Suppression**: Record `(P_origin, tx_hash)` so `T` is never pushed or announced back to `P_origin`.
2. **Eager-Push Set ($k = 4$ peers)**:
   - Select up to `k = 4` active `txrr2=1` peers (excluding `P_origin` and peers already known to hold `T`):
     - 2 lowest-RTT active peers (minimizes propagation latency),
     - 2 hash-rotated diverse active peers seeded from `tx_hash` (maintains low graph diameter, spreads load uniformly across all peers, and prevents eclipse/delay even if an adversary occupies both lowest-RTT slots).
   - Send full `T` to these `k` peers using 5 ms micro-batched `TMTransactions (64)` (and standard coalesced `TMTransaction` to non-`txrr2` legacy peers) with `TCP_NODELAY`.
   - *(Optional future extension: dynamic Plumtree-style graft/prune adjusting `k` per peer based on pull vs duplicate ratios.)*
3. **Lazy-Announce Set ($N - k$ `txrr2=1` peers)**:
   - For all remaining `txrr2=1` peers (excluding `P_origin` and known holders), compute `short_id = SipHash-2-4(K_link, tx_hash)`, record `(short_id -> tx_hash)` in that peer's bounded announced map (max `2,048` entries, FIFO eviction), and enqueue `short_id` into that peer's `TMHaveShortTxs` batch.
   - Flush each peer's `TMHaveShortTxs` batch every **`20 ms`** or when **`64` IDs** accumulate.
4. **Receiver Deduplication & Pull**:
   - Receivers MUST deduplicate repeated short IDs within a single `TMHaveShortTxs` frame (matching `rippled`'s `RepeatFilter` in `PeerImp::handleHaveTransactions`) and MAY charge a malformed-request fee for intra-frame duplicates.
   - Look up each unique `short_id` in the peer's bounded rotating `known_short_ids` filter (e.g., `4,096` entries, ~32 KiB/peer). Receivers MUST ONLY insert a `short_id` into `known_short_ids` after receiving the actual transaction — never upon receiving `TMHaveShortTxs`.
   - **Hit (~96.5%)**: drop silently (zero reply bytes).
   - **Miss (~3.5%)**: subject to a bounded per-peer `in_flight` map (max `1,024` entries, short TTL e.g. `2s`) and per-peer inbound announcement rate limit (charging resource fees on excessive fake/unfulfilled announcements), batch unseen IDs into `TMGetShortTxs` and send on the bulk outbound lane.
5. **Sender Pull Fulfillment (Strict Anti-Amplification)**:
   - On receiving `TMGetShortTxs`, deduplicate any repeated short IDs in the frame, and for each requested `short_id`:
     - Look up **and remove** `short_id` from that peer's `announced` map. If absent (never announced to this peer, or already pulled), ignore it.
     - Fetch raw `TMTransaction` bytes from the shared bounded recent-tx cache (e.g. `4,096` txs, or `app_.getMasterTransaction().fetchFromCache(hash)` in `rippled`) subject to a per-peer pull rate limiter (`256 KiB` burst / `1 MiB/s` sustained of raw transaction payload bytes). If fulfilling a batch would exceed the remaining token-bucket budget, truncate the response to fit the remaining budget so no single `TMTransactions` reply exceeds the burst cap.
     - Return all resolved transactions in a single `TMTransactions (64)` frame on the bulk outbound lane.
   - Receivers MUST apply the exact same per-transaction validation and resource-manager fee penalties (`fee_`) to each entry in `TMTransactions (64)` as to individual `TMTransaction (30)` frames.

---

## 4. Bandwidth & Latency Analysis

For a **50-peer hub** (`N = 50`), average XRPL tx size **`420 B`**, and **`k = 4`** eager-push peers:

| Metric | Current `rippled` Flood-Gossip | `txrr2=1` (`k = 4` push + `N - 4` lazy short-IDs) | Change |
|---|---:|---:|---:|
| **Wire bytes per tx per 50-peer hub** | `50 × 420 B = 21,000 B` | `4 × 420 B + 46 × 8 B = 2,048 B` | **-90.2%** |
| **Wire bytes per tx per 100-peer hub** | `100 × 420 B = 42,000 B` | `4 × 420 B + 96 × 8 B = 2,448 B` | **-94.1%** |
| **p50 propagation latency** | 1–3 hops | 1–3 hops (`k = 4` lowest-RTT push) | **Unchanged** |
| **Per-peer memory overhead** | — | ~112 KiB/peer (~9 MB at 80 peers) | Bounded |

---

## 5. Security Considerations

1. **Short-ID Collision Grinding & Cross-Link Privacy**: Deriving `K_link` from the TLS 1.3 `sharedValue` (`SHA-512Half("TXRR2_SHORTID\0" || sharedValue)[0..16]`) prevents external attackers from grinding collisions and prevents passive correlation across peer links. Because `known_short_ids` is populated only upon actual transaction receipt (never from `TMHaveShortTxs`), a malicious peer cannot poison a receiver's dedup filter.
2. **Pull Amplification (8 B request → ~420 B response)**: Mitigated by (a) **remove-on-pull announced-set enforcement** (each announced ID can be pulled at most once), and (b) a per-peer `256 KiB` burst / `1 MiB/s` sustained pull token bucket with response truncation.
3. **Fake-Announcement Floods & Withholding**: Bounded per-peer `in_flight` state (`1,024` entries, short TTL), intra-frame duplicate filtering, and per-peer resource-fee accounting cap CPU/memory exposure to fake `TMHaveShortTxs` floods. Because `in_flight` is strictly link-local, a withholding peer can never block a node from pulling the same transaction from any other peer.
4. **Malformed / Oversized Frames & Batch Validation**: `mtHAVE_SHORT_TXS` (> 8 KiB, `len % 8 != 0`, or > 512 IDs) and `mtGET_SHORT_TXS` (> 4 KiB, `len % 8 != 0`, or > 256 IDs) are rejected at pre-parse `MessageLimits` / framing decode. All transactions inside `TMTransactions (64)` undergo the same validation and resource-fee accounting as individual `TMTransaction (30)` frames.
5. **Consensus Isolation**: All `txrr2` messages are classified strictly on the **bulk outbound lane**; `TMProposeSet`, `TMValidation`, `TMPing`, and `TMStatusChange` always preempt them. `txrr2` does not alter consensus rules, tx ordering, or ledger execution.

---

## 6. `XRPLF/rippled` Implementation Scope (~500–650 LOC)

Verified directly against `XRPLF/rippled` `develop` (`src/xrpld/overlay/` and `include/xrpl/proto/xrpl.proto`). Zero consensus files or third-party dependencies are required:

| `rippled` File / Area | Est. LOC | Changes |
|---|---:|---|
| `include/xrpl/proto/xrpl.proto` | ~20 | Add `mtHAVE_SHORT_TXS = 65`, `mtGET_SHORT_TXS = 66`, `TMHaveShortTxs`, `TMGetShortTxs` |
| `src/xrpld/overlay/detail/MessageLimits.h` | ~20 | Add `MessageLimits<TMHaveShortTxs>` (8 KiB) & `MessageLimits<TMGetShortTxs>` (4 KiB) |
| `src/xrpld/overlay/detail/Handshake.{h,cpp}` | ~20 | Advertise & parse `txrr2=1` in `X-Protocol-Ctl` alongside `txrr=1` |
| `SipHash-2-4` + `K_link` helper | ~55 | Derive `K_link` from existing `sharedValue` (`makeSharedValue()`) + standalone 40-line SipHash-2-4 |
| `src/xrpld/overlay/detail/PeerImp.{h,cpp}` | ~250–320 | Per-peer `announced` map (2,048, remove-on-pull), `knownShortIds` filter (4,096), 20 ms / 64-ID flush, pull token bucket, `onMessage(TMHaveShortTxs)` / `onMessage(TMGetShortTxs)`, allow `TMTransactions (64)` when `txrr2=1` is negotiated |
| `src/xrpld/overlay/detail/OverlayImpl.{h,cpp}` | ~150–200 | Hybrid `k = 4` eager push (2 lowest-RTT + 2 rotated) + lazy short-ID fanout to `N - k` `txrr2` peers; reuse `app_.getMasterTransaction().fetchFromCache(hash)` |
| **Production C++ Total** | **~515–635** | Plus ~200–300 LOC of unit & wire-vector tests in `src/test/overlay/` |

---

## 7. Backwards Compatibility

- **100% opt-in and backward compatible**: Negotiated via `X-Protocol-Ctl: txrr2=1` in the existing `XRPL/2.3` upgrade handshake.
- Unmodified `rippled` nodes continue operating with zero changes and receive standard `TMTransaction` frames.
- No amendment, no ledger format change, and no RPC change required.

---

## 8. Reference Implementation & Live Mainnet Trial

- **Reference Implementation**: Challenger XRPL (`LJ-XRPL/challenger`, `crates/xrpl-overlay` — ~600 LOC, zero external crates, pure-Rust SipHash-2-4, 281 passing unit / wire-vector / integration tests).
- **Live Mainnet Interoperability (2026-12-21)**:
  - Deployed across Challenger Mainnet Validator (45 peers), EU Mega-Hub (84 peers), and 5 global light relays (`eu`, `us-east`, `us-west`, `apac`, `gcc`) alongside unmodified mainnet `rippled` peers with **0 disconnects**.
  - On `challenger-megahub-eu1` (`txrr2_peers: 6`, `84` total peers), the first ~3 minutes after crossing `k = 4` transmitted **`18,104` compact 8-byte short IDs** (`144.8 KB` on wire vs `~7.2 MB` as full `TMTransaction`s — **~98% savings** on the lazy links), while lowest-RTT peers (`challenger-mainnet`) stayed on the eager-push fast path with zero added latency.
  - Live telemetry: https://challenger.sh/gossip
