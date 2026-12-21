<pre>
  xls: draft
  title: Adaptive Push-Pull Compact Transaction Gossip (txrr2)
  description: Hybrid push-pull P2P transaction relay using per-link salted 8-byte short IDs to cut XRPL Mainnet duplicate transaction gossip bandwidth by ~90% with zero consensus changes.
  author: Luke Judges (@LJ-XRPL)
  proposal-from: https://github.com/LJ-XRPL/challenger/blob/main/docs/design/XLS-COMPACT-TX-GOSSIP.md
  status: Proposal
  category: System
  created: 2026-12-21
</pre>

# Adaptive Push-Pull Compact Transaction Gossip (`txrr2`)

## 1. Abstract

Live P2P telemetry from XRPL Mainnet hubs shows that **96.4%–96.7%** of all inbound `TMTransaction` traffic on a well-connected node is redundant duplicate data — wasting **~860 MB/hr to 1.24 GB/hr (~890 GB/month) per node** in duplicate inbound bandwidth, TLS decryption, and framing overhead.

This **System** XLS specifies **`txrr2`**, a backward-compatible, hybrid push-pull compact transaction gossip extension for the XRPL overlay (`XRPL/2.3+`, negotiated via `X-Protocol-Ctl: txrr2=1`). By combining:

1. **Bounded eager push** (`k = 4` peers: 2 lowest-RTT + 2 rotated random peers) via 5 ms micro-batched `TMTransactions` (`mt=64`), and
2. **Lazy 8-byte per-link salted short-ID announcements** (`TMHaveShortTxs`, `mt=65`) with on-demand batch pulls (`TMGetShortTxs`, `mt=66` → `TMTransactions`, `mt=64`) to the remaining `N - k` peers,

`txrr2` eliminates **~90% of XRPL Mainnet P2P transaction bandwidth** (and up to **94%** on 100-peer mega-hubs) while preserving sub-50 ms p50 propagation latency, requiring **zero ledger amendments or consensus changes**, and degrading transparently to legacy `rippled` peers.

---

## 2. Motivation & Empirical Mainnet Evidence

Measured directly at the peer socket boundary (`xrpl-overlay` peer-edge deduplication filter) on two independent XRPL Mainnet nodes on 2026-12-21 (live public feed: https://challenger.sh/gossip):

| Node | Active TLS 1.3 Peers | Window | Unique `TMTransaction` RX | Duplicate `TMTransaction` RX | Duplicate Ratio | Unique Rate | Wasted Duplicate Rate |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Mainnet Validator** | 46 | 50 min (`3,013s`) | `99,450` | `2,914,963` | **96.70%** | `43.8 MB/hr` | **`1,236.7 MB/hr`** (~`890 GB/mo`) |
| **EU Mega-Hub (Falkenstein)** | 49 | 3.5 min (`209s`) | `6,614` | `177,919` | **96.42%** | `35.2 MB/hr` | **`861.6 MB/hr`** (~`620 GB/mo`) |

Every unique ~420-byte XRPL transaction is delivered **~28–30 times** to a 46–50 peer node (and **50+ times** to 80–100 peer mega-hubs). Across the global XRPL Mainnet P2P topology, flood-gossip burns **tens of terabytes per day** in duplicate transaction bytes, inflating hub egress costs, saturating NICs during high-TPS bursts, and creating head-of-line pressure on consensus frames (`TMProposeSet`, `TMValidation`).

### Limitations of Existing `txrr=1` (`mtHAVE_TRANSACTIONS = 63`)
1. **High eager-push fanout & slow squelch convergence**: Legacy `rippled` peers continue flooding full `TMTransaction` blobs to most peers; squelching resets on peer churn and does not prevent burst floods.
2. **32-byte raw hashes**: `TMHaveTransactions` transmits full 32-byte SHA-512Half hashes (4x larger than required for per-link deduplication).
3. **No short-ID batch pull**: Missing transactions cannot be pulled in a compact batch by short ID.
4. **Unbatched single-tx writes**: Sending individual `TMTransaction` frames incurs per-tx protobuf framing, TLS record, and syscall overhead.

---

## 3. Specification

### 3.1 Handshake Negotiation (`X-Protocol-Ctl`)
During the `XRPL/2.3` HTTP Upgrade peer handshake, supporting nodes advertise `txrr2=1` in `X-Protocol-Ctl`:

```http
X-Protocol-Ctl: ledgerreplay=1;txrr=1;txrr2=1
```

- `txrr2` is active on a peer link **if and only if both peers** advertise `txrr2=1`.
- If either peer omits `txrr2=1`, the link MUST NOT transmit `mtHAVE_SHORT_TXS` or `mtGET_SHORT_TXS` and falls back to standard `TMTransaction` / `TMTransactions` relay.

### 3.2 Per-Link Salted 64-Bit Short Transaction IDs
To prevent cross-peer collision grinding and cross-link correlation while cutting announcement overhead by **4x** (32 bytes → 8 bytes):

1. Immediately after TLS handshake completion, both peers derive a link-local 128-bit SipHash key `K_link` from the negotiated 32-byte `Hash256` TLS session cookie (`session_cookie = SHA-512Half(tls_finished_shared_value)`):
   ```text
   K_link = SHA-512Half("TXRR2_SHORTID\0" || session_cookie)[0..16]
   ```
2. For any transaction with 32-byte canonical XRPL transaction hash `tx_hash`, its 8-byte link short ID is:
   ```text
   short_id = SipHash-2-4(K_link, tx_hash)   // 64-bit unsigned, little-endian on wire
   ```
3. Because `K_link` is secret and unique per TLS session, an external attacker cannot precompute collisions. Over 10,000 open-ledger transactions on a single link, the accidental birthday collision probability is $< 2.7 \times 10^{-12}$.

### 3.3 Wire Format (Protobuf)
Two new overlay message types are assigned immediately after `mtHAVE_TRANSACTIONS = 63` and `mtTRANSACTIONS = 64`:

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

Responses to `TMGetShortTxs` MUST use the existing **`mtTRANSACTIONS = 64`** (`TMTransactions`) message.

### 3.4 Hybrid Push-Pull Relay Behavior

When a node validates and accepts a **new, previously unseen** transaction `T` (from local RPC `submit` or peer `P_origin`):

1. **Origin Suppression**: Record `(P_origin, tx_hash)` so `T` is never pushed or announced back to `P_origin`.
2. **Eager-Push Set ($k = 4$ peers)**:
   - Select up to `k = 4` active `txrr2=1` peers (excluding `P_origin` and peers already known to hold `T`):
     - 2 lowest-RTT active peers (minimizes propagation latency),
     - 2 hash-rotated diverse active peers seeded from `tx_hash` (maintains low graph diameter and spreads load uniformly across all peers on every ledger).
   - Send full `T` to these `k` peers using 5 ms micro-batched `TMTransactions (64)` (and standard coalesced `TMTransaction` to non-`txrr2` legacy peers) with `TCP_NODELAY`.
3. **Lazy-Announce Set ($N - k$ `txrr2=1` peers)**:
   - For all remaining `txrr2=1` peers (excluding `P_origin` and known holders), compute `short_id = SipHash-2-4(K_link, tx_hash)`, record `(short_id -> tx_hash)` in that peer's bounded announced map (max `2,048` entries, FIFO eviction), and enqueue `short_id` into that peer's `TMHaveShortTxs` batch.
   - Flush each peer's `TMHaveShortTxs` batch every **`20 ms`** or when **`64` IDs** accumulate.
4. **Receiver Deduplication & Pull**:
   - On receiving `TMHaveShortTxs`, look up each `short_id` in the peer's bounded rotating short-ID dedup filter (e.g., `4,096` entries, ~32 KiB/peer).
   - **Hit (~96.5%)**: drop silently (zero reply bytes).
   - **Miss (~3.5%)**: if not already in-flight on this peer link (per-peer bounded in-flight dedup since short IDs are link-local), batch into `TMGetShortTxs` and send on the bulk outbound lane.
5. **Sender Pull Fulfillment (Strict Anti-Amplification)**:
   - On receiving `TMGetShortTxs`, for each requested `short_id`:
     - Look up **and remove** `short_id` from that peer's `announced` map. If absent (never announced to this peer, or already pulled), ignore it.
     - Fetch raw `TMTransaction` bytes from the shared bounded recent-tx cache (e.g. `4,096` txs) subject to a per-peer pull rate limiter (`256 KiB` burst / `1 MiB/s` sustained of raw transaction payload bytes).
     - Return all resolved transactions in a single `TMTransactions (64)` frame on the bulk outbound lane.

---

## 4. Bandwidth & Latency Analysis

For a **50-peer hub** (`N = 50`), average XRPL tx size **`420 B`**, and **`k = 4`** eager-push peers:

| Metric | Current `rippled` Flood-Gossip | `txrr2=1` (`k = 4` push + `46` lazy short-IDs) | Change |
|---|---:|---:|---:|
| **Wire bytes per tx per hub** | `50 × 420 B = 21,000 B` | `4 × 420 B + 46 × 8 B = 2,048 B` | **-90.2%** |
| **Inbound waste on 46-peer node** | **`1,236.7 MB/hr`** (~890 GB/mo) | **~`120 MB/hr`** (~86 GB/mo) | **~10x lower** |
| **100-peer mega-hub bytes/tx** | `42,000 B` | `2,448 B` | **-94.1%** |
| **p50 propagation latency** | 1–3 hops | 1–3 hops (`k = 4` lowest-RTT push) | **Unchanged** |
| **Per-peer memory overhead** | — | ~112 KiB/peer (~9 MB at 80 peers) | Bounded |

---

## 5. Security Considerations

1. **Short-ID Collision Grinding**: Prevented by deriving `K_link` from the TLS 1.3 finished cookie (`SHA-512Half("TXRR2_SHORTID\0" || tls_shared_value)[0..16]`).
2. **Pull Amplification (8 B request → ~420 B response)**: Mitigated by two independent defenses: (a) **remove-on-pull announced-set enforcement** (a peer can only pull IDs this node explicitly announced to it, at most once), and (b) a per-peer `256 KiB` burst / `1 MiB/s` sustained pull token bucket.
3. **Malformed / Oversized Frames**: `mtHAVE_SHORT_TXS` (> 8 KiB or `len % 8 != 0` or > 512 IDs) and `mtGET_SHORT_TXS` (> 4 KiB or `len % 8 != 0` or > 256 IDs) are rejected at framing/decode before touching application state.
4. **Consensus Isolation**: All `txrr2` messages are classified strictly on the **bulk outbound lane**; `TMProposeSet`, `TMValidation`, `TMPing`, and `TMStatusChange` always preempt them. `txrr2` does not alter consensus rules, tx ordering, or ledger execution.

---

## 6. Backwards Compatibility

- **100% opt-in and backward compatible**: Negotiated via `X-Protocol-Ctl: txrr2=1` in the existing `XRPL/2.3` upgrade handshake.
- Unmodified `rippled` nodes continue operating with zero changes and receive standard `TMTransaction` frames.
- No amendment, no ledger format change, and no RPC change required.

---

## 7. Reference Implementation & Live Mainnet Testing

- **Reference Implementation**: Challenger XRPL (`LJ-XRPL/challenger`, `crates/xrpl-overlay` — ~600 LOC, zero external dependencies).
- **Live Mainnet Trial**: Deployed on Challenger Mainnet Validator (`2.31.61.63`) ↔ EU Mega-Hub (`5.75.134.50`) + 5-region Challenger Mesh; live telemetry published at https://challenger.sh/gossip.
- *(Live Challenger ↔ Challenger `txrr2=1` mainnet trial numbers to be appended immediately after rollout verification.)*
