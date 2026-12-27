# xrpl-light-client (`challenger-light`)

A standalone, **truly trustless local XRPL JSON-RPC server** (`http://127.0.0.1:5005`) for laptops and desktops.

`challenger-light` dials public XRPL hubs directly over `XRPL/2.3` TLS (zero relay required, zero database, zero keys), verifies the signed UNL, every validator's `VAL\0` signature, 80% UNL quorum, `LWR\0` ledger headers, and 16-way SHAMap Merkle proofs locally via [`xrpl-light-core`](../xrpl-light-core), and exposes a standard `xrpld`-compatible JSON-RPC endpoint on loopback.

If any remote peer lies about a single drop of XRP, `challenger-light` rejects the SHAMap proof and refuses to return forged data.

## Install & Run (1 command, any folder)

```bash
cargo install --git https://github.com/LJ-XRPL/challenger xrpl-light-client
challenger-light
```

Defaults to `--network mainnet --rpc 127.0.0.1:5005`. Then point `curl`, `xrpl.js`, or any wallet at `http://127.0.0.1:5005`:

```bash
curl -s http://127.0.0.1:5005/ \
  -d '{"method":"account_info","params":[{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"}]}'
```

## Supported JSON-RPC methods
- `server_info` — quorum-validated ledger tip, connected hubs, verified `VAL\0` / `PRP\0` signature counts, live consensus round, and `stateless_proposer` status
- `ledger` — quorum-verified `LedgerHeader` (`ledger_index`, `ledger_hash`, `account_hash`, `transaction_hash`, `total_coins`)
- `account_info` — locally verified 16-way SHAMap Merkle proof for `AccountRoot` (`Balance`, `Sequence`, `OwnerCount`, `Flags`)
- `ledger_entry` — locally verified 16-way SHAMap Merkle proof for any 32-byte `index` keylet
- `tx` — locally verified 16-way SHAMap `transaction_hash` inclusion proof for transaction finality
- `tx_set` — raw transaction and metadata bytes for one quorum-validated ledger (`tx_blob` and `meta_blob` hex; local JSON-RPC and `--wallet-ws` only)
- `submit` — broadcast a pre-signed `tx_blob` directly to connected XRPL P2P hubs (`TMTransaction`)
- `verify_witness` — verify a stateless state transition (`base_account_hash`, `LiAsNode` `proofs`, `mutations`, `expected_post_account_hash`) in memory via `xrpl_shamap::SparseSHAMap`

## On-Device Stateless Proposing & Shadow Validation (Zero Third-Party Hub, 0 GB DB)

```bash
# Propose candidate tx_sets (PRP\0) directly from your device's P2P mempool:
challenger-light --stateless-propose
# Optional deterministic 32-byte Ed25519 proposer seed:
challenger-light --stateless-propose --proposer-seed <64-hex-chars>

# Shadow stateless validator (execute closed ledgers via xrpl-tx-engine + SparseSHAMap):
challenger-light --stateless-verify
```

- **`--stateless-propose`**: Collects live `TMTransaction`s directly from connected XRPL P2P peers into a bounded on-device mempool, builds a canonical `SHAMapKind::TransactionNoMeta` candidate `tx_set` on each 80% UNL quorum close, signs a `TMProposeSet` (`PRP\0`) on-device, and broadcasts it directly to peers.
- **`--stateless-verify`**: Fetches closed ledger `tx_set`s (`TMGetLedger(LiTxNode)`), executes transactions through `xrpl-tx-engine` backed by a lazy `SparseSHAMap` `ReadView` (`LiAsNode` proofs + `succ` witness traversal), and verifies the computed `LWR\0` `ledger_hash` bit-for-bit against the 80% UNL quorum hash.
- `challenger-light` never blind-signs `STValidation` (`VAL\0`) votes.

## Built-in Mesh Relay Serving (`--join-mesh`)

Share your light node's bandwidth directly with the global Challenger Mesh (`wss://mesh.lukejudges.com/`) without running a separate relay binary:

```bash
challenger-light --join-mesh \
  --mesh-listen 0.0.0.0:8080 \
  --mesh-url https://relay.yourdomain.com \
  --mesh-region eu-central
```

- Serves `GET /health`, `GET /ready`, `GET /rpc` (WebSocket with live `ledgerClosed` stream), and `POST /rpc` using the already-running `ClientState` (zero duplicate P2P connections, bounded 1,000 global / 64 per-IP concurrent WS clients).
- When `--mesh-url https://...` is set, heartbeats every 60s to `https://challenger.lukejudges.com/api/mesh/register` so the Mini-Jev geo-bandit automatically routes nearby users to your node.

## Interactive TUI & Unified Hotkeys (shared with `challenger tui`)

| Key | Action |
|---|---|
| `g` | **Node Arcade** — 4 pure-Rust ANSI games (`1` Chain Runner / Snake, `2` Mempool Drop / Tetris, `3` Quorum Breaker / Breakout, `4` Sybil Invaders / Space Invaders) with live top HUD & high scores (`~/.challenger/arcade_scores.json`) |
| `r` | **Run / Stop Mesh Relay live** on `--mesh-listen` (default `0.0.0.0:8080`) with a live Mesh Relay Performance card (`clients`, `rpcs`, `errs`, `p50/p95 ms`, `proofs`, heartbeat status) |
| `m` | **Mesh Relay Fleet Performance** panel on `challenger tui` (all regional & community relays from `/network.json`) |
| `t` | Cycle color theme (`Pitwall Emerald`, `Amber CRT`, `Synthwave Neon`, `Paper Pro Mono`) |
| `s` | Toggle compact / expanded stats (or Scope oscilloscope on `challenger tui`) |
| `u` | UNL Validators overlay |
| `n` | Peers & Mesh Network overlay |
| `l` | Leaderboard focus (or Logs on `challenger tui`) |
| `p` / `f` | Pause / Resume · Force refresh (`Space` / `f`) |
| `h` / `?` | Help hotkey legend |
| `Esc` / `q` | Close overlay · Clean quit |
