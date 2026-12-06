# xrpl-light-relay

A stateless, untrusted XRPL peer-to-WebSocket relay for **Challenger Light**.

Browsers cannot open raw `XRPL/2.3` TLS peer sockets. `xrpl-light-relay` bridges that gap without asking the client to trust it: it dials public XRPL hubs using `xrpl-overlay`, forwards raw `TMValidation`, `TMManifest`, and `LedgerHeader` bytes over `/ws`, and proxies `TMProofPathRequest` / `TMProofPathResponse` SHAMap Merkle proof lookups on demand. Every signature, quorum check, and Merkle path is verified locally inside the user's browser in Rust/WASM.

## Run locally

```bash
cargo run --release -p xrpl-light-relay -- \
  --listen 0.0.0.0:8080 \
  --network testnet \
  --static-dir light
```

Then open `http://<your-host>:8080/` on your phone (or put it behind Caddy/Cloudflare for `https://` / `wss://`).

## Run with Docker

Build from the repository root:

```bash
docker build -f crates/xrpl-light-relay/Dockerfile -t challenger-light-relay .
docker run --rm -p 8080:8080 challenger-light-relay --network mainnet --static-dir /srv/light
```

## Endpoints

| Path | Purpose |
|---|---|
| `GET /ws` | WebSocket stream of raw `TMValidation`, `TMManifest`, `LedgerHeader`, and on-demand `proof_req` / `proof_res` |
| `GET /rpc` | Rippled-compatible JSON-RPC WebSocket (`subscribe: ["ledger"]`, `account_info`, `fee`, `server_info`, `ledger_closed`, `ledger_current`, `submit`, `ping`) |
| `GET /unl` | Cached raw signed UNL JSON from the network publisher (avoids browser CORS; verified in WASM) |
| `GET /health` | JSON telemetry (`peers`, `clients`, `validations_relayed`, `proofs_served`, `proof_cache_hits`, `proof_coalesced`, `proof_hedged`, `proof_peer_timeouts`, `submit_preflight_rejected`, `submit_hub_forwarded`, `rpc_telemetry`, `latest_ledger_seq`) |
| `GET /*` | Optional static Challenger Light PWA files when `--static-dir` is set |

## Proof Routing & Edge Submit Pre-Flight

- **Peer EWMA + 300ms / 700ms Hedged Proofs:** Ranks peers by live RTT EWMA and timeout backoff (always prioritizing configured/local hub peers like `challenger-*-hub`), hedging slow `TMGetLedger` requests to a 2nd peer at 300ms and 3rd peer at 700ms — first Merkle-verified reply wins.
- **Immutable `tx` Proof Cache & Top-64 Pre-Warmer:** Dedicated 600s / 4,096-entry LRU cache for immutable `LmTransaction` proofs (never evicted on tip advance), plus top-64 hot-account pre-warming on each quorum close.
- **Edge `submit` Pre-Flight & Hub Fast-Path:** Validates canonical `STObject`, Ed25519/secp256k1 signatures (`temBAD_SIGNATURE`), fee (`telINSUF_FEE_P`), `LastLedgerSequence` (`tefMAX_LEDGER`), and proof-assisted `AccountRoot` sequence/balance (`tefPAST_SEQ`, `terPRE_SEQ`, `tecUNFUNDED_PAYMENT`) at the edge. When `--submit-rpc <URL>` is set, forwards `submit` to the paired hub RPC for exact tentative `engine_result` with automatic P2P fallback.

## Flags

- `--listen <ADDR>` — HTTP/WS bind address (default `0.0.0.0:8080`)
- `--network <mainnet|testnet|devnet>` — selects default hubs, network ID, and UNL publisher (default `testnet`)
- `--peer <HOST:PORT>` — custom XRPL hub(s) to dial (repeatable; local/configured hubs prioritized for proofs)
- `--submit-rpc <URL>` — optional local Challenger/rippled HTTP JSON-RPC URL for `submit` pre-flight fast-path (falls back to P2P broadcast if unreachable)
- `--unl-url <URL>` / `--publisher-key <HEX>` — override UNL publisher
- `--static-dir <DIR>` — serve the Challenger Light PWA alongside `/ws`
- `--max-clients <N>` — concurrent WebSocket client cap (default `256`)
- `--max-proofs-per-min <N>` — per-IP proof request rate limit (default `60`)
