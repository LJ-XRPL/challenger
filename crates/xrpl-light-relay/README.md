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
| `GET /unl` | Cached raw signed UNL JSON from the network publisher (avoids browser CORS; verified in WASM) |
| `GET /health` | JSON telemetry (`peers`, `clients`, `validations_relayed`, `proofs_served`, `latest_ledger_seq`) |
| `GET /*` | Optional static Challenger Light PWA files when `--static-dir` is set |

## Flags

- `--listen <ADDR>` — HTTP/WS bind address (default `0.0.0.0:8080`)
- `--network <mainnet|testnet|devnet>` — selects default hubs, network ID, and UNL publisher (default `testnet`)
- `--peer <HOST:PORT>` — custom XRPL hub(s) to dial (repeatable)
- `--unl-url <URL>` / `--publisher-key <HEX>` — override UNL publisher
- `--static-dir <DIR>` — serve the Challenger Light PWA alongside `/ws`
- `--max-clients <N>` — concurrent WebSocket client cap (default `256`)
- `--max-proofs-per-min <N>` — per-IP proof request rate limit (default `60`)
