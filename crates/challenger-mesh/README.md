# `challenger-mesh`

Standalone Rust directory and active health-prober service for the Challenger XRPL light-client mesh.

It serves the canonical `challenger-network-v1` directory (`GET /network.json`), accepts Ed25519-signed operator registrations (`POST /register`), actively probes each registered node's `/health` endpoint over HTTPS on a configurable interval, and exposes `/health` and private-only Prometheus `/metrics`.

## Building & Testing

`challenger-mesh` has its own `[workspace]` table so it builds and tests independently:

```bash
cargo test --manifest-path crates/challenger-mesh/Cargo.toml
cargo build --release --manifest-path crates/challenger-mesh/Cargo.toml
```

## CLI Flags

```text
--listen <ADDR>                     Listen address (default: 127.0.0.1:8090)
--network <mainnet|testnet|devnet>  XRPL network (default: mainnet)
--seed-file <PATH>                  Optional JSON array of seed nodes
                                    (defaults to eu-hetzner-primary -> https://light.lukejudges.com)
--probe-interval-secs <N>           Background health-probe interval in seconds (default: 15)
```

Gracefully shuts down on `SIGINT` and `SIGTERM`.

## Endpoints

### `GET /network.json`

Optional query parameters: `?tier=free|x402&region=<region>`.

Returns nodes sorted healthy-first (then highest `latest_ledger_seq`, then `id`) with headers:

- `Access-Control-Allow-Origin: *`
- `Cache-Control: public, max-age=15, s-maxage=30`
- `X-Content-Type-Options: nosniff`

```json
{
  "ok": true,
  "schema": "challenger-network-v1",
  "network": "mainnet",
  "generated_at": 1764920000,
  "ttl_secs": 300,
  "local_ws_default": "ws://127.0.0.1:6006",
  "nodes": []
}
```

### `POST /register`

- Requires `Content-Type: application/json`, body capped at **8 KiB**.
- Directory capacity capped at **256** nodes.
- Re-registering an existing `id` with the **same** `pub_key_hex` updates metadata in-place (preserving health telemetry). Attempting to register an existing `id` with a **different** `pub_key_hex` returns `403 Forbidden`.
- `timestamp` must be within `±300s` of server wall-clock time (`400 Bad Request` otherwise).
- Strict SSRF guard: `url` (and `x402.facilitator_url` when present) must be `https://` with a public host; `localhost`, `*.local`, `*.internal`, loopback, private, link-local, and CGNAT IP ranges are rejected (`400 Bad Request`).
- `sig_hex` must be a valid 64-byte Ed25519 signature by `pub_key_hex` (32-byte raw Ed25519 public key) over the canonical string:

```text
challenger-mesh-v1|{id}|{url}|{region}|{tier}|{timestamp}
```

Example payload:

```json
{
  "id": "us-east-relay-1",
  "url": "https://relay-us.example.com",
  "region": "us-east",
  "kind": "relay",
  "tier": "x402",
  "x402": {
    "pay_to": "rExampleAddress...",
    "price_drops": 1000,
    "asset": "XRP",
    "facilitator_url": "https://x402.example.com"
  },
  "capabilities": ["validations", "proofs", "unl", "submit"],
  "pub_key_hex": "<64-hex-chars>",
  "timestamp": 1764920000,
  "sig_hex": "<128-hex-chars>"
}
```

### `GET /health`

Returns:

```json
{
  "status": "ok",
  "service": "challenger-mesh",
  "total_nodes": 1,
  "healthy_nodes": 1
}
```

### `GET /metrics`

Restricted to loopback and private/CGNAT source IPs (`403 Forbidden` for public IPs). Exports:

- `challenger_mesh_nodes_total`
- `challenger_mesh_nodes_healthy`
- `challenger_mesh_nodes_x402`
- `challenger_mesh_probe_cycles_total`

## Docker

```bash
docker build -t challenger-mesh crates/challenger-mesh
docker run --rm -p 8090:8090 challenger-mesh
```
