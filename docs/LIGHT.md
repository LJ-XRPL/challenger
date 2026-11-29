# Challenger Light

![Challenger Light — Bonneville pitwall at dusk](assets/challenger-light-hero.jpg)

**Challenger Light** lets anyone verify the XRP Ledger directly on their phone—no app store, no full node, and **zero trust in the server feeding it bytes**.

A tiny, stateless open-source relay (`xrpl-light-relay`) dials public XRPL hubs over `XRPL/2.3` TLS and streams raw binary peer frames over WebSocket. Inside the phone's browser, a Web Worker running **290 KB of Rust compiled to WebAssembly** (`xrpl-light-wasm`) executes the real `xrpl-crypto`, `xrpl-codec`, and `xrpl-shamap` crates to verify every signature, quorum threshold, ledger header hash, and 16-way SHAMap Merkle proof locally.

> **Status: experimental.**
> Verified against live XRPL testnet (`s.altnet.rippletest.net:51235` / `xrpld`) and local unit tests. No external security audit has been performed. Do not use it to authorize real-value mainnet transfers.

---

## Architecture & Trust Boundary

Browsers cannot open raw TCP/TLS sockets or call OpenSSL's `SSL_get_finished` for the `XRPL/2.3` peer handshake. Challenger Light solves this by splitting **transport** (untrusted, stateless relay) from **verification** (trusted, on-device WASM):

```mermaid
flowchart LR
  subgraph XRPL["Public XRPL Network"]
    hub1["XRPL Hub 1<br/>XRPL/2.3 TLS"]
    hub2["XRPL Hub 2<br/>XRPL/2.3 TLS"]
    unl["UNL Publisher<br/>vl.ripple.com / altnet"]
  end

  subgraph Relay["xrpl-light-relay (Untrusted · Stateless)"]
    ov["xrpl-overlay<br/>OverlayManager"]
    ws["Axum HTTP/WS<br/>/ws · /unl · /health"]
    ov --> ws
  end

  subgraph Phone["Phone Browser (Trusted · Local CPU)"]
    ui["Mobile PWA<br/>light/index.html"]
    wk["Web Worker<br/>xrpl-light-wasm (290 KB)"]
    ui <--> wk
  end

  hub1 <-->|"TMValidation · TMLedgerData<br/>TMProofPathReq/Res"| ov
  hub2 <--> ov
  unl -->|"Signed UNL JSON"| ws
  ws <-->|"wss:// (raw hex frames)"| ui
```

ASCII fallback:

```text
  XRPL Hubs (XRPL/2.3 TLS)            UNL Publisher (HTTPS)
            |                                   |
            v                                   v
  +-------------------------------------------------------+
  |  xrpl-light-relay  (UNTRUSTED · ZERO KEYS · NO DB)    |
  |  xrpl-overlay  -->  /ws  /unl  /health  / (PWA)       |
  +-------------------------------------------------------+
                            | wss:// (raw binary frames)
  ==========================|==============================  TRUST BOUNDARY
                            v
  +-------------------------------------------------------+
  |  Phone Browser Web Worker  (TRUSTED · LOCAL CPU)      |
  |  xrpl-light-wasm = xrpl-crypto + xrpl-codec + shamap  |
  |  Verifies: UNL -> MNF\0 -> VAL\0 -> 80% -> LWR\0      |
  |            -> 16-way SHAMap Merkle proof              |
  +-------------------------------------------------------+
```

---

## Five Cryptographic Checks Run On Your Phone

Every byte from the relay is treated as hostile until `xrpl-light-wasm` proves it:

1. **Signed UNL Publisher & Manifests (`MNF\0`)**
   The browser pins the publisher's 33-byte master public key (e.g. Ripple mainnet/testnet/devnet). When `/unl` arrives, WASM verifies the publisher's `MNF\0` manifest signature, verifies the UNL blob signature, checks `effective <= now < expiration`, and verifies each validator's master-to-ephemeral `MNF\0` manifest.
2. **Live Validator Signatures (`VAL\0`)**
   Each raw `STValidation` from `TMValidation` is decoded with `xrpl-codec` and cryptographically checked (`secp256k1` or `Ed25519` over `VAL\0 || signing_digest`) with `xrpl-crypto`. Ephemeral signing keys are resolved to their UNL master key via verified manifests.
3. **80% UNL Quorum ("The Return Pass")**
   Unique verified UNL validator signatures are counted per `LedgerHash`. A ledger is marked quorum-validated only when count reaches `ceil(4 * N / 5)` (80% of the verified UNL).
4. **Ledger Header Hash Chain (`LWR\0`)**
   Each 118-byte `LedgerHeader` is decoded and its canonical `SHA-512Half("LWR\0" || header_body)` is recomputed locally by `xrpl-shamap`. It is linked to `parent_hash` and matched against the quorum-validated ledger hashes.
5. **16-Way SHAMap Merkle Proof (`AccountRoot`)**
   When you verify an XRPL `r...` address, your phone derives its 32-byte `AccountRoot` keylet (`SHA-512Half(0x00 || 'a' || account_id)`), requests a `TMProofPathRequest` from the relay, and runs `xrpl_shamap::SHAMapProof::verify` from the terminal leaf up to `header.account_hash`—proving either the exact `AccountRoot` balance/sequence or cryptographic non-existence.

---

## Quick Start

### 1. Run locally (relay + phone PWA in one command)

From the root of `xrpl-rs`:

```bash
cargo run --release -p xrpl-light-relay -- \
  --listen 0.0.0.0:8080 \
  --network testnet \
  --static-dir light
```

Open `http://<your-lan-or-tailscale-ip>:8080/` on your phone.

### 2. Run with Docker (self-host your own relay)

Anyone can run their own open-source relay in two commands:

```bash
docker build -f crates/xrpl-light-relay/Dockerfile -t challenger-light-relay .
docker run --rm -p 8080:8080 challenger-light-relay \
  --network mainnet \
  --static-dir /srv/light
```

Put it behind **Caddy**, **Cloudflare Tunnel**, or **nginx** to terminate TLS (`https://` and `wss://`) so mobile Safari and Chrome enable PWA install and secure WebSockets:

```caddyfile
light.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

### 3. Rebuild the WASM package from source

If you modify `xrpl-crypto`, `xrpl-codec`, `xrpl-shamap`, or `crates/xrpl-light-wasm`:

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack   # or use the official wasm-pack installer

cd crates/xrpl-light-wasm
wasm-pack build --target web --out-dir ../../light/pkg
```

This outputs the optimized `light/pkg/xrpl_light_wasm_bg.wasm` (~290 KB) and ES module glue consumed by `light/worker.js`.

---

## Bring Your Own Relay

Challenger Light never locks users to a single server:

- **URL parameter**: Open `https://your-host/?relay=wss://relay.example.com` to connect directly to any community or self-hosted relay.
- **In-app switcher**: Open the **Bring Your Own Relay** drawer at the bottom of the PWA to switch relays on the fly (persisted in `localStorage`).

### Relay CLI reference

| Flag | Default | Description |
|---|---|---|
| `--listen <ADDR>` | `0.0.0.0:8080` | HTTP & WebSocket bind address |
| `--network <NET>` | `testnet` | `mainnet`, `testnet`, or `devnet` (sets default hubs, `Network-ID`, UNL URL, and pinned publisher key) |
| `--peer <HOST:PORT>` | Network hub | XRPL hub(s) to dial over `XRPL/2.3` TLS (repeatable) |
| `--unl-url <URL>` | Network UNL | Override signed UNL publisher HTTPS endpoint |
| `--publisher-key <HEX>` | Network key | Override pinned 33-byte UNL publisher master key |
| `--static-dir <DIR>` | *(none)* | Serve the static Challenger Light PWA (`light/`) on `/` |
| `--max-clients <N>` | `4096` | Maximum concurrent WebSocket clients |
| `--max-proofs-per-min <N>` | `60` | Per-IP rate limit for `proof_req` messages |
| `--max-peers <N>` | `6` | Maximum outbound XRPL hub connections (tops up via `mtENDPOINTS` discovery) |

---

## Wire Protocol (`/ws`, `/unl`, `/health`)

To support tens of thousands of phones per relay with minimal bandwidth, high-volume peer broadcasts are sent as **raw binary WebSocket frames** (1-byte tag + canonical XRPL bytes, zero hex/JSON overhead), while control messages and proof lookups use compact JSON.

### Server → Client (Binary Frames — Hot Path)

| Tag | Payload | Size | Purpose |
|---|---|---|---|
| `0x01` | Raw `STValidation` bytes | ~350 B | Live validator signature (`TMValidation`) |
| `0x02` | Raw `TMManifest` bytes | ~200 B | Live ephemeral key manifest |
| `0x03` | Raw 118-byte `LedgerHeader` | 119 B | New closed ledger header (`LWR\0` verified in WASM) |

### Server → Client (JSON Control Frames)

| `type` | Fields | Purpose |
|---|---|---|
| `hello` | `network`, `publisher_key`, `unl_url`, `peers`, `latest_ledger_seq` | Sent immediately on connect |
| `peers` | `count`, `endpoints` | Updated when hub connections change |
| `proof_res` | `id`, `ledger_hash`, `key`, `map_type`, `ledger_header_hex?`, `path_hex[]`, `error?` | Raw `TMProofPathResponse` nodes (cached & coalesced) |

### Client → Server

```json
{
  "type": "proof_req",
  "id": "p-1732900000",
  "ledger_hash": "<64-char hex>",
  "key": "<64-char hex SHAMap keylet>",
  "map_type": "state"
}
```

### HTTP Endpoints

- `GET /health` — JSON telemetry (`peers`, `discovered_peers`, `clients`, `max_clients`, `validations_relayed`, `proofs_served`, `proof_cache_hits`, `proof_coalesced`, `latest_ledger_seq`, `unl_cached`, `uptime_secs`).
- `GET /unl` — Cached raw signed UNL JSON from the network publisher (CORS-enabled so mobile browsers can fetch and cryptographically verify it).
- `GET /*` — Static Challenger Light PWA assets when `--static-dir` is enabled.

---

## Scaling to 100,000+ Concurrent Phones

Challenger Light is designed so massive phone traffic creates **near-zero load on the XRPL P2P network**:

- **O(1) broadcast fan-out (~4 KB/s per phone)**: Binary frames cut per-client bandwidth in half compared to hex JSON (~10 validations/sec × ~350 B ≈ ~3.5–4 KB/s per phone).
- **Proof coalescing + 30s TTL cache + single-peer routing**: Identical `(ledger_hash, key)` proof lookups are served from an in-memory 30s cache, concurrent identical requests coalesce into a single hub call, and cache misses route to **1** peer round-robin (with 3s fallback to a second peer) instead of broadcasting.
- **`mtENDPOINTS` peer discovery**: Relays automatically learn and dial public XRPL peers from `mtENDPOINTS` (filtering out private/loopback IPs) so self-hosted relays spread across the mesh instead of crowding seed hubs.
- **Horizontal scale**: A single tuned Linux box (10 Gbps NIC, `ulimit -n 65536`, `--max-clients 35000`) handles ~30,000–35,000 concurrent phones (~140 MB/s outbound, ~1.2 GB RAM, minimal CPU since phones verify signatures locally). **3–4 stateless edge relays** behind GeoDNS / Cloudflare / round-robin DNS comfortably serve **100,000+ concurrent phones** while holding only ~12–20 total XRPL hub peer slots worldwide.

```bash
# Example tuned high-capacity relay node
ulimit -n 65536
xrpl-light-relay \
  --listen 0.0.0.0:8080 \
  --network mainnet \
  --max-clients 35000 \
  --max-peers 4 \
  --static-dir /srv/light
```

---

## Embedding & Zero-Trust Local RPC

Challenger Light shares one pure-Rust verifier ([`crates/xrpl-light-core`](../crates/xrpl-light-core)) across three zero-trust targets:

1. **Laptop / Desktop Local JSON-RPC (`challenger-light`)** — real `http://127.0.0.1:5005` endpoint that peers directly with XRPL hubs over `XRPL/2.3` TLS (no relay needed) and verifies every SHAMap proof locally:
   ```bash
   cargo run --release -p xrpl-light-client -- --network mainnet --rpc 127.0.0.1:5005
   curl -s http://127.0.0.1:5005/ -d '{"method":"account_info","params":[{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"}]}'
   ```
2. **Mobile Web / PWA Drop-In JS SDK (`light/challenger-light.js`)** — `xrpl.js`-style `request({ command: "account_info" | "ledger" | "server_info" })` backed by local WASM verification:
   ```js
   import { ChallengerLightClient } from "./challenger-light.js";

   const client = new ChallengerLightClient({ relays: ["https://your-relay.example.com"] });
   await client.connect();
   const info = await client.request({ command: "account_info", account: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh" });
   ```
3. **Native iOS (Swift) & Android (Kotlin) (`crates/xrpl-light-ffi`)** — UniFFI bindings wrapping `xrpl-light-core`. See [crates/xrpl-light-ffi/README.md](../crates/xrpl-light-ffi/README.md) for Swift/Kotlin binding generation.

See [crates/xrpl-light-wasm/README.md](../crates/xrpl-light-wasm/README.md) for the low-level WASM API.

---

## Threat Model & Honest Limits

| Attack / Failure | Impact on Challenger Light |
|---|---|
| **Malicious relay forges an account balance** | **Blocked.** `SHAMapProof::verify` rejects any leaf or branch that does not hash to `header.account_hash`. |
| **Malicious relay forges a ledger header** | **Blocked.** `LWR\0` hash will not match the hash signed by ≥80% of the verified UNL. |
| **Malicious relay sends fake validations** | **Blocked.** `VAL\0` signatures and `MNF\0` manifests are checked against the pinned publisher's UNL in WASM. |
| **Malicious relay tampers with `/unl`** | **Blocked.** Publisher manifest and blob signature are verified against the pinned master key in WASM. |
| **Malicious relay withholds data or goes offline** | **Possible (liveness only).** Mitigated by switching relays (`?relay=wss://...`) or running your own. |
| **Multi-relay cross-checking** | **Not yet wired in the UI** (planned: connect to 2+ relays simultaneously). |
| **Transaction submission / signing** | **Out of scope by design.** Challenger Light is read-only verification; it never holds private keys. |
