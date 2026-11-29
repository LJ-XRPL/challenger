# Challenger Light

![Challenger Light — Bonneville pitwall at dusk](assets/challenger-light-hero.jpg)

**Yes, this is a real zero-trust XRPL Mainnet light client running inside a phone browser (295 KB of Rust/WASM) and as a standalone laptop local RPC (`127.0.0.1:5005`).**

No full node. No database. No trusting a JSON-RPC server for balances.

---

## Why Skeptics Assume This Can't Work (And Exactly How It Does)

| Skeptical question | The real answer |
|---|---|
| **"Browsers can't open `XRPL/2.3` TLS peer sockets."** | Correct. [`xrpl-light-relay`](../crates/xrpl-light-relay) is a stateless, **untrusted** byte pipe that dials `rippled` hubs and streams raw binary frames over `wss://`. Your phone's Web Worker runs [`xrpl-light-wasm`](../crates/xrpl-light-wasm) (`xrpl-crypto` + `xrpl-codec` + `xrpl-shamap`) and rejects any tampered byte. |
| **"Public `rippled` hubs ignore `mtPROOF_PATH_REQ`."** | Correct—we don't rely on it. Instead, we derive the 12 ancestor `SHAMapNodeID`s (`depth 0..=11`) for the target 32-byte keylet and send **one** universal `TMGetLedger(LiAsNode)` packet. Every `rippled` hub on Mainnet, Testnet, and Devnet answers in **1 RTT (~30–50 ms)** with the exact `XRPL/2.3` inner + leaf nodes needed to verify the 16-way Merkle path. |
| **"What if the relay lies about a balance or ledger?"** | **Mathematically rejected.** Your device pins the UNL publisher master key, verifies `MNF\0` manifests, verifies `VAL\0` validator signatures until ≥80% quorum (`ceil(4N/5)`), recomputes the `LWR\0` ledger header hash, and runs `xrpl_shamap::SHAMapProof::verify` from the `AccountRoot` leaf up to `header.account_hash`. Flip 1 bit → instant verification failure. |
| **"Can I run it with zero relay at all?"** | **Yes.** [`challenger-light`](../crates/xrpl-light-client) dials `r.ripple.com:51235` directly over `XRPL/2.3` TLS on your laptop and serves a real `http://127.0.0.1:5005` JSON-RPC endpoint—zero relay, zero disk state. |

---

## Real XRPL Mainnet Receipt (Verify It Yourself in 30 Seconds)

Run the standalone zero-trust local RPC binary against **live XRPL Mainnet** (works from any folder, no `git clone` needed):

```bash
cargo install --git https://github.com/LJ-XRPL/challenger xrpl-light-client
challenger-light
```

Wait ~5 seconds for 28/35 (80%) mainnet UNL quorum, then query any mainnet account:

```bash
curl -s http://127.0.0.1:5005/ \
  -d '{"method":"account_info","params":[{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"}]}'
```

Actual verified output from live XRPL Mainnet (`#108,654,989`, 1-RTT `TMGetLedger(LiAsNode)`):

```json
{
  "result": {
    "status": "success",
    "validated": true,
    "ledger_index": 108654989,
    "ledger_hash": "5984563B6B0C83381D3E44E97230C4820CB0959AD07A438445AFB50A12DA4C2E",
    "account_data": {
      "LedgerEntryType": "AccountRoot",
      "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
      "Balance": "56786636999",
      "Sequence": 44196,
      "OwnerCount": 1,
      "Flags": 1703936,
      "index": "2B6AC232AA4C4BE41BF49D2459FA4A0347E1B543A4C92FCEE0821C0201E2E9A8"
    },
    "challenger_proof": {
      "verified_locally": true,
      "quorum_validated": true,
      "account_hash": "0AF961C25E9C6DAFF8F6EF4C16338286FB1420DA0E3B5953215FD1BA7049A343",
      "shamap_depth": 8
    }
  }
}
```

> **Status: experimental.**
> Verified live against XRPL Mainnet and Testnet `rippled` hubs (`xrpld-3.4.x` / `3.5.0-rc6`) and local unit tests. No external security audit has been performed yet.

---

## Architecture & Trust Boundary

Every target shares **one pure-Rust verification crate** ([`crates/xrpl-light-core`](../crates/xrpl-light-core))—zero duplicated cryptography across the browser PWA, laptop CLI, and mobile UniFFI bindings:

```mermaid
flowchart LR
  subgraph XRPL["Public XRPL Network"]
    hub1["XRPL Hub 1<br/>XRPL/2.3 TLS"]
    hub2["XRPL Hub 2<br/>XRPL/2.3 TLS"]
    unl["UNL Publisher<br/>vl.ripple.com"]
  end

  subgraph Relay["xrpl-light-relay (Untrusted · Stateless)"]
    ov["xrpl-overlay<br/>TMGetLedger(LiAsNode)"]
    ws["Axum HTTP/WS<br/>Binary /ws · /unl · /health"]
    ov --> ws
  end

  subgraph Phone["Phone / Tablet / Desktop PWA (Trusted · Local CPU)"]
    ui["Installable PWA<br/>light/index.html"]
    wk["Web Worker<br/>xrpl-light-wasm (295 KB)"]
    ui <--> wk
  end

  hub1 <-->|"TMValidation · TMLedgerData<br/>1-RTT SHAMap LiAsNode"| ov
  hub2 <--> ov
  unl -->|"Signed UNL JSON"| ws
  ws <-->|"wss:// (raw binary frames)"| ui
```

ASCII fallback:

```text
  XRPL Hubs (XRPL/2.3 TLS)            UNL Publisher (HTTPS)
            |                                   |
            v                                   v
  +-------------------------------------------------------+
  |  xrpl-light-relay  (UNTRUSTED · ZERO KEYS · NO DB)    |
  |  xrpl-overlay  -->  Binary /ws · /unl · /health · PWA |
  +-------------------------------------------------------+
                            | wss:// (raw binary frames)
  ==========================|==============================  TRUST BOUNDARY
                            v
  +-------------------------------------------------------+
  |  Phone Browser Web Worker  (TRUSTED · LOCAL CPU)      |
  |  xrpl-light-core = xrpl-crypto + xrpl-codec + shamap  |
  |  Verifies: UNL -> MNF\0 -> VAL\0 -> 80% -> LWR\0      |
  |            -> 16-way SHAMap Merkle proof              |
  +-------------------------------------------------------+
```

---

## Five Cryptographic Checks Run On Your Device

Every byte from the network is treated as hostile until `xrpl-light-core` proves it:

1. **Signed UNL Publisher & Manifests (`MNF\0`)**
   Pins the publisher's 33-byte master public key (`ED2677AB…` on mainnet). Verifies the publisher's `MNF\0` manifest signature, verifies the UNL blob signature, checks `effective <= now < expiration`, and verifies each validator's master → ephemeral `MNF\0` manifest.
2. **Live Validator Signatures (`VAL\0`)**
   Decodes each raw `STValidation` with `xrpl-codec` and verifies its `secp256k1` or `Ed25519` signature over `VAL\0 || signing_digest` with `xrpl-crypto` (~1 ms per sig on a phone CPU in WASM).
3. **80% UNL Quorum ("The Return Pass")**
   Counts unique verified UNL validator master keys per `LedgerHash`. Marks a ledger quorum-validated only when count ≥ `ceil(4 * N / 5)` (28 of 35 on mainnet).
4. **Canonical Ledger Header Chain (`LWR\0`)**
   Decodes the 118-byte `LedgerHeader`, recomputes `SHA-512Half("LWR\0" || header_body)` via `xrpl-shamap`, checks `parent_hash` continuity, and matches against quorum-validated hashes.
5. **16-Way SHAMap Merkle Proof (Inclusion & Exclusion)**
   Derives the 32-byte `AccountRoot` keylet (`SHA-512Half(0x00 || 'a' || account_id)`), fetches the branch & leaf nodes in 1 RTT via `TMGetLedger(LiAsNode)` (`XRPL/2.3` `node.id` / `node.depth`), and runs `SHAMapProof::verify` against `header.account_hash`—proving either the exact `AccountRoot` balance/sequence or cryptographic non-existence (`ExcludedEmptyBranch` / `ExcludedDivergentLeaf`).

---

## Quick Start

### 1. Phone PWA + Open-Source Relay (1 command)

```bash
cargo run --release -p xrpl-light-relay -- \
  --listen 0.0.0.0:8080 \
  --network mainnet \
  --static-dir light
```

Open `http://<your-host>:8080/` on your phone, tablet, or laptop (or put it behind Caddy/Tailscale/Cloudflare for `https://` + `wss://` and tap **Install App**).

### 2. Self-Host with Docker

```bash
docker build -f crates/xrpl-light-relay/Dockerfile -t challenger-light-relay .
docker run --rm -p 8080:8080 challenger-light-relay \
  --network mainnet \
  --static-dir /srv/light
```

### 3. Laptop / Desktop Zero-Trust Local RPC (Zero Relay)

```bash
cargo install --git https://github.com/LJ-XRPL/challenger xrpl-light-client
challenger-light   # defaults to --network mainnet --rpc 127.0.0.1:5005
```

### 4. Rebuild WASM from source

```bash
rustup target add wasm32-unknown-unknown
cd crates/xrpl-light-wasm
wasm-pack build --target web --out-dir ../../light/pkg
rm -f ../../light/pkg/.gitignore
```

---

## Bring Your Own Relay & Scaling to 100,000+ Phones

Challenger Light never locks users to one server (`?relay=wss://...` or **Settings → Transport Relay**).

- **Binary WebSocket hot path (~3.5–4 KB/s per phone)**: `TMValidation` (`0x01`), `TMManifest` (`0x02`), and 118-byte `LedgerHeader` (`0x03`) are fanned out as zero-copy `Arc<Vec<u8>>` binary frames (>50% smaller than hex JSON).
- **Proof caching + coalescing + single-peer routing**: Identical `(ledger_hash, key)` proofs are cached for 30s (`4,096` entries), concurrent requests coalesce into 1 hub call, and cache misses route round-robin to 1 peer with automatic fallback.
- **`mtENDPOINTS` peer discovery**: Relays automatically learn and dial public XRPL peers (filtering out private/loopback IPs) so self-hosted relays spread across the mesh.
- **100k+ concurrent phones**: One tuned 10 Gbps Linux box (`ulimit -n 65536`, `--max-clients 35000`) handles ~30,000–35,000 concurrent phones (~140 MB/s outbound, ~1.2 GB RAM, near-zero CPU since phones verify signatures locally). **3–4 stateless edge relays** behind GeoDNS/Cloudflare serve **100,000+ concurrent phones** using only ~12–20 total XRPL hub peer slots worldwide.

---

## Wire Protocol (`/ws`, `/unl`, `/health`)

### Server → Client (Binary Frames — Hot Path)

| Tag | Payload | Size | Purpose |
|---|---|---|---|
| `0x01` | Raw `STValidation` bytes | ~350 B | Live validator signature (`TMValidation`) |
| `0x02` | Raw `TMManifest` bytes | ~200 B | Live ephemeral key manifest |
| `0x03` | Raw 118-byte `LedgerHeader` | 119 B | New closed ledger header (`LWR\0` verified in WASM) |

### Server → Client (JSON Control Frames)

| `type` | Fields | Purpose |
|---|---|---|
| `hello` | `network`, `publisher_key`, `unl_url`, `peers`, `latest_ledger_seq` | Sent on connect |
| `peers` | `count`, `endpoints` | Hub connection updates |
| `proof_res` | `id`, `ledger_hash`, `key`, `map_type`, `ledger_header_hex?`, `path_hex[]`, `error?` | Raw SHAMap proof nodes (cached & coalesced) |

### Client → Server

```json
{"type":"proof_req","id":"p-1","ledger_hash":"<64-hex>","key":"<64-hex>","map_type":"state"}
```

---

## Embedding (Browser SDK & Mobile UniFFI)

- **Browser / PWA Drop-In SDK** ([`light/challenger-light.js`](../light/challenger-light.js)):
  ```js
  import { ChallengerLightClient } from "./challenger-light.js";
  const client = new ChallengerLightClient({ relays: ["https://your-relay.example.com"] });
  await client.connect();
  const info = await client.request({ command: "account_info", account: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh" });
  ```
- **Native iOS (Swift) & Android (Kotlin)**: [`crates/xrpl-light-ffi`](../crates/xrpl-light-ffi/README.md) wraps `xrpl-light-core` via UniFFI.
- **Low-level WASM API**: [`crates/xrpl-light-wasm`](../crates/xrpl-light-wasm/README.md).

---

## Threat Model & Honest Limits

| Attack / Failure | Impact on Challenger Light |
|---|---|
| **Malicious relay forges an account balance** | **Blocked.** `SHAMapProof::verify` rejects any leaf or branch that does not hash to `header.account_hash`. |
| **Malicious relay forges a ledger header** | **Blocked.** `LWR\0` hash will not match the hash signed by ≥80% of the verified UNL. |
| **Malicious relay sends fake validations or tampers with `/unl`** | **Blocked.** `VAL\0` signatures, `MNF\0` manifests, and UNL publisher signatures are verified against the pinned master key on-device. |
| **Malicious relay withholds data or goes offline** | **Liveness only.** Mitigated by switching relays (`?relay=wss://...`), running your own Docker relay, or using `challenger-light` direct P2P mode. |
| **Transaction submission / private keys** | **Out of scope by design.** Read-only verification only; never holds signing keys. |
