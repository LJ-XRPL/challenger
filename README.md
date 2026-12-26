# Challenger

![Challenger](docs/assets/challenger-hero.jpg)

A Rust XRP Ledger stack built against [`rippled`](https://github.com/XRPLF/rippled): validator node and Bonneville flat-state engine, trustless browser/mobile/native light clients and Mesh relays, Lakehouse full-history R2 archive, ephemeral Mainnet-fork MCP sandboxes, and formal verification.

**Public beta** · No external security audit yet · [Security](SECURITY.md) · [Verification status](docs/STATUS.md)

[Contributors](#contributors) · [Get started](#how-to-get-started) · [What's in the box](#whats-in-the-box) · [Components](#component-breakdown) · [Verify](#verify-it-yourself) · [Docs](#documentation) · [Licence](#licence)

## Contributors

<table>
  <tr>
    <td align="center" width="33%" valign="top">
      <a href="https://github.com/naory">
        <img src="https://avatars.githubusercontent.com/u/651240?s=128&v=4" width="64" height="64" alt="@naory" /><br />
        <sub><b>@naory</b></sub>
      </a><br />
      <sub>Light <code>tx_set</code> RPC, Mesh Fleet TUI staleness &amp; identity, MCP sandbox Ed25519</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <a href="https://github.com/BWCoast">
        <img src="https://avatars.githubusercontent.com/u/199845930?s=128&v=4" width="64" height="64" alt="@BWCoast" /><br />
        <sub><b>@BWCoast</b></sub>
      </a><br />
      <sub>Light-client TUI flicker fix, workspace <code>fmt</code> &amp; <code>clippy -D warnings</code> gate</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <a href="https://github.com/FaGuoMa">
        <img src="https://avatars.githubusercontent.com/u/15962671?s=128&v=4" width="64" height="64" alt="@FaGuoMa" /><br />
        <sub><b>@FaGuoMa</b></sub>
      </a><br />
      <sub>Alphanet observer guide, beta security &amp; ops docs, review findings</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="33%" valign="top">
      <a href="https://github.com/maxthefrenchguy">
        <img src="https://avatars.githubusercontent.com/u/123536709?s=128&v=4" width="64" height="64" alt="@maxthefrenchguy" /><br />
        <sub><b>@maxthefrenchguy</b></sub>
      </a><br />
      <sub>Challenger Mesh community relay &amp; repo contributions</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <a href="https://github.com/ajkagy">
        <img src="https://avatars.githubusercontent.com/u/6597970?s=128&v=4" width="64" height="64" alt="@ajkagy" /><br />
        <sub><b>Adam Kagy</b> (<code>@ajkagy</code>)</sub>
      </a><br />
      <sub>XRPL community testing, feedback &amp; ecosystem support</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <a href="https://github.com/danielwwf">
        <img src="https://avatars.githubusercontent.com/u/30388756?s=128&v=4" width="64" height="64" alt="@danielwwf" /><br />
        <sub><b>Daniel Keller</b> (<code>@danielwwf</code>)</sub>
      </a><br />
      <sub>XRPL protocol feedback, testing &amp; ecosystem support</sub>
    </td>
  </tr>
</table>

<a href="https://github.com/LJ-XRPL/challenger/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=LJ-XRPL/challenger" alt="Challenger contributors" />
</a>

[Join the contributors](CONTRIBUTING.md) to submit code, review changes, or share test results.

## How to Get Started

Clone once and run the examples from the repository root. Builds use stable Rust **1.89+**, a C toolchain, Make, and Perl for vendored OpenSSL. The Bash launcher can install stable Rust through `rustup` using `curl`.

```bash
git clone https://github.com/LJ-XRPL/challenger
cd challenger
```

### Run the validator and Pitwall TUI

```bash
./scripts/one-click-validator.sh --mainnet
```

The launcher builds `challenger`, prepares the node configuration, starts a Mainnet observer, and opens the terminal dashboard. Visit `http://127.0.0.1:5005/dashboard` locally. Press **q** or **Ctrl-C** to stop. Use `--testnet`, `--devnet`, or `--network <name>` to change networks. For five local validators with generated keys and TLS 1.3, run `./scripts/one-click-validator.sh --cluster 5`.

In a second terminal, query the node or attach another TUI to the Mainnet release build.

```bash
curl -s http://127.0.0.1:5005/ -d '{"method":"server_info","params":[{}]}'
target/release/challenger tui --rpc http://127.0.0.1:5005
```

> **Keep RPC on loopback.** The HTTP listener has no password. Generated configs restrict access to loopback. The admin IP/CIDR allowlist gates `submit`, `submit_batch`, `submit_multisigned`, `sign`, `sign_for`, `wallet_propose`, `channel_authorize`, `feature`, `consensus_info`, `/api/telemetry`, `/api/events`, and `/metrics`. An empty list denies all. Read the [security guide](docs/OPERATING.md#security) before exposing the listener.

**Fleet telemetry is opt-in.** Running `./scripts/one-click-validator.sh --mainnet --telemetry` sends anonymous performance reports every 60 seconds to the [Fleet timing sheet](https://challenger.lukejudges.com/fleet). Reports include OS, architecture, core count, Git SHA, close/apply/persist times, RSS, disk usage, tip lag, and the top stall handler. They exclude keys and RPC queries. Fleet does not store IP addresses.

### Run Challenger Light or a Mesh relay

Light and the validator both default to `127.0.0.1:5005`. Stop the validator first or give Light a different address with `--rpc 127.0.0.1:5006`.

```bash
cargo install --git https://github.com/LJ-XRPL/challenger xrpl-light-client
challenger-light
```

Query Light from another terminal on its default port.

```bash
curl -s http://127.0.0.1:5005/ -d '{"method":"account_info","params":[{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"}]}'
```

For a standalone relay, the following binds **all interfaces** on port 8080. See the [relay deployment guide](deploy/relay/README.md) for public HTTPS and WebSocket setup.

```bash
cargo install --git https://github.com/LJ-XRPL/challenger xrpl-light-relay
xrpl-light-relay --network mainnet --listen 0.0.0.0:8080
```

### Start the MCP server

With a node running on port 5005, use this command as the stdio entry point for your MCP client.

```bash
cargo install --git https://github.com/LJ-XRPL/challenger xrpl-mcp
challenger-mcp --stdio --rpc http://127.0.0.1:5005
```

### Replay the offline fixtures

Once Cargo dependencies are cached, this check needs no network, running node, or ledger database. The [full verification suite](#verify-it-yourself) also exercises local clusters.

```bash
cargo run --locked -p xrpl-pitwall -- verify tools/xrpl-pitwall/fixtures
```

## What's in the Box

| Goal | Component | What you can check |
|---|---|---|
| Follow the network | Validator, consensus, TxEngine, Bonneville | Peer traffic, agreement, transaction results, and persisted ledger roots |
| Verify a balance or payment | Light and Mesh | Signatures, quorum, ledger headers, and Merkle paths on the device |
| Query history | Lakehouse | Archived ledgers, transactions, and account history using R2 byte ranges |
| Try a sequence of transactions | MCP | Cumulative changes in a temporary Mainnet fork |
| Investigate differences | Pitwall and formal verification | Byte-level replay, minimized fixtures, and specific protocol invariants |

### What has been verified

The [status report](docs/STATUS.md) distinguishes reproducible tests from live observations. The live figures below describe recorded runs.

| Environment | Evidence |
|---|---|
| Clean checkout | Workspace tests and `rippled` crypto, codec, and SHAMap vectors. **136** E2E suite tests and **62** Pitwall fixtures, including **10** from Mainnet. |
| Mainnet shadow node | **154,701+ consecutive validated ledgers**, 32 peers, 6.8+ days of uptime. Regional hubs in Europe, US East, and the Gulf followed signed validator lists and checked 80% quorum. Pitwall replayed **100,000+ transactions** byte for byte over multi-week monitoring. |
| Five-region Mainnet Light Mesh | **131,000+ lightweight RPC/s** per relay path with zero errors across 4.1 million requests. Heavy RPCs sustained **3,420/s** and peaked at **4,500/s**. Cold-state replay succeeded **100,000/100,000** times. |
| Testnet and Devnet | Two 200-second outbound probes against `xrpld-3.5.0-rc6` negotiated XRPL/2.3 over TLS 1.3. They decoded 1,614 and 4,415 messages respectively with zero decode errors. [Probe details and signature coverage](docs/STATUS.md#live-evidence) |
| [Alphanet](docs/ALPHANET.md) · **paused** | Network ID `21339` ran four Rust validators in Falkenstein, Helsinki, Ashburn, and Hillsboro alongside C++ `rippled 3.3.0` in Singapore. Bidirectional TLS and 4/5 BFT quorum produced **100% state-hash parity** across payments, flag ledgers, and write bursts. Capacity moved to dedicated non-AWS Mainnet P2P hubs at `hub.challenger.sh:51235`. |

**Open questions.** Shadowing leaves long-term Mainnet validator behavior, partitions, disputes, and extreme fee-queue congestion unverified. The repository includes selected fixtures only. Live peers negotiated TLS 1.3, so interoperability with `rippled` over TLS 1.2 remains open. The overlay rejects LZ4 frames. Amendment and RPC gaps are detailed below.

### Measured performance

See the dedicated [benchmark hub (`bench/`)](bench/README.md) for the full dataset, storage vs. NuDB/RocksDB matrix ([`storebench`](bench/storebench/REPORT.md)), 6-stage whole-node baseline harness ([`bench/node`](bench/node/README.md)), and methodology caveats.

**Local ledger close.** A release build on 8 AMD EPYC Genoa vCPUs processed 1,000 Ed25519 Payments. Ledger, state, and transaction hashes matched serial execution bit for bit.

| Work included | Elapsed | Transactions/s |
|---|---:|---:|
| Close only | 29.48 ms | 33,921 |
| Close and persist to NodeStore | 32.05 ms | 31,202 |

**Matched RPC benchmark.** The [benchmark report](https://challenger.lukejudges.com/benchmarks) compares eight-thread configurations on an 8-vCPU AMD EPYC Genoa host running Linux 6.8.0. The C++ nodes used eight JobQueue threads and warning-level logging. Eight asynchronous load-generator processes avoided GIL contention and reused HTTP/1.1 connections for `account_info`, `ledger_data`, `book_offers`, and `ledger_closed`. The run recorded zero errors.

Cells show **requests/s (p50 latency in ms)**. At 64 clients, Challenger's p99 was **1.47 ms**.

| Clients | Challenger · Bonneville | xrpld 3.4.1 · NuDB | xahaud · NuDB | xahaud · rwdb RAM | Clio 2.8.0 · Cassandra 5.0 |
|---|---:|---:|---:|---:|---:|
| 1 | **4,714** (0.21) | 2,275 (0.43) | 2,311 (0.41) | 2,522 (0.38) | 1,415 (0.54) |
| 8 | **33,499** (0.18) | 13,230 (0.53) | 14,934 (0.42) | 18,366 (0.35) | 4,943 (1.07) |
| 32 | **79,746** (0.28) | 14,151 (2.07) | 20,283 (1.45) | 22,254 (1.31) | 8,175 (2.30) |
| 64 | **109,799** (0.42) | 13,739 (4.20) | 22,835 (2.48) | 23,580 (2.43) | 8,602 (3.72) |
| Peak RSS | **25.2 MB** | 145.8 MB | ~298 MB | ~300 MB | 1,548 MB (stack) |

### Crate architecture

```mermaid
flowchart TB
  subgraph Apps["Binaries, Clients & Services"]
    VAL["xrpl-validator<br/>(challenger node, RPC, TUI)"]
    LC["xrpl-light-client / wasm / ffi<br/>(PWA, CLI, iOS, Android)"]
    LR["xrpl-light-relay &amp; challenger-mesh<br/>(XRPL/2.3 ↔ WS, hedged proofs)"]
    ARC["challenger-archive<br/>(CHALPACK v3 Lakehouse)"]
    MCP["xrpl-mcp<br/>(31 tools + Mainnet-fork sandbox)"]
    PW["xrpl-pitwall &amp; xrpl-formal<br/>(diff oracle, Kani, Lean 4, TLA+)"]
  end

  subgraph Core["Independent Core Subsystems"]
    OV["xrpl-overlay<br/>(TLS 1.2/1.3, XRPL/2.3)"]
    CON["xrpl-consensus<br/>(UNL, disputes, validations)"]
    TX["xrpl-tx-engine<br/>(78 tx types, invariants)"]
    ST["xrpl-bonneville &amp; xrpl-nodestore<br/>(flat state + tx log)"]
    LCORE["xrpl-light-core<br/>(shared trustless verifier)"]
  end

  subgraph Prim["Shared Primitives"]
    CODEC["xrpl-codec<br/>(binary codec, STAmount)"]
    SHA["xrpl-shamap<br/>(16-way Merkle radix tree)"]
    CRY["xrpl-crypto<br/>(SHA-512Half, Base58, secp256k1, Ed25519)"]
  end

  VAL --> OV & CON & TX & ST
  LC --> LCORE
  LR --> OV & LCORE
  MCP --> TX & CODEC
  ARC --> CODEC & CRY
  PW --> TX & CON & SHA

  OV & CON & TX & LCORE --> CODEC & SHA
  ST --> SHA & CRY
  CODEC & SHA --> CRY
```

The four middle validator crates (`xrpl-overlay`, `xrpl-consensus`, `xrpl-tx-engine`, `xrpl-nodestore`/`xrpl-bonneville`) are independent of one another. Consensus knows nothing about transaction execution: it asks the validator to close a ledger and receives a header back. The validator coordinates execution and persists state through Bonneville alongside the transaction store. Native, browser WASM, and mobile FFI light clients all share `xrpl-light-core` so cryptographic verification is never duplicated. Follow a transaction end-to-end in the [architecture guide](docs/ARCHITECTURE.md).

### Crate directory

The [Cargo workspace](Cargo.toml) has 18 members, version `0.1.0`, Rust edition 2021. The table also includes the separately built clients, verification tools, and experiments.

| Crate | Responsibility |
|---|---|
| [`xrpl-validator`](crates/xrpl-validator) | `challenger` binary, config, initialization, sync, ledger management, RPC, and dashboards |
| [`xrpl-consensus`](crates/xrpl-consensus) | Proposals, disputes, close times, ledger ancestry, and validations |
| [`xrpl-tx-engine`](crates/xrpl-tx-engine) | Ledger views, keylets, 78 transaction types, fees, amendments, and invariants |
| [`xrpl-bonneville`](crates/xrpl-bonneville) | Append-only flat state and in-memory SHAMap index |
| [`xrpl-nodestore`](crates/xrpl-nodestore) | Content-addressed memory and file stores, ledger snapshots, and transaction trees |
| [`xrpl-overlay`](crates/xrpl-overlay) | Peer management, framing, Protobuf, XRPL/2.2 and 2.3 handshakes, TLS 1.2 and 1.3 |
| [`xrpl-codec`](crates/xrpl-codec) | Canonical serialization, field registry, `STAmount` arithmetic, and signing digests |
| [`xrpl-shamap`](crates/xrpl-shamap) | 16-way Merkle radix tree, snapshots, diffs, proofs, sparse witnesses, and header hashes |
| [`xrpl-crypto`](crates/xrpl-crypto) | SHA-512Half, domain prefixes, Base58Check, secp256k1, and Ed25519 |
| [`xrpl-decider`](crates/xrpl-decider) | Optional peer selection and background compaction model |
| [`xrpl-decider-xrpld`](tools/xrpl-decider-xrpld) | Peer scoring sidecar for stock `xrpld` nodes |
| [`xrpl-tui-arcade`](crates/xrpl-tui-arcade) | Dependency-free 24-bit ANSI arcade shared by both terminal dashboards |
| [`xrpl-light-core`](crates/xrpl-light-core) | Rust verifier shared by native, browser, and mobile clients |
| [`xrpl-light-client`](crates/xrpl-light-client) | `challenger-light` local RPC, direct peering, Mesh serving, and stateless proposals |
| [`xrpl-light-relay`](crates/xrpl-light-relay) | XRPL/2.3 to WebSocket relay, hedged proof requests, and edge submission checks |
| [`xrpl-light-wasm`](crates/xrpl-light-wasm) | Browser verifier and [JavaScript SDK](light/challenger-light.js) |
| [`xrpl-light-ffi`](crates/xrpl-light-ffi) | UniFFI bindings for Swift on iOS and Kotlin on Android |
| [`challenger-mesh`](crates/challenger-mesh) · [JS router](sdk/challenger-mesh/README.md) | Relay directory, signed registration, health probes, and on-device mesh router |
| [`challenger-archive`](crates/challenger-archive) | Lakehouse packer, checkpoints, and transaction and account indexes |
| [`xrpl-mcp`](crates/xrpl-mcp) | `challenger-mcp` server, OpenAPI, simulation, and sandbox sessions |
| [`xrpl-pitwall`](tools/xrpl-pitwall) | Differential execution, minimized reproducers, and offline verification |
| [`xrpl-formal`](crates/xrpl-formal) · [fuzz targets](crates/xrpl-formal/fuzz) | Symbolic checks, theorem proofs, model checking, and memory safety tests |
| [`bench/`](bench/README.md) · [`storebench`](bench/storebench) · [`node`](bench/node) | Reproducible benchmark hub: Bonneville vs. NuDB/RocksDB storage suite, 6-stage node baselines, RPC scaling, and Mesh load tests |
| [`experimental/rattle`](experimental/rattle/README.md) | 9 Rattle + AnTT verified kernels and differential harnesses outside the production build |
| [`zero-os`](zero-os/README.md) | Experimental 20 KB pure x86-64 assembly bare-metal XRPL Light Client OS |

## Component Breakdown

### Validator Node, Consensus, TxEngine & Bonneville

![Bonneville flat-state engine](docs/assets/bonneville-hero.jpg)

**From a peer message to a validated ledger**

```mermaid
flowchart LR
  P["XRPL Peers<br/>(TLS 1.2/1.3 · XRPL/2.3)"] --> OV["xrpl-overlay<br/>(signed TLS cookie, framing)"]
  OV --> CON["xrpl-consensus<br/>(UNL, disputes, close time)"]
  CON -->|"close ledger"| TX["xrpl-tx-engine<br/>(preflight → preclaim → apply → invariants)"]
  TX --> SHA["xrpl-shamap<br/>(state &amp; tx Merkle roots)"]
  SHA --> BON["xrpl-bonneville<br/>(append-only flat state + RAM index)"]
  SHA --> NS["xrpl-nodestore<br/>(nodes.log + CRC-32 tx tree)"]
  BON --> RPC["JSON-RPC / WS / TUI<br/>(RPC + WS streams · 109k req/s)"]
```

1. **Connect and sync.** The overlay upgrades HTTP to XRPL/2.2 or XRPL/2.3. On TLS connections, peers sign a cookie derived from both TLS Finished messages. The validator fetches ledgers and transaction sets by hash and backfills missing ancestors. It can learn up to 32 addresses per v2 `mtENDPOINTS` message. It has no full peerfinder or outbound endpoint advertisement.
2. **Agree on a set.** The validator supplies trusted keys from the Unique Node List (UNL). Consensus tracks proposals, avalanche votes on disputed transactions, rounded close times, and signed validations. A ledger ancestry trie helps detect a wrong branch and request the preferred ledger.
3. **Execute.** TxEngine runs preflight, preclaim, application, and invariant checks against ledger views. It handles payments and paths, AMMs, NFTs, vaults, lending, credentials, MPTs, and batches. The codec serializes XRP, IOU, and MPT amounts. SHAMap commits the resulting state and transactions to separate roots.
4. **Persist.** Bonneville writes changed objects once to an append-only log. Its compact in-memory SHAMap doubles as the index. The transaction tree uses `FileNodeStore` with `nodes.log`, `nodes.idx`, and per-record CRC-32. Only `[node_db]` with `type=bonneville` opens, even for a directory named `db/nudb`. Existing `rippled` NuDB and RocksDB directories are incompatible. `online_delete` and `[ledger_history]` control retention.

**Protocol limits.** The [amendment table](crates/xrpl-tx-engine/src/amendments.rs) marks all 96 baseline amendments supported. Of 18 additional names, five are disabled: `ConfidentialMPTKeyRotation`, `Cosign`, `LendingProtocolV1_2`, `MPTokensV2`, and `SmartEscrow`. Check [transaction dispatch](crates/xrpl-tx-engine/src/tx/mod.rs) separately. XChain coverage, confidential MPT lifecycle parity, and escrow conditions beyond preimage SHA-256 remain limited. A support flag alone cannot establish that a node will follow a network after activation.

**Queue and fees.** The configurable transaction queue escalates fees and holds up to 1,024 retryable transactions for up to six attempts. Agreed sets replay without fee scaling. The fee snapshots in the status report use `reference_level=256` and `median_level=128000`. The validator does not yet use the engine’s `LoadFeeTrack` for server-load scaling.

**RPC and monitoring.** HTTP `POST /` and RFC 6455 WebSocket upgrades on `/ws` or `/` share the RPC listener, and plaintext `[port_ws_admin_local]` / `[port_ws_public]` (`ws`/`ws2`) sections bind a dedicated WebSocket listener with an independent `admin` allowlist. WebSocket `subscribe`/`unsubscribe` supports `ledger`, `validations`, `transactions`, `accounts`, `transactions_proposed`, `accounts_proposed`, `consensus`, `server`, `manifests`, and `books`, plus streaming `path_find`. Admin-only `sign`, `sign_for`, and `wallet_propose` are gated by the port `admin` allowlist.

<details>
<summary>Validator RPC methods and HTTP endpoints</summary>

| Group | Methods |
|---|---|
| Node | `ping`, `server_info`, `server_state`, `server_definitions`, `manifest`, `consensus_info`, `fee`, `feature` |
| Ledgers and transactions | `ledger`, `ledger_closed`, `ledger_current`, `ledger_data` (closed ledgers only), `ledger_entry`, `tx`, `transaction_entry` |
| Accounts | `account_info`, `account_tx`, `account_objects`, `account_lines`, `account_offers`, `account_channels`, `account_currencies`, `account_nfts` |
| Markets and payments | `book_offers`, `book_changes`, `ripple_path_find`, streaming WS `path_find`, `amm_info`, `vault_info`, `oracle_get`, `gateway_balances`, `deposit_authorized`, `noripple_check`, `nft_buy_offers`, `nft_sell_offers` |
| Execution & Admin | XLS-69 `simulate`, `submit`, `submit_batch`, `submit_multisigned`, admin-gated `sign`, `sign_for`, `wallet_propose` |

Use `GET /dashboard` for the interactive UI, `/api/telemetry` for a snapshot, `/api/events` for live SSE, and `/metrics` for Prometheus. WebSocket clients can use `subscribe` and `unsubscribe`.

The [HTTP server](crates/xrpl-validator/src/rpc.rs) enforces read/write deadlines, 64 KiB headers, 8 MiB bodies, and 512 connections. The [RPC handler](crates/xrpl-validator/src/handle.rs) limits concurrent reads to 256 and writes to 32. Host checks and the dashboard content security policy supplement the IP allowlist. There is no HTTP Basic or Bearer authentication.

</details>

Press **g** in `challenger tui` or `challenger-light` to open Snake, Tetris, Breakout, or Space Invaders.

### Challenger Light & Mesh Relay

![Challenger Light](docs/assets/challenger-light-hero.jpg)

Light verifies a balance or transaction locally without maintaining a ledger database. The device pins the publisher key, checks signed UNL manifests ([`MAN\0`](crates/xrpl-crypto/src/hash.rs)), and counts distinct validator signatures (`VAL\0`) for the same ledger hash. At **80% quorum** it recomputes the header hash (`LWR\0`) and checks the 16-way SHAMap path for an `AccountRoot` or transaction. The consensus observer also verifies proposals (`PRP\0`).

```mermaid
flowchart LR
  HUBS["Untrusted XRPL Hubs<br/>(XRPL/2.3 P2P)"] -->|"TMValidation / TMManifest<br/>TMProofPathResponse"| RELAY["Stateless Mesh Relay<br/>(hedged proof requests · /ws)"]
  RELAY -->|"raw signed bytes"| CORE["xrpl-light-core on Device<br/>(WASM PWA · Native CLI · iOS/Android FFI)"]
  CORE --> CHECK1["1. Pin UNL publisher key<br/>&amp; verify MAN\\0 manifests"]
  CHECK1 --> CHECK2["2. Count 80% unique<br/>VAL\\0 quorum signatures"]
  CHECK2 --> CHECK3["3. Recompute LWR\\0 header<br/>&amp; verify 16-way SHAMap proof"]
```

| Interface | How it gets data |
|---|---|
| [Installable PWA](light/) | A Web Worker runs the Rust/WASM verifier on phones, tablets, and desktops. Relays forward frames, with multi-relay failover and broadcast fan-out to resist censorship. |
| [Native client](crates/xrpl-light-client) | Peers directly with `rippled` hubs. One `TMGetLedger(LiAsNode)` request retrieves a proof path in one round trip. |
| [`xrpl.js` adapter](sdk/challenger-light-xrpl/README.md), [Mesh JS/TS router](sdk/challenger-mesh/README.md), and [mobile bindings](crates/xrpl-light-ffi) | Integrate verification into JavaScript, Swift, or Kotlin apps, with multi-relay routing in JS/TS. |

The [core README](crates/xrpl-light-core/README.md) and [Light guide](docs/LIGHT.md) report 290 KB and 295 KB WASM builds respectively. The [checked-in module](light/pkg/xrpl_light_wasm_bg.wasm) is 517,021 bytes before compression.

To shadow closed ledgers, `--stateless-verify` executes transactions against a `SparseSHAMap` witness and checks the resulting header against quorum. The second command below also broadcasts candidate proposals directly from the device. Run one mode at a time. Mainnet proposing is disabled by default.

```bash
challenger-light --stateless-verify
challenger-light --network testnet --stateless-propose --stateless-verify
```

![Challenger Mesh relay](docs/assets/challenger-relay-hero.jpg)

**Mesh access.** The documented Mainnet WebSocket endpoints are `wss://mesh.challenger.sh` and `wss://mesh.lukejudges.com/`. The stateless relay races proof requests across peers and performs submission preflight at the edge. The verifier checks the responses locally.

To share bandwidth from Light, replace the example origin with your own reachable HTTPS endpoint. See the [one-command relay bundle](deploy/relay/README.md) for deployment.

```bash
challenger-light --join-mesh --mesh-url https://relay.yourdomain.com
```

### Challenger Lakehouse Archive

[`challenger-archive`](crates/challenger-archive/README.md) stores 13+ years of Mainnet history in immutable Cloudflare R2 objects. The documented snapshot spans ledger **32,570** through **108.8 million+**, with **5.34 billion+ transactions** in roughly **2.08 TB**.

```mermaid
flowchart LR
  Q["Historical Query<br/>(ledger / tx / account)"] --> IDX["256-Shard Tx Index or<br/>CHALSTATE Checkpoint + Bloom Filter"]
  IDX -->|"Range 1: 12,020 B footer"| PACK["CHALPACK v3 on R2<br/>(1,000 ledgers · zstd + 112 KB dict)"]
  PACK -->|"Range 2: ~20 KB slice"| DEC["Local Zstd Decode &amp;<br/>Header / Hash Verification"]
```

- **Read a ledger.** Each `CHALPACK v3` holds 1,000 ledgers compressed with Zstandard and a 112 KB dictionary. The reader fetches the 12,020-byte footer, then requests just the selected ledger's byte range, typically around 20 KB.
- **Find a transaction or account.** A 256-shard global hash-prefix index locates transactions. Per-pack fingerprints and account posting lists narrow history scans.
- **Reconstruct state.** `CHALSTATE` checkpoints anchor historical reads. Bloom filters let the reader skip delta scans for accounts untouched since the checkpoint.

Explore the [archive guide](https://archive.lukejudges.com), [Rust range reader](crates/xrpl-light-relay/src/lakehouse.rs), and [Lakehouse comparison with xrpla](https://challenger.lukejudges.com/blog/challenger-lakehouse-vs-xrpla/).

### Challenger MCP & Ephemeral Mainnet-Fork Sandboxes

The 6.2 MB Rust `challenger-mcp` server exposes **31 tools** over MCP `2025-03-26` and OpenAPI 3.1. Use [hosted MCP](https://challenger.lukejudges.com/mcp) with Claude.ai or ChatGPT Connectors, the [OpenAPI schema](https://challenger.lukejudges.com/openapi.json) for Custom GPT Actions, or local stdio with Claude Desktop, Claude Code, or Cursor.

**Try a transaction sequence without broadcasting it.** Create an in-memory fork, load Mainnet state as needed, execute transactions in order, and inspect cumulative changes against the live baseline. Drop the fork explicitly or let it expire after 30 minutes of inactivity. Signing stays with the user's wallet.

<details>
<summary>Browse all 31 tools and the relay setup prompt</summary>

| Task | Tools |
|---|---|
| Read accounts and network state | `xrpl_network_status`, `xrpl_account_summary`, `xrpl_account_history`, `xrpl_account_query` |
| Query Bonneville markets, paths, and NFTs | `xrpl_orderbook`, `xrpl_path_find`, `xrpl_amm_info`, `xrpl_account_nfts`, `xrpl_nft_offers`, `xrpl_vault_info`, `xrpl_oracle_get` |
| Inspect transactions and verify proofs | `xrpl_explain_tx`, `xrpl_ledger`, `xrpl_ledger_entry`, `xrpl_verify_proof` |
| Read Lakehouse history | `xrpl_lakehouse_status`, `xrpl_lakehouse_ledger` |
| Simulate in-process or via XLS-69 | `xrpl_simulate_tx` |
| Manage a fork | `xrpl_sandbox_create`, `xrpl_sandbox_exec`, `xrpl_sandbox_inspect`, `xrpl_sandbox_drop` |
| Prepare signing and check submission | `xrpl_prepare_tx`, `xrpl_submit_preflight` |
| Use Challenger Pay | `xrpl_pay_resolve`, `xrpl_pay_directory`, `xrpl_pay_prepare` |
| Monitor Mesh and validators | `xrpl_mesh_status`, `xrpl_mesh_relay_health`, `xrpl_mesh_join_guide`, `xrpl_validator_perf` |

The `setup_relay` prompt guides an agent through relay setup without opening inbound ports. See [MCP configuration](docs/AI_MCP.md) and [deployment files](deploy/mcp).

</details>

### Formal Verification & Pitwall Differential Oracle

![Pitwall differential execution oracle](docs/assets/pitwall-hero.jpg)

**[Pitwall](tools/xrpl-pitwall/README.md)** fetches only the state a transaction touches, executes it through TxEngine, and compares the result code, canonical binary metadata, and final ledger entries against `rippled`. A mismatch produces a field-level diff and a minimized, self-contained JSON reproducer, typically 2–10 KB. Replay it offline with the same `verify` command used for the golden corpus.

**[`xrpl-formal`](crates/xrpl-formal/README.md)** builds separately from the validator. Its [proof ledger](crates/xrpl-formal/PROOFS.md) records the properties, models, and bounds each check covers.

| Method | Scope |
|---|---|
| Kani / CBMC | Symbolic checks over Rust code for codec arithmetic, consensus, SHAMap, fees, and keylets |
| [Lean 4](crates/xrpl-formal/lean/README.md) | 45 theorems about consensus and transaction execution, including quorum, XRP conservation, and replay protection |
| TLA+ / TLC | Over 4.58 million generated model states across consensus safety, preferred branches, and Negative UNL quorum |
| Miri | Undefined behavior and aliasing checks on exercised paths, including secret-key zeroization |

**[Experimental Rattle and AnTT suite](experimental/rattle/README.md).** Everything under `experimental/rattle/` is isolated from the production Cargo workspace: 9 verified consensus, crypto, storage, and DeFi kernels (99+ tests, 4.06M+ differential cases, 0 mismatches). Production builds remain standard Cargo Rust crates on Linux, macOS, and Windows.

## Verify It Yourself

Run from the repository root with Rustfmt, Clippy, and Python 3 with `cryptography` installed. Cargo may need network access on the first build to download dependencies.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo run --locked -p xrpl-pitwall -- verify tools/xrpl-pitwall/fixtures
cargo build --locked -p xrpl-validator
python3 e2e/run_e2e.py --tier all --bin target/debug/challenger -v
cargo doc --workspace --no-deps
```

The [E2E suite](docs/TESTING.md) runs **22 harness self-tests** and **114 local-cluster tests** across four tiers in roughly 12 minutes. It drives the compiled binary through config files, HTTP, and peer ports using independent Python codec and crypto implementations. Formal checks have [separate toolchain requirements](crates/xrpl-formal/README.md).

## Documentation

| Guide | What it covers |
|---|---|
| [Operating guide](docs/OPERATING.md) · [Grafana & Prometheus](deploy/grafana/README.md) | Builds, startup, dashboard, observability pack, restarts, troubleshooting, and security |
| [Configuration](docs/CONFIGURATION.md) · [Example config](challenger-example.cfg) | Config sections, CLI flags, and environment variables |
| [HTTP and JSON-RPC](docs/API.md) | Methods, telemetry schema, and Prometheus metrics |
| [Architecture](docs/ARCHITECTURE.md) | Crate boundaries, transaction flow, and state machines |
| [Transactions](docs/TRANSACTIONS.md) | Transaction types and ledger invariants |
| [Challenger Light](docs/LIGHT.md) · [Relay deployment](deploy/relay/README.md) | PWA, Rust/WASM, [JavaScript adapter](sdk/challenger-light-xrpl), Docker, wire protocol, and verification receipts |
| [Challenger Lakehouse](crates/challenger-archive/README.md) | Archive format, historical RPCs, and [comparison with xrpla](https://challenger.lukejudges.com/blog/challenger-lakehouse-vs-xrpla/) |
| [Challenger MCP](docs/AI_MCP.md) | Hosted and local clients, tool catalog, sandboxes, and signing handoff |
| [Pitwall](tools/xrpl-pitwall/README.md) | Differential execution, lazy state slicing, and golden fixtures |
| [Formal verification](crates/xrpl-formal/README.md) · [Proof ledger](crates/xrpl-formal/PROOFS.md) | Toolchains, proof scope, and results |
| [Testing](docs/TESTING.md) · [E2E suite](e2e/README.md) · [Confidential MPT vectors](fixtures/confidential/README.md) | Test layers, opaque-box E2E harness, reference proof vectors, and adding tests |
| [Benchmarks](bench/README.md) · [Storage report](bench/storebench/REPORT.md) · [Node baselines](bench/node/README.md) | Storage vs. NuDB/RocksDB, matched 8-vCPU RPC scaling, ledger close, Mesh load, and Lakehouse metrics |
| [Status](docs/STATUS.md) | Implementation, live evidence, and known gaps |
| [Alphanet 350ms](docs/ALPHANET.md) | Live 350ms 4-region sub-second consensus network, unified binary config, and architecture |
| [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) | Change guidelines and vulnerability reporting |

Open the workspace API reference locally with `cargo doc --workspace --no-deps --open`.

## Licence

[MIT](LICENSE). Challenger is an independent project. It is not affiliated with or endorsed by Ripple or the XRP Ledger Foundation.
