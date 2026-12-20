# Challenger

A Rust implementation of the XRP Ledger validator server, written against [`rippled`](https://github.com/XRPLF/rippled) as the reference: cryptography, the binary codec, SHAMap, a node store, the peer protocol, consensus, the transaction engine, the Bonneville flat-state engine, the Pitwall differential execution oracle, and the `challenger` validator binary that ties them together.

> **Status: public beta (not yet externally audited).**
> Continuously verified in live operation: shadowing XRPL Mainnet (154k+ consecutive validated ledgers) with Pitwall differential replay, serving the 5-region global Mainnet Light Mesh (`wss://mesh.challenger.sh`, 131k+ RPC/s), and operating dedicated non-AWS Mainnet P2P mega-hubs (`hub.challenger.sh:51235`), alongside 136 E2E tests, 62 [`xrpl-pitwall`](tools/xrpl-pitwall/README.md) golden fixtures, and the **[`xrpl-formal`](crates/xrpl-formal/README.md)** formal verification suite (Kani symbolic proofs, TLA+ consensus models, and Miri UB checks). *(Note: Challenger Alphanet is currently paused in replacement of dedicated Mainnet hubs to strengthen the core network.)* See [SECURITY.md](SECURITY.md), [docs/STATUS.md](docs/STATUS.md), and [`challenger-example.cfg`](challenger-example.cfg).

## Try it

You only need `bash` and `curl` (the script automatically installs stable Rust via `rustup` if not present).

```bash
git clone https://github.com/LJ-XRPL/challenger
cd challenger
./scripts/one-click-validator.sh --mainnet --telemetry
```

That builds the validator, generates keys and config, starts it with the live terminal TUI, and serves its web dashboard at `http://127.0.0.1:5005/dashboard`. Pass `--mainnet`, `--testnet`, or `--devnet` (or `--network <name>`) to connect to a live XRPL network, or `--cluster 5` to spin up a five-node local TLS 1.3 mesh. Press `q` or `Ctrl-C` to stop cleanly.

* **Opt-in Fleet Telemetry (`--telemetry`):** Off by default. When enabled, sends anonymous 60s performance beacons (OS/arch, CPU cores, `git_sha`, close/apply/persist ms, RSS/disk MB, tip lag, top stall handler — zero keys, zero IP storage, zero RPC queries) to the live timing sheet at **[challenger.lukejudges.com/fleet](https://challenger.lukejudges.com/fleet)**.

Then talk to it:

```bash
curl -s http://127.0.0.1:5005/ -d '{"method":"server_info","params":[{}]}'
```

The HTTP port has no password. `submit`, `feature`, and `consensus_info` require the caller to be on the admin allowlist. Generated configs allow loopback only and bind the listener to loopback. Read the [security section](docs/OPERATING.md#security) before running this on a machine other people can reach.

## Challenger Alphanet (Currently Paused — Reallocated to Mainnet Hubs)

> **Status:** Challenger Alphanet (`NetworkID: 21339`) is currently paused in replacement of dedicated hubs on XRPL Mainnet (`hub.challenger.sh:51235`) to help strengthen the core network.

Prior to pausing, Alphanet operated as a 5-city XRPL test network (4/5 BFT quorum) running **4 Challenger Rust validators** (Falkenstein, Helsinki, Ashburn, Hillsboro) alongside **1 C++ `rippled 3.3.0` parity validator** (Singapore) with bit-identical validated ledger hashes. Historical setup and observer instructions remain archived in [docs/ALPHANET.md](docs/ALPHANET.md).

## Challenger Light — Zero-Trust XRPL on Your Phone or Laptop

![Challenger Light](docs/assets/challenger-light-hero.jpg)

Verify live **XRPL Mainnet** UNL manifests (`MNF\0`), validator signatures (`VAL\0`), live consensus proposals (`PRP\0`), 80% quorum, `LWR\0` ledger headers, and 16-way SHAMap Merkle proofs (`AccountRoot` & `tx` finality) locally with **zero database and zero trust in any server**—either as an **installable phone/tablet/desktop PWA** (295 KB of Rust compiled to WebAssembly, with multi-relay failover & anti-censorship broadcast fan-out), via the drop-in **`xrpl.js` adapter** ([`sdk/challenger-light-xrpl`](sdk/challenger-light-xrpl)), or as a **standalone laptop local JSON-RPC server (`127.0.0.1:5005`)** that peers directly with `rippled` hubs via 1-RTT `TMGetLedger(LiAsNode)` and supports on-device stateless proposing (`--stateless-propose`, zero third-party hub).

```bash
# Laptop / Desktop: install & run zero-trust local JSON-RPC on 127.0.0.1:5005 (no relay, no DB)
cargo install --git https://github.com/LJ-XRPL/challenger xrpl-light-client
challenger-light
# Or enable on-device stateless proposing / 0-DB shadow validation (zero third-party hub):
challenger-light --stateless-propose --stateless-verify
# Or share bandwidth with the global mesh (wss://mesh.lukejudges.com/) directly from your light node:
challenger-light --join-mesh --mesh-url https://relay.yourdomain.com
curl -s http://127.0.0.1:5005/ -d '{"method":"account_info","params":[{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"}]}'

# Phone PWA + 1-Command Self-Hosted Relay (deploy/relay/)
cargo install --git https://github.com/LJ-XRPL/challenger xrpl-light-relay
xrpl-light-relay --network mainnet --listen 0.0.0.0:8080
```

Read **[docs/LIGHT.md](docs/LIGHT.md)** for live Mainnet verification receipts, on-device `--stateless-propose` & `SparseSHAMap` witness verification, Live Consensus Observer (`PRP\0`), multi-relay failover, the 1-command [`deploy/relay/`](deploy/relay/README.md) bundle, the drop-in [`sdk/challenger-light-xrpl`](sdk/challenger-light-xrpl/README.md) package, and iOS/Android UniFFI bindings.

## AI-Native XRPL Node (`challenger-mcp`)

Connect **Claude.ai**, **Claude Desktop**, **ChatGPT Connectors / Custom GPTs**, **Claude Code**, or **Cursor** directly to XRPL Mainnet via Challenger's native `6.2 MB` Rust **Model Context Protocol (MCP `2025-03-26`)** server:

* **Hosted MCP (zero install):** `https://challenger.lukejudges.com/mcp`
* **OpenAPI 3.1 (ChatGPT Custom GPT Actions):** `https://challenger.lukejudges.com/openapi.json`
* **Local stdio (`challenger-mcp`):**
  ```bash
  cargo install --git https://github.com/LJ-XRPL/challenger xrpl-mcp
  challenger-mcp --stdio --rpc http://127.0.0.1:5005
  ```
* **31 AI-native tools + `setup_relay` agent runbook:** verified reads, Bonneville DeFi/NFT/pathfinding RPCs & zero-trust proofs (`xrpl_network_status`, `xrpl_account_summary`, `xrpl_account_history`, `xrpl_account_query`, `xrpl_orderbook`, `xrpl_path_find`, `xrpl_amm_info`, `xrpl_account_nfts`, `xrpl_nft_offers`, `xrpl_vault_info`, `xrpl_oracle_get`, `xrpl_explain_tx`, `xrpl_ledger`, `xrpl_ledger_entry`, `xrpl_verify_proof`), Challenger Lakehouse full-history reads (`xrpl_lakehouse_status`, `xrpl_lakehouse_ledger`), in-process & native XLS-69 RPC dry-run simulation (`xrpl_simulate_tx`), ephemeral live-Mainnet-fork sandboxes (`xrpl_sandbox_create` / `exec` / `inspect` / `drop`), key-free signing handoff & pre-flight validation (`xrpl_prepare_tx`, `xrpl_submit_preflight`), Challenger Pay (`xrpl_pay_resolve`, `xrpl_pay_directory`, `xrpl_pay_prepare`), and live Challenger Mesh, zero-port AI relay setup & validator telemetry (`xrpl_mesh_status`, `xrpl_mesh_relay_health`, `xrpl_mesh_join_guide`, `xrpl_validator_perf`). See **[docs/AI_MCP.md](docs/AI_MCP.md)** and [`deploy/mcp/`](deploy/mcp).

## Matched 8-Core Benchmarks (Challenger vs `xrpld` vs `xahaud` vs `Clio`)

Measured on an 8 vCPU AMD EPYC-Genoa host (`Linux 6.8.0`) with matched 8-thread configs (`JobQueue: Using 8 threads` on C++ nodes, `warning` log level) and a GIL-free 8-process async HTTP/1.1 keep-alive load generator (`account_info`, `ledger_data`, `book_offers`, `ledger_closed`, 0 errors):

| Concurrency / Metric | **Challenger** (`bonneville`, 8t) | **`xrpld 3.4.1`** (`NuDB`, 8t) | **`xahaud`** (`NuDB`, 8t) | **`xahaud`** (`rwdb` RAM, 8t) | **Clio `2.8.0`** (`Cassandra 5.0`, 8t) |
|---|---:|---:|---:|---:|---:|
| **1 client** | **4,714 req/s** (`0.21 ms` p50) | 2,275 req/s (`0.43 ms`) | 2,311 req/s (`0.41 ms`) | 2,522 req/s (`0.38 ms`) | 1,415 req/s (`0.54 ms`) |
| **8 clients** | **33,499 req/s** (`0.18 ms` p50) | 13,230 req/s (`0.53 ms`) | 14,934 req/s (`0.42 ms`) | 18,366 req/s (`0.35 ms`) | 4,943 req/s (`1.07 ms`) |
| **32 clients** | **79,746 req/s** (`0.28 ms` p50) | 14,151 req/s (`2.07 ms`) | 20,283 req/s (`1.45 ms`) | 22,254 req/s (`1.31 ms`) | 8,175 req/s (`2.30 ms`) |
| **64 clients** | **109,799 req/s** (`0.42 ms` p50 / `1.47 ms` p99) | 13,739 req/s (`4.20 ms`) | 22,835 req/s (`2.48 ms`) | 23,580 req/s (`2.43 ms`) | 8,602 req/s (`3.72 ms`) |
| **Peak RSS** | **25.2 MB** | 145.8 MB | ~298 MB | ~300 MB | 1,548 MB (total stack) |

Full timing details: [challenger.lukejudges.com/benchmarks](https://challenger.lukejudges.com/benchmarks).

## What is in the box

| Crate | What it does |
|---|---|
| [`xrpl-crypto`](crates/xrpl-crypto) | SHA-512Half, hash prefixes, Base58Check, secp256k1 and Ed25519 keys and signatures |
| [`xrpl-codec`](crates/xrpl-codec) | Canonical binary serialization, field registry, `STAmount` arithmetic, signing digests |
| [`xrpl-shamap`](crates/xrpl-shamap) | The 16-way Merkle radix tree, snapshots, diffs, proofs, `SparseSHAMap` witness tree, ledger header hashing |
| [`xrpl-nodestore`](crates/xrpl-nodestore) | Content-addressed object store (memory and append-only file) and ledger persistence |
| [`xrpl-overlay`](crates/xrpl-overlay) | Peer framing, protobuf wire codec, `XRPL/2.2` and `XRPL/2.3` handshake, TLS 1.2/1.3 transport, peer manager |
| [`xrpl-consensus`](crates/xrpl-consensus) | Consensus as a pure state machine: proposals, disputes, close time, validations |
| [`xrpl-tx-engine`](crates/xrpl-tx-engine) | Ledger views, keylets, 78 transaction types, invariant checks, the amendment table |
| [`xrpl-validator`](crates/xrpl-validator) | The `challenger` node binary: config, ledger manager, sync, JSON-RPC, dashboard, `init` |
| [`xrpl-bonneville`](crates/xrpl-bonneville) | State objects, written once. The node opens this for a new database |
| [`xrpl-pitwall`](tools/xrpl-pitwall) | Differential execution oracle & auto-minimized reproducer harness against `rippled` |
| [`xrpl-light-core`](crates/xrpl-light-core) | Pure-Rust zero-trust verifier shared by WASM, laptop local RPC, and mobile UniFFI |
| [`xrpl-light-relay`](crates/xrpl-light-relay) | Stateless, untrusted `XRPL/2.3` peer-to-WebSocket relay with hedged proof routing & edge `submit` pre-flight |
| [`xrpl-light-client`](crates/xrpl-light-client) | `challenger-light` zero-trust local JSON-RPC (`127.0.0.1:5005`), `--join-mesh` relay serving, & `--stateless-propose` |
| [`xrpl-tui-arcade`](crates/xrpl-tui-arcade) | Zero-dependency pure-Rust 24-bit ANSI TUI Arcade (`g` hotkey in `challenger tui` & `challenger-light`: Snake, Tetris, Breakout, Space Invaders) |
| [`xrpl-light-wasm`](crates/xrpl-light-wasm) | 290 KB WebAssembly verifier + drop-in JS SDK (`light/challenger-light.js`) |
| [`xrpl-light-ffi`](crates/xrpl-light-ffi) | UniFFI Swift (iOS) and Kotlin (Android) bindings around `xrpl-light-core` |
| [`xrpl-mcp`](crates/xrpl-mcp) | Native Rust MCP (`2025-03-26`) & OpenAPI 3.1 server with in-process simulation and Mainnet-fork sandboxes |
| [`challenger-archive`](crates/challenger-archive) | **Challenger Lakehouse**: zero-trust full-history XRPL R2 packer (`CHALPACK v3`, `zstd` + dict, 20 KB HTTP Range reads, tx & account indexes) |
| [`xrpl-formal`](crates/xrpl-formal) | **Formal Verification Suite**: Kani symbolic proofs (codec, consensus, SHAMap, fees, keylets), Lean 4 proofs ([45 theorems](crates/xrpl-formal/lean/README.md) across Consensus & TxEngine), TLA+ / TLC consensus models (4.58M+ states), and Miri UB verification ([`PROOFS.md`](crates/xrpl-formal/PROOFS.md)) |
| [`experimental/rattle-shamap`](experimental/rattle-shamap/README.md) | **Experimental R&D (`x86_64-linux`):** XRPL SHAMap Merkle proof verifier & FIPS 180-4 SHA-512-Half proved down to x86-64 machine bytes in [Rattle](https://github.com/anthropics/rattle) & AnTT (`4.96 us/proof`, ~201.5k proofs/s single-core at `-O3`; production stays 100% pure Rust across Linux, macOS, and Windows) |

```text
                    xrpl-validator
   ┌───────────┬──────────┴──┬──────────────┐
nodestore   overlay      consensus      tx-engine
   └───────────┴──────┬──────┴──────────────┘
              codec       shamap
                 └── crypto ──┘
```

The four middle crates do not depend on each other. In particular consensus knows nothing about transactions: it asks the validator to close a ledger and gets a header back. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) walks through the design, the life of a transaction, and the state machines.

## What is verified vs. what is not there yet

[docs/STATUS.md](docs/STATUS.md) is the single source of truth for verification scope and known gaps. In short:

- **Offline reproducible verification:** Workspace unit & integration tests, `rippled` crypto/codec/SHAMap vectors, 136 black-box E2E tests (`e2e/run_e2e.py --tier all`), and the committed `xrpl-pitwall` golden fixture corpus (62 fixtures, 10 Mainnet) verified offline via `cargo run -p xrpl-pitwall -- verify tools/xrpl-pitwall/fixtures`.
- **Measured local throughput:** `29.5 ms` hot-path close (`33,921 TPS`) / `32.1 ms` with NodeStore persist (`31,202 TPS`) on 1,000 Ed25519 Payment transactions (8 vCPU AMD EPYC, bit-for-bit identical ledger/state/tx hashes).
- **34 JSON-RPC methods + RFC 6455 WebSocket RPC server** (`ping`, `server_info`, `server_state`, `consensus_info`, `fee`, `ledger`, `ledger_closed`, `ledger_current`, `ledger_data`, `ledger_entry`, `tx`, `transaction_entry`, `account_info`, `account_tx`, `account_objects`, `account_lines`, `account_offers`, `account_channels`, `account_currencies`, `account_nfts`, `book_offers`, `ripple_path_find`, `simulate`, `amm_info`, `vault_info`, `oracle_get`, `gateway_balances`, `deposit_authorized`, `noripple_check`, `nft_buy_offers`, `nft_sell_offers`, `submit`, `submit_multisigned`, `feature`, plus `GET /ws` with `subscribe` `ledgerClosed` events), real-time SSE telemetry (`GET /api/events`), interactive dashboard (`GET /dashboard`), and Prometheus metrics (`GET /metrics`). Streaming WebSocket `path_find` and server-side `sign` RPC are not implemented.
- **Bonneville + FileNodeStore:** State objects go to `xrpl-bonneville`; the transaction tree uses the local append-only log (`nodes.log`). A `rippled` NuDB or RocksDB directory is not opened.
- **Security:** Read/write timeouts and a 64-connection cap are enforced; no password on the HTTP port. Admin methods require the client IP to be on the allowlist (loopback-only by default; empty list denies all). No external security audit yet; see [SECURITY.md](SECURITY.md).

## Verify it yourself

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo run --locked -p xrpl-pitwall -- verify tools/xrpl-pitwall/fixtures
cargo build --locked -p xrpl-validator
python3 e2e/run_e2e.py --tier all --bin target/debug/challenger -v
```

The end-to-end suite drives the compiled binary only through its config file, HTTP port and peer port, using an independent Python implementation of the codec and crypto. It needs `python3` with the `cryptography` package. [docs/TESTING.md](docs/TESTING.md) explains what each layer covers and what is not tested.

## Documentation

| | |
|---|---|
| [Challenger Light](docs/LIGHT.md) | Trustless phone PWA (Rust/WASM), open-source relay, Docker & wire protocol |
| [Operating guide](docs/OPERATING.md) | Build, run, the dashboard, restarts, troubleshooting, security |
| [Configuration](docs/CONFIGURATION.md) | Every config section, CLI flag and environment variable |
| [Pitwall](tools/xrpl-pitwall/README.md) | Differential execution oracle, lazy state-slicing, and offline golden corpus |
| [HTTP and JSON-RPC](docs/API.md) | Methods, telemetry schema, Prometheus metrics |
| [Architecture](docs/ARCHITECTURE.md) | Crates, data flow, state machines |
| [Transactions](docs/TRANSACTIONS.md) | Every supported transaction type and ledger invariant |
| [Testing](docs/TESTING.md) | Test layers, the end-to-end suite, how to add tests |
| [Status](docs/STATUS.md) | What is implemented, verified, and missing |
| [Challenger Lakehouse](crates/challenger-archive/README.md) | Random-access full-history R2 archive (`CHALPACK v3`) vs. `xrpla` ([blog deep dive](https://challenger.lukejudges.com/blog/challenger-lakehouse-vs-xrpla/)) |
| [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) | How to change it and how to report a vulnerability |

Each crate's README is also its rustdoc front page: `cargo doc --workspace --no-deps --open`.

## Contributors

Huge thanks to everyone contributing code, reviews, testing, and XRPL ecosystem feedback to Challenger:

<table>
  <tr>
    <td align="center" width="160">
      <a href="https://github.com/naory">
        <img src="https://avatars.githubusercontent.com/u/651240?s=128&v=4" width="64" height="64" alt="@naory" /><br />
        <sub><b>@naory</b></sub>
      </a><br />
      <sub>Light <code>tx_set</code> RPC, Mesh Fleet TUI staleness &amp; identity, MCP sandbox Ed25519</sub>
    </td>
    <td align="center" width="160">
      <a href="https://github.com/BWCoast">
        <img src="https://avatars.githubusercontent.com/u/199845930?s=128&v=4" width="64" height="64" alt="@BWCoast" /><br />
        <sub><b>@BWCoast</b></sub>
      </a><br />
      <sub>Light-client TUI flicker fix, workspace <code>fmt</code> &amp; <code>clippy -D warnings</code> gate</sub>
    </td>
    <td align="center" width="160">
      <a href="https://github.com/FaGuoMa">
        <img src="https://avatars.githubusercontent.com/u/15962671?s=128&v=4" width="64" height="64" alt="@FaGuoMa" /><br />
        <sub><b>@FaGuoMa</b></sub>
      </a><br />
      <sub>Alphanet observer guide, beta security &amp; ops docs, review findings</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="160">
      <a href="https://github.com/maxthefrenchguy">
        <img src="https://avatars.githubusercontent.com/u/123536709?s=128&v=4" width="64" height="64" alt="@maxthefrenchguy" /><br />
        <sub><b>@maxthefrenchguy</b></sub>
      </a><br />
      <sub>Challenger Mesh community relay &amp; repo contributions</sub>
    </td>
    <td align="center" width="160">
      <a href="https://github.com/ajkagy">
        <img src="https://avatars.githubusercontent.com/u/6597970?s=128&v=4" width="64" height="64" alt="@ajkagy" /><br />
        <sub><b>Adam Kagy</b> (<code>@ajkagy</code>)</sub>
      </a><br />
      <sub>XRPL community testing, feedback &amp; ecosystem support</sub>
    </td>
    <td align="center" width="160">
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

Want to contribute? See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

[MIT](LICENSE). This is an independent project and is not affiliated with or endorsed by Ripple or the XRP Ledger Foundation.
