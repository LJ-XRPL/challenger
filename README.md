# Challenger

A Rust implementation of the XRP Ledger validator server, written against [`rippled`](https://github.com/XRPLF/rippled) as the reference: cryptography, the binary codec, SHAMap, a node store, the peer protocol, consensus, the transaction engine, the Bonneville flat-state engine, the Pitwall differential execution oracle, and the `challenger` validator binary that ties them together.

> **Status: experimental alpha — not externally audited and not ready for production Mainnet keys or real funds.**
> See [SECURITY.md](SECURITY.md) for security boundaries and [docs/STATUS.md](docs/STATUS.md) for the single source of truth on what is verified offline in this repository (workspace tests, `rippled` vectors, 136 E2E tests, and 62 committed [`xrpl-pitwall`](tools/xrpl-pitwall/README.md) golden fixtures including 10 Mainnet) versus open gaps.

## Try it

You need a stable Rust toolchain and `bash`.

```bash
git clone https://github.com/LJ-XRPL/challenger
cd challenger
./scripts/one-click-validator.sh
```

That builds the validator, generates keys and config for a single local node, starts it with the live terminal TUI, and serves its web dashboard at `http://127.0.0.1:5005/dashboard`. Pass `--mainnet`, `--testnet`, or `--devnet` (or `--network <name>`) to connect to a live XRPL network, or `--cluster 5` to spin up a five-node local TLS 1.3 mesh. Press `q` or `Ctrl-C` to stop cleanly.

Then talk to it:

```bash
curl -s http://127.0.0.1:5005/ -d '{"method":"server_info","params":[{}]}'
```

The HTTP port has no password. `submit`, `feature`, and `consensus_info` require the caller to be on the admin allowlist. Generated configs allow loopback only and bind the listener to loopback. Read the [security section](docs/OPERATING.md#security) before running this on a machine other people can reach.

## Challenger Light — Zero-Trust XRPL on Your Phone or Laptop

![Challenger Light](docs/assets/challenger-light-hero.jpg)

Verify live **XRPL Mainnet** UNL manifests (`MNF\0`), validator signatures (`VAL\0`), live consensus proposals (`PRP\0`), 80% quorum, `LWR\0` ledger headers, and 16-way SHAMap Merkle proofs (`AccountRoot` & `tx` finality) locally with **zero database and zero trust in any server**—either as an **installable phone/tablet/desktop PWA** (295 KB of Rust compiled to WebAssembly, with multi-relay failover & anti-censorship broadcast fan-out), via the drop-in **`xrpl.js` adapter** ([`sdk/challenger-light-xrpl`](sdk/challenger-light-xrpl)), or as a **standalone laptop local JSON-RPC server (`127.0.0.1:5005`)** that peers directly with `rippled` hubs via 1-RTT `TMGetLedger(LiAsNode)` and supports on-device stateless proposing (`--stateless-propose`, zero third-party hub).

```bash
# Laptop / Desktop: install & run zero-trust local JSON-RPC on 127.0.0.1:5005 (no relay, no DB)
cargo install --git https://github.com/LJ-XRPL/challenger xrpl-light-client
challenger-light
# Or enable on-device stateless proposing / 0-DB shadow validation (zero third-party hub):
challenger-light --stateless-propose --stateless-verify
curl -s http://127.0.0.1:5005/ -d '{"method":"account_info","params":[{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"}]}'

# Phone PWA + 1-Command Self-Hosted Relay (deploy/relay/)
cargo install --git https://github.com/LJ-XRPL/challenger xrpl-light-relay
xrpl-light-relay --network mainnet --listen 0.0.0.0:8080
```

Read **[docs/LIGHT.md](docs/LIGHT.md)** for live Mainnet verification receipts, on-device `--stateless-propose` & `SparseSHAMap` witness verification, Live Consensus Observer (`PRP\0`), multi-relay failover, the 1-command [`deploy/relay/`](deploy/relay/README.md) bundle, the drop-in [`sdk/challenger-light-xrpl`](sdk/challenger-light-xrpl/README.md) package, and iOS/Android UniFFI bindings.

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
| [`xrpl-light-relay`](crates/xrpl-light-relay) | Stateless, untrusted `XRPL/2.3` peer-to-WebSocket relay for Challenger Light |
| [`xrpl-light-client`](crates/xrpl-light-client) | `challenger-light` zero-trust local JSON-RPC (`127.0.0.1:5005`) + on-device `--stateless-propose` |
| [`xrpl-light-wasm`](crates/xrpl-light-wasm) | 290 KB WebAssembly verifier + drop-in JS SDK (`light/challenger-light.js`) |
| [`xrpl-light-ffi`](crates/xrpl-light-ffi) | UniFFI Swift (iOS) and Kotlin (Android) bindings around `xrpl-light-core` |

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
- **18 JSON-RPC methods + RFC 6455 WebSocket RPC server** (`ping`, `server_info`, `server_state`, `consensus_info`, `fee`, `ledger`, `ledger_closed`, `ledger_current`, `ledger_data`, `ledger_entry`, `tx`, `account_info`, `account_tx`, `account_objects`, `account_lines`, `book_offers`, `submit`, `feature`, plus `GET /ws` with `subscribe` `ledgerClosed` events), real-time SSE telemetry (`GET /api/events`), interactive dashboard (`GET /dashboard`), and Prometheus metrics (`GET /metrics`). Path-finding RPC is not yet implemented.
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
| [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) | How to change it and how to report a vulnerability |

Each crate's README is also its rustdoc front page: `cargo doc --workspace --no-deps --open`.

## Licence

[MIT](LICENSE). This is an independent project and is not affiliated with or endorsed by Ripple or the XRP Ledger Foundation.
