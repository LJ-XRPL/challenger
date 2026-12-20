# Challenger Differentiated Full-Suite Benchmark Report

Reproducible subsystem micro- and meso-benchmarks covering cryptography, canonical binary codec, 16-way SHAMap Merkle trees & proofs, transaction engine (signed Payments + verified CLOB DEX crossing), Bonneville flat-state storage, and offline Pitwall golden-corpus verification.

- **Machine-readable output (Sections 1-5):** [`results.json`](results.json)
- **Hardware:** 8-vCPU AMD EPYC Genoa (`x86_64-linux`), 15 GiB RAM (measured under `nice -n 10` on a live host, so figures represent conservative lower bounds relative to an idle bare-metal box)
- **Toolchain:** Rust `1.100.0`, `--release` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`)
- **Note on parallel latency:** For multi-threaded rows (`8T parallel` / `par-verify`), the `us/op` column reports amortized inverse aggregate throughput (`1 / throughput`), not individual single-operation latency.
- **Reproduce in one command:**

```bash
cargo run --release --manifest-path bench/suite/Cargo.toml -- --json bench/suite/results.json
```

---

## 1. Cryptography (`xrpl-crypto`)

| Benchmark | Throughput | Avg / Amortized Latency | Notes |
|---|---:|---:|---|
| SHA-512Half (64 B) | **3,625,005 ops/s** | 0.28 us | 64 B payload, 1 thread |
| SHA-512Half (512 B) | **823,064 ops/s** | 1.21 us | 512 B payload, 1 thread |
| SHA-512Half (4 KiB) | **133,086 ops/s** | 7.51 us | 4096 B payload, 1 thread |
| Ed25519 sign (1T) | **17,218 ops/s** | 58.08 us | 256 B message |
| Ed25519 verify (1T) | **21,390 ops/s** | 46.75 us | 256 B message |
| Ed25519 verify (8T parallel) | **79,669 ops/s** | 12.55 us (amortized) | 8 Rayon threads |
| secp256k1 ECDSA sign (1T) | **5,547 ops/s** | 180.28 us | RFC 6979, 256 B message |
| secp256k1 ECDSA verify (1T) | **10,922 ops/s** | 91.56 us | 256 B message |
| secp256k1 ECDSA verify (8T parallel) | **30,277 ops/s** | 33.03 us (amortized) | 8 Rayon threads |
| Base58Check `AccountId` encode | **1,329,020 ops/s** | 0.75 us | 20 B -> classic `r...` address |
| Base58Check `AccountId` decode | **1,628,813 ops/s** | 0.61 us | classic `r...` address -> 20 B |

## 2. Canonical Binary Codec & `STAmount` (`xrpl-codec`)

| Benchmark | Throughput | Avg Latency | Notes |
|---|---:|---:|---|
| `Payment` `STObject` serialize | **13,732,623 ops/s** | 0.07 us | 176 B canonical XRPL blob |
| `Payment` `STObject` deserialize | **3,072,780 ops/s** | 0.33 us | 176 B canonical XRPL blob |
| `Payment` `serialize_for_signing` | **16,053,093 ops/s** | 0.06 us | Excludes non-signing fields |
| `Payment` `verify_transaction_signature` | **19,091 ops/s** | 52.38 us | Signing ser + `STX\0` + Ed25519 |
| `STAmount` IOU `add + mul + div` | **3,819,349 ops/s** | 0.26 us | XRPL 16-digit mantissa normalization |

## 3. 16-Way SHAMap Merkle Radix Tree & Proofs (`xrpl-shamap`)

| Benchmark | Throughput | Avg Latency | Notes |
|---|---:|---:|---|
| Insert 50k state leaves + `root_hash` | **811,450 leaves/s** | 1.23 us | 160 B leaves, full Merkle tree build |
| Incremental 200-leaf update + `root_hash` | **1,068 ledgers/s** | 936.52 us | 50k-leaf tree, per-ledger mutation |
| Merkle `get_proof_path` (50k tree) | **1,025,974 proofs/s** | 0.97 us | 16-way inclusion witness extraction |
| Merkle `verify_proof` (50k tree, 1T) | **162,673 proofs/s** | 6.15 us | Light client / `TMProofPath` verification |

## 4. Transaction Engine (`xrpl-tx-engine`)

| Benchmark | Throughput | Avg / Amortized Latency | Notes |
|---|---:|---:|---|
| 1,000 signed Ed25519 `Payment`s (1T) | **12,611 tx/s** | 79.30 us | Preflight + Ed25519 verify + apply + metadata + invariants |
| 1,000 `Payment`s (8T par-verify + apply) | **19,810 tx/s** | 50.48 us (amortized) | 8-thread signature pre-verify + sequential apply |
| CLOB DEX `OfferCreate` place + cross | **21,472 tx/s** | 46.57 us | XRP/USD book placement + verified full crossing |

## 5. Bonneville Flat-State Engine (`xrpl-bonneville`)

| Benchmark | Throughput | Avg / Amortized Latency | Notes |
|---|---:|---:|---|
| `FlatState` bulk load (20k x 160 B) | **528,484 obj/s** | 1.89 us | Append-only log + RAM SHAMap index + root verification |
| `FlatState` `apply_ledger` (200 writes) | **638 ledgers/s** | 1,566.80 us | Real root hash + header commit (`SyncMode::Never`) |
| `FlatState` point `get` (1T, warm) | **613,115 ops/s** | 1.63 us | 20k-object state |
| `FlatState` lock-free `snapshot().get()` (8T) | **2,444,003 ops/s** | 0.41 us (amortized) | 8 Rayon threads on immutable `StateSnapshot` |

## 6. Offline Pitwall Golden Corpus (`tools/xrpl-pitwall/fixtures`)

Timed separately from `results.json` via `/usr/bin/time` on the release `xrpl-pitwall` binary:

```bash
cargo run --release --locked -p xrpl-pitwall -- verify tools/xrpl-pitwall/fixtures
```

- **Result:** **62 / 62 passed, 0 failed** (including 10 real Mainnet AMM, `OfferCreate`, and `Payment` fixtures)
- **Wall time:** **0.05 s** (~0.8 ms per fixture)
- **Peak RSS:** **7.9 MB** (`8,064 KiB`)
