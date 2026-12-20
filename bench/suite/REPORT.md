# Challenger Differentiated Full-Suite Benchmark Report (45 Benchmarks)

Reproducible subsystem micro- and meso-benchmarks covering cryptography, canonical binary codec, 16-way SHAMap Merkle trees & proofs, transaction engine (signed Payments, deep CLOB sweeps, XLS-30 AMM swaps), decomposed 5-phase ledger close with real `fsync`, 35-validator UNL consensus & dispute avalanche, concurrent reader/writer contention under `PerLedger` `fsync`, cold-to-verified-balance Light Client E2E, and adversarial wire-input rejection.

- **Machine-readable output (Sections 1-11):** [`results.json`](results.json)
- **Hardware:** 8-vCPU AMD EPYC Genoa (`x86_64-linux`), 15 GiB RAM (measured under `nice -n 10` on a live host, so figures represent conservative lower bounds relative to an idle bare-metal box)
- **Toolchain:** Rust `1.100.0`, `--release` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`)
- **Note on parallel latency:** For multi-threaded rows (`8T parallel`, `par-verify`, `4T readers`), `avg_us` reports amortized inverse aggregate throughput (`1 / throughput`). Where per-operation percentiles were sampled, exact `p50` and `p99` single-operation latencies are listed alongside.
- **Reproduce in one command:**

```bash
cargo run --release --manifest-path bench/suite/Cargo.toml -- --json bench/suite/results.json
```

---

## 1. Decomposed 500-Tx Ledger-Close Phase Breakdown (`close-phase`)

End-to-end breakdown of closing a 500-tx signed Ed25519 `Payment` ledger in canonical XOR order (1,000 mutated `AccountRoot` entries + 500 `TransactionWithMeta` `SND\0` leaves), comparing `SyncMode::Never` vs. `SyncMode::PerLedger` (real `fsync`):

| Phase | Elapsed | Share (w/ `fsync`) | Notes |
|---|---:|---:|---|
| **Phase 1:** `CanonicalTXSet` build + XOR sort (500) | **1.46 ms** | 6.3% | 500 txs XOR canonical ordering |
| **Phase 2:** Ed25519 sig verify (500, 8T) | **4.53 ms** | 19.5% | 8 threads parallel verification |
| **Phase 3:** TxEngine `apply` + metadata + invariants (500) | **11.19 ms** | 48.1% | canonical-order decode, precomputed apply, deferred flush |
| **Phase 4:** SHAMap state + tx-with-meta `root_hash` (500) | **2.04 ms** | 8.8% | 1000 state mutations + 500 tx leaves |
| **Phase 5a:** Bonneville commit (`SyncMode::Never`) | **2.27 ms** | (no `fsync`) | 1000 state writes persisted (**21.50 ms** total) |
| **Phase 5b:** Bonneville commit (`SyncMode::PerLedger`) | **4.04 ms** | 17.4% | 1000 state writes persisted + real `fsync` (**23.27 ms** total) |

## 2. Deep-Book CLOB Sweeps & XLS-30 AMM Swaps (`dex-amm`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| Deep CLOB sweep (10 offers in 1 tx) | **6,016 ops/s** | 166.22 us / 161.37 us p50 / 274.95 us p99 | single tx sweeps & verifies all 10 stacked offers |
| Deep CLOB sweep (50 offers in 1 tx) | **1,631 ops/s** | 613.27 us / 608.96 us p50 / 704.33 us p99 | single tx sweeps & verifies all 50 stacked offers |
| Deep CLOB sweep (100 offers in 1 tx) | **734 ops/s** | 1,362.49 us / 1,326.16 us p50 / 1,702.47 us p99 | single tx sweeps & verifies all 100 stacked offers |
| XLS-30 AMM cross-currency Payment swap | **20,812 ops/s** | 48.05 us / 44.45 us p50 / 102.08 us p99 | XRP -> USD via constant-product AMM + flow |

## 3. 35-Validator UNL Consensus & Dispute Avalanche (`consensus`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| 35-UNL VAL\0 decode + verify round (1T) | **347 ops/s** | 2,885.60 us / 2,856.68 us p50 / 3,444.00 us p99 | 35 full Ed25519 STValidations per round |
| 50-tx dispute avalanche (35 UNL peers) | **10,074 ops/s** | 99.26 us | 1,750 peer votes + 50 avalanche updates/round |

## 4. Reader/Writer Contention During `PerLedger` `fsync` Close (`contention`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| 4T readers during PerLedger fsync close | **3,567,183 ops/s** | 0.28 us (amortized) / 0.90 us p50 / 1.64 us p99 | 30 fsync commits (5.5 ms/ledger) concurrently |

## 5. Light Client Cold-to-Verified-Balance E2E (`light-e2e`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| Cold-to-verified-balance (28/35 + proof) | **438 ops/s** | 2,284.50 us / 2,279.77 us p50 / 2,453.77 us p99 | 28 VAL\0 (4312 B) + hdr (118 B) + 50k proof (1886 B) |

## 6. Adversarial / Malformed Wire Input Rejection (`adversarial`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| Reject malformed STObject blob | **11,101,758 ops/s** | 0.09 us | truncated VL/field decode |
| Reject nested STObject > MAX_DEPTH | **3,851,367 ops/s** | 0.26 us | 80-deep 0xE2 nesting MAX_DEPTH guard |
| Reject off-curve Ed25519 PublicKey | **240,898 ops/s** | 4.15 us | strict Edwards25519 decompression |
| Reject 1-bit tampered SHAMap proof | **169,458 ops/s** | 5.90 us | 10k-leaf Merkle integrity check |

## 7. Cryptography (`xrpl-crypto`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| SHA-512Half (64 B) | **3,681,063 ops/s** | 0.27 us | 64 B payload, 1 thread |
| SHA-512Half (512 B) | **825,616 ops/s** | 1.21 us | 512 B payload, 1 thread |
| SHA-512Half (4 KiB) | **113,101 ops/s** | 8.84 us | 4096 B payload, 1 thread |
| Ed25519 sign (1T) | **19,263 ops/s** | 51.91 us | 256 B message |
| Ed25519 verify (1T) | **28,983 ops/s** | 34.50 us | 256 B message |
| Ed25519 verify (parallel) | **142,642 ops/s** | 7.01 us (amortized) | 8 threads |
| secp256k1 ECDSA sign (1T) | **6,227 ops/s** | 160.58 us | RFC 6979, 256 B msg |
| secp256k1 ECDSA verify (1T) | **11,172 ops/s** | 89.51 us | 256 B msg |
| secp256k1 ECDSA verify (parallel) | **52,300 ops/s** | 19.12 us (amortized) | 8 threads |
| Base58Check AccountId encode | **1,381,697 ops/s** | 0.72 us | 20 B -> classic r-addr |
| Base58Check AccountId decode | **2,311,814 ops/s** | 0.43 us | classic r-addr -> 20 B |

## 8. Canonical Binary Codec & `STAmount` (`xrpl-codec`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| Payment STObject serialize | **13,109,442 ops/s** | 0.08 us | 176 B canonical blob |
| Payment STObject deserialize | **3,265,817 ops/s** | 0.31 us | 176 B canonical blob |
| Payment serialize_for_signing | **15,369,558 ops/s** | 0.07 us | excludes non-signing fields |
| Payment verify_transaction_signature | **26,372 ops/s** | 37.92 us | signing ser + STX\0 + Ed25519 |
| STAmount IOU add+mul+div | **4,334,202 ops/s** | 0.23 us | XRPL 16-digit mantissa normalization |

## 9. 16-Way SHAMap Merkle Radix Tree & Proofs (`xrpl-shamap`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| Insert 50k state leaves + root_hash | **972,275 ops/s** | 1.03 us | 160 B leaves, full Merkle tree build |
| Incremental 200-leaf update + root_hash | **1,238 ops/s** | 807.43 us / 738.02 us p50 / 1,399.49 us p99 | 50k-leaf tree, per-ledger mutation |
| Merkle get_proof_path (50k tree) | **827,555 ops/s** | 1.21 us | 16-way inclusion witness extraction |
| Merkle verify_proof (50k tree, 1T) | **134,316 ops/s** | 7.45 us | Light client / TMProofPath verification |

## 10. Transaction Engine (`xrpl-tx-engine`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| 1,000 signed Ed25519 Payments (1T) | **15,340 ops/s** | 65.19 us | full preflight + sig verify + meta + invariants |
| 1,000 Payments (par-verify + apply) | **26,585 ops/s** | 37.62 us (amortized) | 8 threads sig verify + sequential apply |
| CLOB DEX OfferCreate place + cross | **20,838 ops/s** | 47.99 us | XRP/USD book placement + verified full crossing |

## 11. Bonneville Flat-State Engine (`xrpl-bonneville`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| FlatState bulk load (20k x 160 B) | **637,809 ops/s** | 1.57 us | append-only log + RAM SHAMap index |
| FlatState apply_ledger (200 writes) | **589 ops/s** | 1,696.68 us / 1,388.48 us p50 / 7,764.09 us p99 | per-ledger commit latency (SyncMode::Never) |
| FlatState point get (1T, warm) | **700,964 ops/s** | 1.43 us | 20k-object state |
| FlatState snapshot get (parallel) | **5,742,842 ops/s** | 0.17 us (amortized) | 8 threads lock-free snapshot |

## 12. Offline Pitwall Golden Corpus (`tools/xrpl-pitwall/fixtures`)

Timed separately from `results.json` via `/usr/bin/time` on the release `xrpl-pitwall` binary:

```bash
cargo run --release --locked -p xrpl-pitwall -- verify tools/xrpl-pitwall/fixtures
```

- **Result:** **62 / 62 passed, 0 failed** (including 10 real Mainnet AMM, `OfferCreate`, and `Payment` fixtures)
- **Wall time:** **0.05 s** (~0.8 ms per fixture), **Peak RSS:** **7.9 MB** (`8,064 KiB`)
