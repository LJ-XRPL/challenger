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
| **Phase 1:** `CanonicalTXSet` build + XOR sort (500) | **2.89 ms** | 9.3% | 500 txs XOR canonical ordering |
| **Phase 2:** Ed25519 sig verify (500, 8T) | **5.93 ms** | 19.1% | 8 threads parallel verification |
| **Phase 3:** TxEngine `apply` + metadata + invariants (500) | **13.68 ms** | 44.0% | canonical-order decode, apply, metadata, invariants |
| **Phase 4:** SHAMap state + tx-with-meta `root_hash` (500) | **2.26 ms** | 7.3% | 1000 state mutations + 500 tx leaves |
| **Phase 5a:** Bonneville commit (`SyncMode::Never`) | **1.31 ms** | (no `fsync`) | 1000 state writes persisted (**26.07 ms** total) |
| **Phase 5b:** Bonneville commit (`SyncMode::PerLedger`) | **6.32 ms** | 20.3% | 1000 state writes persisted + real `fsync` (**31.08 ms** total) |

## 2. Deep-Book CLOB Sweeps & XLS-30 AMM Swaps (`dex-amm`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| Deep CLOB sweep (10 offers in 1 tx) | **4,438 ops/s** | 225.35 us / 166.96 us p50 / 482.70 us p99 | single tx sweeps & verifies all 10 stacked offers |
| Deep CLOB sweep (50 offers in 1 tx) | **1,627 ops/s** | 614.65 us / 608.21 us p50 / 657.23 us p99 | single tx sweeps & verifies all 50 stacked offers |
| Deep CLOB sweep (100 offers in 1 tx) | **716 ops/s** | 1,396.23 us / 1,363.43 us p50 / 1,890.83 us p99 | single tx sweeps & verifies all 100 stacked offers |
| XLS-30 AMM cross-currency Payment swap | **21,395 ops/s** | 46.74 us / 44.80 us p50 / 67.60 us p99 | XRP -> USD via constant-product AMM + flow |

## 3. 35-Validator UNL Consensus & Dispute Avalanche (`consensus`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| 35-UNL VAL\0 decode + verify round (1T) | **318 ops/s** | 3,145.51 us / 3,090.45 us p50 / 3,560.37 us p99 | 35 full Ed25519 STValidations per round |
| 50-tx dispute avalanche (35 UNL peers) | **10,262 ops/s** | 97.44 us | 1,750 peer votes + 50 avalanche updates/round |

## 4. Reader/Writer Contention During `PerLedger` `fsync` Close (`contention`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| 4T readers during PerLedger fsync close | **2,391,327 ops/s** | 0.42 us (amortized) / 1.14 us p50 / 2.23 us p99 | 30 fsync commits (7.3 ms/ledger) concurrently |

## 5. Light Client Cold-to-Verified-Balance E2E (`light-e2e`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| Cold-to-verified-balance (28/35 + proof) | **400 ops/s** | 2,499.84 us / 2,489.98 us p50 / 2,649.74 us p99 | 28 VAL\0 (4312 B) + hdr (118 B) + 50k proof (1886 B) |

## 6. Adversarial / Malformed Wire Input Rejection (`adversarial`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| Reject malformed STObject blob | **9,963,004 ops/s** | 0.10 us | truncated VL/field decode |
| Reject nested STObject > MAX_DEPTH | **3,773,725 ops/s** | 0.26 us | 80-deep 0xE2 nesting MAX_DEPTH guard |
| Reject off-curve Ed25519 PublicKey | **233,350 ops/s** | 4.29 us | strict Edwards25519 decompression |
| Reject 1-bit tampered SHAMap proof | **187,033 ops/s** | 5.35 us | 10k-leaf Merkle integrity check |

## 7. Cryptography (`xrpl-crypto`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| SHA-512Half (64 B) | **3,881,989 ops/s** | 0.26 us | 64 B payload, 1 thread |
| SHA-512Half (512 B) | **831,146 ops/s** | 1.20 us | 512 B payload, 1 thread |
| SHA-512Half (4 KiB) | **139,563 ops/s** | 7.17 us | 4096 B payload, 1 thread |
| Ed25519 sign (1T) | **19,465 ops/s** | 51.37 us | 256 B message |
| Ed25519 verify (1T) | **29,199 ops/s** | 34.25 us | 256 B message |
| Ed25519 verify (parallel) | **155,787 ops/s** | 6.42 us (amortized) | 8 threads |
| secp256k1 ECDSA sign (1T) | **6,412 ops/s** | 155.96 us | RFC 6979, 256 B msg |
| secp256k1 ECDSA verify (1T) | **11,094 ops/s** | 90.14 us | 256 B msg |
| secp256k1 ECDSA verify (parallel) | **66,320 ops/s** | 15.08 us (amortized) | 8 threads |
| Base58Check AccountId encode | **1,379,153 ops/s** | 0.73 us | 20 B -> classic r-addr |
| Base58Check AccountId decode | **2,317,700 ops/s** | 0.43 us | classic r-addr -> 20 B |

## 8. Canonical Binary Codec & `STAmount` (`xrpl-codec`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| Payment STObject serialize | **13,962,153 ops/s** | 0.07 us | 176 B canonical blob |
| Payment STObject deserialize | **3,235,363 ops/s** | 0.31 us | 176 B canonical blob |
| Payment serialize_for_signing | **16,672,897 ops/s** | 0.06 us | excludes non-signing fields |
| Payment verify_transaction_signature | **24,711 ops/s** | 40.47 us | signing ser + STX\0 + Ed25519 |
| STAmount IOU add+mul+div | **4,264,153 ops/s** | 0.23 us | XRPL 16-digit mantissa normalization |

## 9. 16-Way SHAMap Merkle Radix Tree & Proofs (`xrpl-shamap`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| Insert 50k state leaves + root_hash | **834,929 ops/s** | 1.20 us | 160 B leaves, full Merkle tree build |
| Incremental 200-leaf update + root_hash | **1,107 ops/s** | 903.21 us / 860.23 us p50 / 2,009.58 us p99 | 50k-leaf tree, per-ledger mutation |
| Merkle get_proof_path (50k tree) | **681,038 ops/s** | 1.47 us | 16-way inclusion witness extraction |
| Merkle verify_proof (50k tree, 1T) | **134,070 ops/s** | 7.46 us | Light client / TMProofPath verification |

## 10. Transaction Engine (`xrpl-tx-engine`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| 1,000 signed Ed25519 Payments (1T) | **14,949 ops/s** | 66.89 us | full preflight + sig verify + meta + invariants |
| 1,000 Payments (par-verify + apply) | **24,016 ops/s** | 41.64 us (amortized) | 8 threads sig verify + sequential apply |
| CLOB DEX OfferCreate place + cross | **19,398 ops/s** | 51.55 us | XRP/USD book placement + verified full crossing |

## 11. Bonneville Flat-State Engine (`xrpl-bonneville`)

| Benchmark | Throughput | Latency | Notes |
|---|---:|---:|---|
| FlatState bulk load (20k x 160 B) | **698,826 ops/s** | 1.43 us | append-only log + RAM SHAMap index |
| FlatState apply_ledger (200 writes) | **556 ops/s** | 1,798.78 us / 1,470.82 us p50 / 5,146.73 us p99 | per-ledger commit latency (SyncMode::Never) |
| FlatState point get (1T, warm) | **577,052 ops/s** | 1.73 us | 20k-object state |
| FlatState snapshot get (parallel) | **5,026,515 ops/s** | 0.20 us (amortized) | 8 threads lock-free snapshot |

## 12. Offline Pitwall Golden Corpus (`tools/xrpl-pitwall/fixtures`)

Timed separately from `results.json` via `/usr/bin/time` on the release `xrpl-pitwall` binary:

```bash
cargo run --release --locked -p xrpl-pitwall -- verify tools/xrpl-pitwall/fixtures
```

- **Result:** **62 / 62 passed, 0 failed** (including 10 real Mainnet AMM, `OfferCreate`, and `Payment` fixtures)
- **Wall time:** **0.05 s** (~0.8 ms per fixture), **Peak RSS:** **7.9 MB** (`8,064 KiB`)
