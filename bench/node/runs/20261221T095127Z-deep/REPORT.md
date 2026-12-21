# Challenger Deep Benchmark Report — Step A + `libsecp256k1` + `VerifiedSigCache` (2026-12-21)

- **Run directory:** `benchmarks/runs/20261221T095127Z-deep`
- **Host:** 8-vCPU x86_64 Linux (`hermes`), 15 GiB RAM
- **Stack tested:** Challenger (`target/release/challenger`) with Block-STM `SuccRange` range-scoped conflict tracking, `Arc<STObject>`/`BTreeMap` 2-level overlay, zero-clone `ReadView::read_arc()`, deferred parallel metadata encoding, 16-way parallel `SHAMap::insert_batch_parallel`, `libsecp256k1` native default, and `(tx_id, rules.fingerprint())` `VerifiedSigCache`.

---

## 1. Deep Scaling: Cold vs. Warm `VerifiedSigCache` (500 → 5,000 Txs / Ledger, Bonneville)

Bit-for-bit identical `account_hash`, `tx_hash`, and `ledger_hash` verified across sequential, parallel-cold, and parallel-warm (`deep_suite.log`):

| Txs | Sequential | Parallel (Cold Sigs) | Cold TPS | Cold Breakdown (`pre/exec/enc/bonn`) | Parallel (Warm Sigs) | Warm TPS | Warm Speedup |
|---:|---:|---:|---:|---|---:|---:|---:|
| 500 | 62.31 ms (8,025 TPS) | **19.84 ms** | **25,207** | `6 / 9 / 1 / 2 ms` | **15.05 ms** | **33,220** | **4.14x** |
| 1,000 | 106.90 ms (9,355 TPS) | 65.16 ms | 15,348 | `25 / 32 / 2 / 3 ms` | **34.06 ms** | **29,356** | **3.14x** |
| 2,000 | 179.90 ms (11,117 TPS) | **73.73 ms** | **27,128** | `22 / 40 / 2 / 5 ms` | **51.12 ms** | **39,124** | **3.52x** |
| 5,000 | 471.88 ms (10,596 TPS) | **193.54 ms** | **25,835** | `62 / 103 / 3 / 16 ms` | **131.03 ms** | **38,160** | **3.60x** |

---

## 2. Sustained 20-Ledger Soak (20 × 500 Txs = 10,000 Txs, Warm Sigs + Bonneville Persist)

- **p50 close latency:** **`19.50 ms`**
- **p95 / max close latency:** **`33.07 ms`** (~1.1% of XRPL's 3,000 ms close window)
- **Sustained throughput:** **`24,415 TPS`** (10,000/10,000 applied)

---

## 3. Complex 344-Tx Workload (12 DEX Books + Crossing Offers + SendMax + 80 NFT + 120 XRP Pay)

- **Sequential:** `41.23 ms` (`8,344 TPS`, `exec=17ms`, `encode=0ms`)
- **Parallel (Cold Sigs):** **`23.87 ms` (`14,414 TPS`, `preverify=5ms`, `exec=12ms`, `encode=0ms`, `1.73x`)** — 344/344 applied, bit-for-bit identical.

---

## 4. Head-to-Head Standalone: Challenger vs `xrpld` 3.3.0 vs `xahaud` 2026.12.7

Raw JSON in `head_to_head/head_to_head.json` and logs in `head_to_head.log`:

| Metric | Challenger (Bonneville) | `xrpld` 3.3.0 (NuDB) | `xahaud` 2026.12.7 (NuDB) | `xahaud` 2026.12.7 (RocksDB) | `xrpld` 3.3.0 (RocksDB) |
|---|---:|---:|---:|---:|---:|
| **Startup-to-RPC** | **67.67 ms** | 540.61 ms (8.0x) | 704.76 ms (10.4x) | 314.84 ms (4.7x) | timed out |
| **Resident RAM (`VmRSS`)** | **25.41 MB** | 438.58 MB (17.3x) | 827.70 MB (32.6x) | 830.07 MB (32.7x) | — |
| **100-Tx Payment Submit** | **70.96 ms** (1,226 TPS, p50 0.58ms) | 116.06 ms (862 TPS) | 92.22 ms (1,084 TPS) | 126.03 ms (794 TPS) | — |
| **12-Offer Crossing DEX Submit** | **7.09 ms** | 19.88 ms (2.8x) | 19.46 ms (2.7x) | 18.78 ms (2.6x) | — |
| **Mixed RPC (8 threads, 2,560 req)** | **3,928.4 req/s** (0 err, p50 1.77ms) | 2,334.1 req/s (0 err) | 2,753.8 req/s* | 2,221.8 req/s* | — |
| **Graceful Restart-to-RPC** | **63.86 ms** | 557.28 ms (8.7x) | 916.08 ms (14.3x) | 848.65 ms (13.3x) | — |
| **SIGKILL Restart-to-RPC** | **54.43 ms** | 523.01 ms (9.6x) | 1,356.36 ms (24.9x) | 1,326.68 ms (24.4x) | — |

*\*`xahaud` uses `XAH` rather than `XRP` for `book_offers` (1,920/2,560 ok); `xrpld` RocksDB timed out (>15s) on `ledger_accept`; Clio is skipped/N/A (read-only API server requiring Cassandra/ScyllaDB).*
