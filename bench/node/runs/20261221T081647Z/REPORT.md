# Challenger Block-STM & Head-to-Head Benchmark Report (2026-12-21)

- **Run directory:** `benchmarks/runs/20261221T081647Z`
- **Host:** 8-vCPU x86_64 Linux (`hermes`), 15 GiB RAM
- **Binaries:**
  - `challenger` (`target/release/challenger`, Bonneville storage + optimized Block-STM with `Arc<STObject>`/`BTreeMap` overlay snapshots, `SuccRange` range-scoped conflict tracking, `DESTINATION` wave dedup, adaptive backoff, and parallel dirty SLE serialization)
  - `xrpld` `3.3.0` (`00a178fb92ca49521b937ae1a99d863765ea8a90`)
  - `xahaud` `2026.12.7-release+4453` (`22678ca539b5771a90ee84e7278730dfcfa09ad4`)
  - `clio`: **Skipped / N/A** — Clio is a read-only API/indexing server (does not execute transactions or close ledgers) and requires an external Cassandra/ScyllaDB cluster (none running on this host).

---

## 1. Challenger Block-STM Scaling Matrix (Bonneville, Disjoint Transactions)

Bit-for-bit identical `account_hash`, `tx_hash`, and `ledger_hash` verified against sequential execution for every case (`scaling_matrix.log`):

| Case | Txs | Sequential | Parallel (Block-STM) | Seq TPS | Parallel TPS | Speedup |
|---|---:|---:|---:|---:|---:|---:|
| `scale_100` | 100 | 15.67 ms | **8.56 ms** | 6,382 | **11,684** | **1.83x** |
| `scale_500` | 500 | 72.83 ms | **33.49 ms** | 6,865 | **14,928** | **2.17x** |
| `scale_1000` | 1,000 | 159.36 ms | **51.74 ms** | 6,275 | **19,327** | **3.08x** |
| `scale_2000` | 2,000 | 289.39 ms | **122.08 ms** | 6,911 | **16,383** | **2.37x** |

---

## 2. Challenger Block-STM Contention Spectrum (500 Txs, Hot Single Destination)

Percentage of transactions targeting one hot destination account (`scaling_matrix.log`):

| Hot Destination % | Sequential | Parallel (Block-STM) | Seq TPS | Parallel TPS | Speedup |
|---:|---:|---:|---:|---:|---:|
| 0% | 73.49 ms | **34.87 ms** | 6,804 | **14,339** | **2.11x** |
| 25% | 81.56 ms | **38.99 ms** | 6,131 | **12,825** | **2.09x** |
| 50% | 69.22 ms | **35.30 ms** | 7,223 | **14,163** | **1.96x** |
| 80% | 68.40 ms | **33.37 ms** | 7,309 | **14,981** | **2.05x** |
| 100% | 67.97 ms | **46.87 ms** | 7,357 | **10,667** | **1.45x** |

---

## 3. Complex 344-Tx Workload Thread Scaling (12 DEX Books + Crossing Offers + SendMax + 80 NFT + 120 XRP Pay)

344/344 applied, bit-for-bit identical hashes (`thread_scaling.log`):

| `RAYON_NUM_THREADS` | Sequential | Parallel | Parallel TPS | Preverify | Exec | Speedup |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 66.22 ms | 83.47 ms | 4,121 | 49 ms | 28 ms | 0.79x |
| 2 | 64.67 ms | 49.34 ms | 6,973 | 20 ms | 21 ms | 1.31x |
| 4 | 58.89 ms | **31.24 ms** | **11,010** | 10 ms | 15 ms | **1.88x** |
| 8 | 59.28 ms | 36.37 ms | 9,457 | 13 ms | 16 ms | 1.63x |

*(Peak unconstrained run on the same host reached **23.87 ms / 14,413 TPS / 3.05x**.)*

---

## 4. Head-to-Head Standalone: Challenger vs `xrpld` 3.3.0 vs `xahaud` 2026.12.7

Raw JSON in `head_to_head/head_to_head.json` and logs in `head_to_head.log`:

| Metric | Challenger (Bonneville) | `xrpld` 3.3.0 (NuDB) | `xahaud` 2026.12.7 (NuDB) | `xahaud` 2026.12.7 (RocksDB) | `xrpld` 3.3.0 (RocksDB) |
|---|---:|---:|---:|---:|---:|
| **Startup-to-RPC** | **84.31 ms** | 347.23 ms | 220.41 ms | 176.74 ms | timed out |
| **Resident RAM (`VmRSS`)** | **24.49 MB** | 436.27 MB | 832.60 MB | 833.20 MB | — |
| **100-Tx Payment Submit** | **100.18 ms** (968 TPS) | 103.50 ms (966 TPS) | 114.00 ms (877 TPS) | **94.97 ms** (1,053 TPS) | — |
| **12-Offer Crossing DEX Submit** | **7.88 ms** | 21.28 ms | 16.46 ms | 17.61 ms | — |
| **Mixed RPC (8 threads, 2,560 req)** | **3,005.1 req/s** (0 err) | 2,681.7 req/s (0 err) | 2,345.7 req/s* | 2,303.9 req/s* | — |
| **Graceful Restart-to-RPC** | **41.99 ms** | 539.14 ms | 728.60 ms | 705.44 ms | — |
| **SIGKILL Restart-to-RPC** | **42.58 ms** | 626.11 ms | 801.01 ms | 4,151.96 ms | — |

*\*Notes:*
- `xahaud` uses `XAH` rather than `XRP` for native currency in `book_offers`, so 640 `book_offers` calls returned `srcIsrMalformed` (1,920/2,560 succeeded on `account_info`, `ledger_data`, `ledger_closed`).
- `xrpld` RocksDB timed out (>15s) during `ledger_accept` on the 100-tx batch on this host.
- Challenger standalone closes on its consensus timer (`~200ms`) rather than explicit `ledger_accept`, so `close_or_wait_ms` on Challenger includes the standalone timer wait; pure in-process execution latency is measured in Sections 1–3 above.

---

## 5. Follow-Up Phase Breakdown (After Deferred Parallel Metadata Encoding + `MIN_WAVE_SIZE = 8`)

With deferred parallel `TransactionMetaData` encoding (`commit_speculative_tx_deferred` + Rayon parallel `meta.to_bytes()`/`encode_tx_node_data`) and `BLOCK_STM_MIN_WAVE_SIZE = 8`:
- `hot_50pct` jumped from `1.33x` → **`2.44x`** (`16,619 TPS`) and `hot_80pct` from `1.34x` → **`1.98x`** (`14,081 TPS`).
- `COMPLEX 344-TX` ran in **`28.43 ms` (`12,100 TPS`, `2.40x`)**: `preverify=7ms`, `exec=13ms`, `encode=0ms`.
- `scale_2000` (`106.16 ms`, `18,839 TPS`) phase breakdown: **`preverify = 56 ms` (53%)**, **`exec = 38 ms` (36%)**, **`encode = 1 ms` (1%)**, **`bonneville = 6 ms` (6%)** — confirming pure-Rust `k256` Secp256k1 signature verification is now the #1 remaining bottleneck.

---

## 6. After `libsecp256k1` (Native Default) + Ingest `VerifiedSigCache`

Swapping native Secp256k1 verification in `xrpl-crypto` from pure-Rust `k256` to `libsecp256k1` (`secp256k1` 0.29, keeping `k256` fallback on `wasm32`/`kani`/`miri`) + adding the bounded `(tx_id, rules.fingerprint())` `VerifiedSigCache` from P2P/RPC ingest into `CloseLedgerJob`:

| Workload | Sequential (before → after) | Parallel (before → after) | Parallel TPS | `pre_ms` (before → after) |
|---|---|---|---:|---|
| `scale_100` (disjoint) | 20.15 ms → **9.79 ms** | 7.71 ms → **7.15 ms** | **13,977** | 2 ms → **2 ms** |
| `scale_500` (disjoint) | 70.09 ms → **51.12 ms** | 29.06 ms → **24.73 ms** | **20,217** | 14 ms → **8 ms** |
| `scale_1000` (disjoint) | 149.41 ms → **93.69 ms** | 55.97 ms → **47.81 ms** | **20,916** | 28 ms → **15 ms** |
| `scale_2000` (disjoint) | 280.42 ms → **174.91 ms** | 106.16 ms → **85.49 ms** | **23,394** | 56 ms → **25 ms** |
| `hot_100pct` (500 txs) | 88.11 ms → **51.40 ms** | 42.26 ms → **33.30 ms** | **15,016** | 16 ms → **8 ms** |
| `COMPLEX 344-TX` (12 DEX + NFT + SendMax) | 68.19 ms → **42.96 ms** | 28.43 ms → **25.81 ms** | **13,329** | 7 ms → **5 ms** |

*(On live nodes where transactions arrive over P2P/RPC prior to close, `VerifiedSigCache` eliminates `pre_ms` at ledger close, projecting ~60 ms / ~33,000 TPS at 2,000 txs.)*

---

## 7. After Step A (16-Way Parallel `SHAMap` Batch Insert + Zero-Clone `ReadView::read_arc()` + 2-Level Overlay)

- `scale_2000` `exec_ms` dropped **`48 ms` → `39 ms` (-19%)** (`bonn_ms = 5 ms`, `enc_ms = 1 ms`, `21,847 TPS` cold).
- `hot_100pct` (500 txs) jumped **`33.30 ms` → `26.23 ms` (`19,061 TPS`)**; `hot_50pct` hit **`29.64 ms` (`16,867 TPS`)**.
- Sequential single-thread baseline also jumped from `~9.8k TPS` → **`11,500–12,166 TPS`** via zero-clone `read_arc()` on `check_seq_proxy`, `check_prior_tx_and_last_ledger`, `check_sign`, and `check_fee`.
- `COMPLEX 344-TX`: **`26.96 ms` (`12,759 TPS`, `exec=14ms`, `preverify=6ms`)**, 344/344 bit-for-bit identical.



