# Mac Pro 16C/32T Full-Stack Deep Benchmark & Live Mainnet Canary Report (2026-12-21)

- **Run directory:** `benchmarks/runs/20261221T100900Z-macpro-32c`
- **Host:** `MacPro.localdomain` (`tests-mac-pro`) — **Intel Xeon W-3245 @ 3.20GHz (16 physical cores / 32 threads), 160 GiB RAM, macOS Darwin 25.6.0 x86_64**
- **Stack:** Challenger Step A + `libsecp256k1` + `VerifiedSigCache` + 16-way parallel `SHAMap::insert_batch_parallel` + zero-clone `ReadView::read_arc()` + 2-level `frozen_overlay`.

---

## 1. Live Mainnet Canary Telemetry (436 Consecutive Validated Ledgers)

Captured live from `http://tests-mac-pro:5099` (`06-live-canary-snapshot.txt`) while tracking real XRPL Mainnet (`109136803–109137238`, 48 peers, 0 disconnects, 0 queue overflows):

| Live Metric (Ledger `#109137238`, 222 dirty SLEs) | Value |
|---|---:|
| **`xrpl_close_last_preverify_ms`** (`libsecp256k1` + `VerifiedSigCache`) | **`1 ms`** |
| **`xrpl_close_last_tx_exec_ms`** (Block-STM execution) | **`9 ms`** |
| **`xrpl_close_last_encode_ms`** (parallel dirty SLE encode) | **`1 ms`** |
| **`xrpl_bonneville_last_apply_ms`** (full Mainnet Bonneville commit) | `121 ms` |
| **Total close vs 3,000 ms XRPL budget** | **`132 ms` (4.4%)** |

---

## 2. Deep Execution Scaling: Cold vs. Warm `VerifiedSigCache` (500 → 5,000 Txs / Ledger)

Bit-for-bit identical hashes verified against sequential (`01-deep-suite.log`):

| Txs | Sequential | Parallel (Cold Sigs) | Cold TPS | Cold `pre_ms` (`libsecp256k1`) | Parallel (Warm Sigs) | Warm TPS | Speedup (Cold / Warm) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 500 | 61.87 ms (8,082 TPS) | **26.01 ms** | **19,222** | 4 ms | 31.50 ms | 15,875 | 2.38x / 1.96x |
| 1,000 | 91.60 ms (10,917 TPS) | **41.33 ms** | **24,193** | 6 ms | **37.66 ms** | **26,557** | 2.22x / 2.43x |
| 2,000 | 177.58 ms (11,262 TPS) | **70.28 ms** | **28,456** | **11 ms (~182k sigs/s)** | **67.85 ms** | **29,477** | 2.53x / 2.62x |
| 5,000 | 441.17 ms (11,334 TPS) | **176.97 ms** | **28,254** | **26 ms (~192k sigs/s)** | **153.33 ms** | **32,609** | 2.49x / 2.88x |

- **Sustained 20-ledger soak (`20 × 500 = 10,000` txs, Bonneville persist):** `p50 = 28.99 ms`, `p95 / max = 70.41 ms`, **`15,261 sustained TPS`**.
- **1,000-tx InMemory SHAMap hot-destination (`04-shamap-1000tx.log`):** serial `89.56 ms` (`11,166 TPS`) → parallel **`45.70 ms` (`21,880 TPS`, `1.96x`)**.

---

## 3. Complex 344-Tx DEX / NFT / SendMax Thread Scaling (`02-complex-thread-scaling.log`)

12 disjoint DEX books + crossing offers + `SendMax` cross-currency payments + 80 `NFTokenMint`s + 120 XRP payments (344/344 bit-for-bit identical):

| `RAYON_NUM_THREADS` | Sequential | Parallel | Parallel TPS | `preverify` | `exec` | Speedup |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 48.17 ms | 55.52 ms | 6,196 | 15 ms | 30 ms | 0.87x |
| 2 | 108.22 ms | 88.98 ms | 3,866 | 20 ms | 43 ms | 1.22x |
| 4 | 51.74 ms | 31.93 ms | 10,772 | 6 ms | 16 ms | 1.62x |
| **8 (sweet spot)** | 52.52 ms | **25.19 ms** | **13,654** | **3 ms** | **12 ms** | **2.08x** |
| **16 (physical cores)** | 55.59 ms | 28.23 ms | 12,184 | **3 ms** | **10 ms** | **1.97x** |
| 32 (SMT hyperthreads) | 69.97 ms | 48.69 ms | 7,065 | 4 ms | 14 ms | 1.44x |

*Takeaway:* Peak efficiency is at **8–16 physical cores** (`exec = 10–12 ms`, `preverify = 3 ms`); oversubscribing 32 SMT hyperthreads adds Rayon barrier overhead on 64-tx waves.

---

## 4. Contention Spectrum & Bonneville Storage Suite

- **Contention spectrum (`03-scaling-matrix.log`, 500 txs):** `0%` hot = `19,119 TPS` (`1.90x`), `25%` = `15,695 TPS` (`1.49x`), `50%` = `13,908 TPS` (`1.38x`), `80%` = `12,292 TPS` (`1.21x`), `100%` = **`14,678 TPS` (`1.41x`)**.
- **Bonneville retention (5/5) & random soak (1/1) (`05-bonneville-retention-soak.log`):** all passed (`16.91s` retention + `7.11s` soak).
