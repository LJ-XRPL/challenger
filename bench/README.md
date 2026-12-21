# Challenger Benchmarks

Reproducible benchmark suites, raw methodology, and recorded measurements across Challenger's storage engine, RPC server, transaction execution pipeline, light-client mesh, and full-history archive.

All numbers below distinguish **controlled single-machine runs** from **live production observations** and explicitly call out where reference implementations (`xrpld` NuDB / RocksDB) beat Challenger.

## Suite Index

| Suite | Focus | Reference Baselines | How to Run |
|---|---|---|---|
| [`bench/compare`](compare/README.md) ([full report](compare/REPORT.md)) | Head-to-head multi-node RPC scaling, Peak RSS, restart, and architectural matrix | `xrpld 3.4.1`, `xahaud`, Clio 2.8.0 | `python3 bench/compare/rpc_matrix.py --target challenger=<url> --target xrpld=<url> --target xahaud=<url> --target clio=<url>` |
| [`bench/suite`](suite/REPORT.md) ([`results.json`](suite/results.json)) | Differentiated 45-benchmark subsystem suite: decomposed `fsync` ledger close, 10/50/100-offer CLOB sweeps, XLS-30 AMM swaps, 35-UNL consensus & disputes, concurrent reader p99 during `fsync`, Light Client E2E, adversarial rejection, crypto, codec, SHAMap, and Bonneville | Reproducible single-command Rust harness | `cargo run --release --manifest-path bench/suite/Cargo.toml -- --json bench/suite/results.json` |
| [`bench/storebench`](storebench/README.md) ([full report](storebench/REPORT.md)) | Storage engine (W1-W6: bulk load, Mainnet ledger replay, cold/warm reads, `succ` scans, node-by-ID/hash, cold restart, write amp, disk, RSS) | `rippled` NuDB, RocksDB (linked via C++ shims) | `bash bench/storebench/scripts/run_bench.sh <data-dir> <work-dir>` |
| [`bench/node`](node/README.md) | 6-stage whole-node baseline (peer sync, Pitwall replay, mixed RPC, consensus, graceful/SIGKILL restart-to-RPC, compaction) | `xrpld` (NuDB & RocksDB) | `XRPLD_BIN=/path/to/xrpld bash bench/node/run-baselines.sh` |
| [`deploy/grafana/k6-mesh-global-bench.js`](../deploy/grafana/k6-mesh-global-bench.js) | Global Light Mesh relay throughput, cold-state replay, and tail latency | Multi-region relay paths | `k6 run deploy/grafana/k6-mesh-global-bench.js` |
| [`tools/xrpl-pitwall`](../tools/xrpl-pitwall/README.md) | Byte-for-byte execution parity against `rippled` (offline corpus + live Mainnet follower) | Live `rippled` Mainnet | `cargo run --locked -p xrpl-pitwall -- verify tools/xrpl-pitwall/fixtures` |

---

## 1. Storage Engine: Bonneville Flat State vs. NuDB & RocksDB (`bench/storebench`)

Measured on real XRPL Mainnet state objects on one cloud VM with a virtual SSD. Full tables, command logs, and methodology live in [`bench/storebench/REPORT.md`](storebench/REPORT.md).

| Workload | Bonneville (flat) | `rippled` NuDB | RocksDB | Bonneville vs. NuDB | Bonneville vs. RocksDB |
|---|---:|---:|---:|---:|---:|
| **W1** Bulk load (objects/s) | **795,156** | 18,854 | 121,545 | **42.17x** | **6.54x** |
| **W2** Mainnet ledger replay p50 (ms) | **7.57** | 72.70 | 56.57 | **9.61x faster** | **7.48x faster** |
| **W2** Mainnet ledger replay p99 (ms) | **38.86** | 212.61 | 441.57 | **5.47x faster** | **11.36x faster** |
| **W2** Device bytes written / ledger (KiB) | **1,313.5** | 11,625.2 | 5,882.1 | **8.85x less** | **4.48x less** |
| **W3** Uniform reads, 1T, cold (ops/s) | **7,823** | 5,904 | 2,341 | **1.33x** | **3.34x** |
| **W3** Uniform reads, 8T, cold (ops/s) | **55,926** | 19,202 | 16,908 | **2.91x** | **3.31x** |
| **W3** Uniform reads, 1T, warm (ops/s) | 15,659 | **352,042** | 307,139 | 0.04x (NuDB wins) | 0.05x (RocksDB wins) |
| **W3** Hot reads, 1T, warm (ops/s) | 552,208 | **864,521** | 639,132 | 0.64x (NuDB wins) | 0.86x (RocksDB wins) |
| **W3** Hot reads, 8T, warm (ops/s) | **2,173,360** | 704,860 | 669,707 | **3.08x** | **3.25x** |
| **W4** `succ` scan, pass 2 (ops/s) | 380,602 | **470,822** | 436,794 | 0.81x (NuDB wins) | 0.87x (RocksDB wins) |
| **W5** Node by ID, latest ledger (ops/s) | **86,685** | 9,966 | 7,066 | **8.70x** | **12.27x** |
| **W5** Node by hash (ops/s) | **902,108** | 239,859 | 218,290 | **3.76x** | **4.13x** |
| **W6** Cold restart to first read (s) | 1.333 | **0.010** | 0.121 | 0.01x (NuDB wins) | 0.09x (RocksDB wins) |
| On-disk size after W1 (GiB) | **5.85** | 6.54 | (see report) | **1.12x smaller** | (see report) |
| Peak RSS during W2 (GiB) | 1.31 | **1.28** | (see report) | 0.98x | (see report) |

**Trade-off summary:** Bonneville eliminates inner-node write amplification (8.85x less disk traffic than NuDB per ledger) and scales cleanly under 8-thread concurrent reads (3.08x-3.25x faster), at the cost of a ~1.3 s cold-boot index rebuild and slower single-thread warm cache lookups compared to NuDB's in-process positive cache.

---

## 2. Matched Multi-Node RPC Scaling (8 vCPU AMD EPYC Genoa)

Matched 8-thread configurations on an 8-vCPU AMD EPYC Genoa host running Linux 6.8.0. C++ nodes used 8 JobQueue threads and warning-level logging. Eight async load-generator processes reused HTTP/1.1 keep-alive connections across `account_info`, `ledger_data`, `book_offers`, and `ledger_closed` with zero errors.

Cells show **requests/s (p50 latency in ms)**. At 64 clients, p99 latency is also shown.

| Concurrency / Metric | Challenger (Bonneville, 8t) | `xrpld 3.4.1` (NuDB, 8t) | `xahaud` (NuDB, 8t) | `xahaud` (rwdb RAM, 8t) | Clio 2.8.0 (Cassandra 5.0, 8t) |
|---|---:|---:|---:|---:|---:|
| 1 client (1,000 reqs) | **4,714** (0.21 ms) | 2,275 (0.43 ms) | 2,311 (0.41 ms) | 2,522 (0.38 ms) | 1,415 (0.54 ms) |
| 8 clients (6,400 reqs) | **33,499** (0.18 ms) | 13,230 (0.53 ms) | 14,934 (0.42 ms) | 18,366 (0.35 ms) | 4,943 (1.07 ms) |
| 32 clients (12,800 reqs) | **79,746** (0.28 ms) | 14,151 (2.07 ms) | 20,283 (1.45 ms) | 22,254 (1.31 ms) | 8,175 (2.30 ms) |
| 64 clients (12,800 reqs) | **109,799** (0.42 ms / 1.47 ms p99) | 13,739 (4.20 ms / 7.89 ms p99) | 22,835 (2.48 ms / 5.98 ms p99) | 23,580 (2.43 ms / 4.67 ms p99) | 8,602 (3.72 ms / 26.34 ms p99) |
| Peak RSS (total stack) | **25.2 MB** | 145.8 MB | ~298 MB | ~300 MB | 1,548 MB (Clio + Cassandra + `xrpld`) |

```mermaid
xychart-beta
    title "Matched Mixed RPC Throughput (req/s, 8 vCPU AMD EPYC)"
    x-axis ["1 client", "8 clients", "32 clients", "64 clients"]
    y-axis "Requests / sec" 0 --> 115000
    line "Challenger (Bonneville)" [4714, 33499, 79746, 109799]
    line "xahaud (rwdb RAM)" [2522, 18366, 22254, 23580]
    line "xrpld 3.4.1 (NuDB)" [2275, 13230, 14151, 13739]
    line "Clio 2.8.0 (Cassandra)" [1415, 4943, 8175, 8602]
```

### 2b. Varied 12-Method RPC Scaling (`--workload varied`, 8 vCPU AMD EPYC Genoa)

To test broader real-world RPC coverage beyond the 4-method core mix, we ran a matched **12-method varied workload** (`account_info`, `account_lines`, `account_objects`, `account_offers`, `account_currencies`, `account_tx`, `book_offers`, `gateway_balances`, `ledger` with `transactions: true`, `ledger_data`, `ledger_closed`, and `fee`) sequentially on the same 8-vCPU AMD EPYC Genoa host with matched 8-thread configs:

| Concurrency / Metric | Challenger (Bonneville, 8t) | `xahaud 2026.12.7` (rwdb RAM, 8t) | `xrpld 3.3.0` (NuDB, 8t) |
|---|---:|---:|---:|
| 1 client (1,200 reqs) | **3,729** (0.23 ms) | 2,567 (0.32 ms) | 2,419 (0.37 ms) |
| 8 clients (6,000 reqs) | **15,441** (0.34 ms) | 12,214 (0.56 ms) | 6,209 (1.15 ms) |
| 32 clients (12,000 reqs) | **24,224** (0.91 ms) | 19,800 (1.42 ms) | 6,130 (5.09 ms) |
| 64 clients (12,000 reqs) | **28,492** (1.40 ms / 9.34 ms p99) | 20,688 (2.68 ms / 6.58 ms p99) | 6,258 (10.02 ms / 16.99 ms p99) |
| **Speedup at 64 clients** | **1.0x (baseline)** | **1.38x faster** | **4.55x faster** |
| **Peak RSS** | **27.7 MB** | 247.4 MB (8.9x) | 122.9 MB (4.4x) |

*Note: `xahaud` and `xrpld` had 0 errors across all 12 methods (`book_offers` used native `XAH` on `xahaud` and `XRP` on XRPL nodes). Challenger had 0 errors on 11/12 methods and 15 / 54 rejected requests on `account_currencies` at 32 / 64 clients (`0.12%` / `0.45%` of total requests; `5.44%` of 64-client `account_currencies` calls) under its aggregate-scan concurrency permit (`try_acquire_gateway_scan_permit`).*

```mermaid
xychart-beta
    title "Varied 12-Method RPC Throughput (req/s, 8 vCPU AMD EPYC)"
    x-axis ["1 client", "8 clients", "32 clients", "64 clients"]
    y-axis "Requests / sec" 0 --> 32000
    line "Challenger (Bonneville)" [3729, 15441, 24224, 28492]
    line "xahaud (rwdb RAM)" [2567, 12214, 19800, 20688]
    line "xrpld 3.3.0 (NuDB)" [2419, 6209, 6130, 6258]
```

Full side-by-side report & reproducible driver: [`bench/compare/REPORT.md`](compare/REPORT.md) · [`bench/compare/rpc_matrix.py`](compare/rpc_matrix.py) · [challenger.lukejudges.com/benchmarks](https://challenger.lukejudges.com/benchmarks).

---

## 3. Whole-Node 6-Stage Baseline (`bench/node`)

Recorded on a shared single VM using [`bench/node/run-baselines.sh`](node/run-baselines.sh) (full stage notes in [`bench/node/README.md`](node/README.md)):

| Stage | Challenger (Bonneville) | `xrpld` (NuDB) | `xrpld` (RocksDB) | Notes |
|---|---|---|---|---|
| **1. Peer bootstrap** | 0.31 s (TLS peer sync + reopen) | (open comparison) | (open comparison) | Includes integration fixture setup |
| **2. Historical Pitwall replay** | 395 / 395 matched (10 Mainnet ledgers) | Reference | Reference | Post-state verification enabled |
| **3. Small-ledger RPC smoke (8c)** | 2,113 req/s (0 err) | 3,932 req/s (0 err) | 3,698 req/s (0 err) | Earlier pre-optimization 2026-11-30 baseline on small ledger |
| **4. Consensus convergence** | 4 / 5 initial pass (5th passed on plaintext rerun) | (open comparison) | (open comparison) | Convergence, disputes, catch-up, quorum observer (observer hit TLS port on first run) |
| **5. Graceful / SIGKILL to RPC** | **84 ms / 54 ms** | 129 ms / 85 ms | 159 ms / 117 ms | Plus 10 / 10 Bonneville storage crash tests |
| **6. Compaction & retention** | **933 MB -> 321 MB in 1.21 s** | (open comparison) | (open comparison) | Synthetic 1,200 ledgers x 3,000 changes, deferred sync |

---

## 4. Ledger Close & Live Mainnet Execution Parity

### Local 1,000-tx Ledger Close (8 vCPU AMD EPYC Genoa, release build)

1,000 Ed25519 `Payment` transactions closed in a single ledger, producing bit-for-bit identical ledger, state, and transaction hashes to serial execution:

| Scope | Elapsed | Effective TPS |
|---|---:|---:|
| Hot-path close only | **29.48 ms** | **33,921 TPS** |
| Close + NodeStore persistence | **32.05 ms** | **31,202 TPS** |

### Block-STM Deep Execution & Live Mainnet Canary (2026-12-21, Step A + `libsecp256k1` + `VerifiedSigCache`)

Full reports and logs live in [`bench/node/runs/20261221T095127Z-deep/REPORT.md`](node/runs/20261221T095127Z-deep/REPORT.md) (8-vCPU Linux + head-to-head vs `xrpld 3.3.0` & `xahaud 2026.12.7`) and [`bench/node/runs/20261221T100900Z-macpro-32c/REPORT.md`](node/runs/20261221T100900Z-macpro-32c/REPORT.md) (16C/32T Xeon W-3245 Mac Pro + live Mainnet canary). Re-run via `bash bench/node/run-all.sh`:

| Workload | 8-vCPU Linux (`hermes`) | 16C/32T Xeon Mac Pro | Notes |
|---|---:|---:|---|
| **500 txs (warm sigs)** | **15.05 ms (33,220 TPS, 4.14x)** | 26.01 ms cold (19,222 TPS) | Bit-for-bit hash parity vs sequential |
| **2,000 txs (warm sigs)** | **51.12 ms (39,124 TPS, 3.52x)** | **67.85 ms (29,477 TPS)** | Cold `libsecp256k1` verify: 11 ms (~182k sigs/s on Mac Pro) |
| **5,000 txs (warm sigs)** | **131.03 ms (38,160 TPS, 3.60x)** | **153.33 ms (32,609 TPS)** | Cold `libsecp256k1` verify: 26 ms (~192k sigs/s on Mac Pro) |
| **20 × 500-tx sustained soak** | **p50 19.50 ms, 24,415 TPS** | p50 28.99 ms, 15,261 TPS | 10,000 txs with Bonneville persistence |
| **344 complex DEX/NFT/SendMax** | **23.87 ms (14,414 TPS)** | **25.19 ms at 8T (13,654 TPS, 2.08x)** | 12 DEX books + crossing offers + `SendMax` + 80 `NFTokenMint` |
| **Live Mainnet canary (Mac Pro)** | — | **`pre=1ms`, `exec=9ms`, `enc=1ms`** | 436 consecutive validated ledgers (`109136803–109137238`, 48 peers) |
| **Standalone head-to-head RPC (8c)** | **3,928 req/s (25.4 MB RSS)** | — | +68% vs `xrpld 3.3.0` NuDB (2,334 req/s, 439 MB RSS); 2.8x faster 12-offer DEX submit |

### Live Mainnet Shadow & Pitwall Differential Oracle

- **Mainnet shadow node ([`docs/STATUS.md`](../docs/STATUS.md)):** 154,701+ consecutive validated ledgers, 32 peers, 6.8+ days continuous uptime; Pitwall replayed 100,000+ transactions byte for byte over multi-week monitoring.
- **Unbundled live operator snapshot (2026-12-20, Mainnet shadow + Pitwall `--check-post-state`):** ~20.39M state leaves in ~2.31 GiB RSS with ~7 ms median ledger apply time, and 39,997,683 / 39,997,713 matched transactions across 371,696 ledgers (with a continuous 6.6M+ tx zero-divergence streak since Dec 17; not yet archived in `docs/STATUS.md`).

---

## 5. Light Mesh, Global Alphanet & Lakehouse Archive

| Workload / System | Measured Result | Reliability / Latency | Topology & Notes |
|---|---|---|---|
| **Mainnet Light Mesh (cheap reads)** | **131,000+ RPC/s** per relay path | 100.0% success, p95 <= 250 ms | 4.1M requests (`server_info`, `ledger_current`, `account_info`), zero errors, probe-limited |
| **Mainnet Light Mesh (heavy mixed reads)** | **3,420 RPC/s** sustained / **4,500 RPC/s** burst | 100.0% burst, 0 internal errors | `account_lines`, `book_offers`, `account_info` across 5 regional relays |
| **Mainnet Light Mesh (cold-state replay)** | **100,000 / 100,000** requests at 500 RPC/s | 100.00% success, 0 errors, 0 hub sheds | Concurrent cold-state k6 replay (`account_lines`, `book_offers`, `account_objects`) |
| **Global Alphanet (paused, NetworkID 21339)** | **56.4 peak TPS** (141 tx/ledger), **46.4 sustained** | 510 / 510 validated, 100% Rust/C++ hash parity | 4 Rust Challenger + 1 C++ `rippled 3.3.0` across DE, FI, US-East, US-West, SG |
| **Lakehouse Archive (`CHALPACK v3`)** | **108.8M+ ledgers** / **5.34B+ txs** in **~2.08 TB** | 2 HTTP Range reads (~12 KB footer + ~20 KB ledger) | Zstandard + 112 KB dictionary, 1,000 ledgers/pack on Cloudflare R2 ([details](../crates/challenger-archive/README.md)) |

---

## 6. Methodology Caveats & Open Comparisons

- **Single-VM vs. bare-metal NVMe:** `storebench` and the matched RPC runs were measured on single cloud VMs with virtual SSDs; numbers are relative comparisons on identical hardware, not universal upper bounds.
- **Populated Mainnet-scale RPC:** The matched 64-client RPC benchmark compares clean standalone instances on identical ledger state. Running the same head-to-head matrix under a full 20M-object Mainnet state with concurrent peer catch-up and compaction remains an open comparison.
- **Warm cache vs. cold reads:** Bonneville intentionally trades single-thread warm cache speed and cold-boot index rebuild time for flat append-only write throughput, low write amplification, and multi-thread scalability.
- **Reproduce everything:** Every suite above ships with runnable scripts or Cargo tests in this repository; see [`docs/STATUS.md`](../docs/STATUS.md) for the live verification ledger.
