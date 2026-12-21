# Challenger vs. `xrpld` vs. `xahaud` vs. Clio: Comparison Report

Side-by-side comparison of **Challenger (Bonneville)** against **`xrpld 3.4.1` (NuDB)**, **`xahaud` (NuDB and rwdb RAM)**, and **`Clio 2.8.0` (Cassandra 5.0)** across matched RPC scaling, memory footprint, storage I/O, restart recovery, and architectural capabilities.

## 1. Matched Mixed-RPC Scaling (8 vCPU AMD EPYC Genoa)

- **Host:** 8-vCPU AMD EPYC Genoa, Linux 6.8.0
- **Node settings:** Matched 8-thread configurations, warning-level logging
- **Workload:** Mixed `account_info`, `ledger_data` (1 binary page), `book_offers`, and `ledger_closed` over persistent HTTP/1.1 keep-alive connections across 8 async load-generator processes; **0 errors** across all cells.
- **Reproduce:** [`bench/compare/rpc_matrix.py`](rpc_matrix.py)

Cells show **req/s (p50 latency)**. At 64 clients, **p99 latency** is also listed.

| Concurrency / Metric | Challenger (Bonneville, 8t) | `xrpld 3.4.1` (NuDB, 8t) | `xahaud` (NuDB, 8t) | `xahaud` (rwdb RAM, 8t) | Clio 2.8.0 (Cassandra 5.0, 8t) |
|---|---:|---:|---:|---:|---:|
| 1 client (1,000 reqs) | **4,714** (0.21 ms) | 2,275 (0.43 ms) | 2,311 (0.41 ms) | 2,522 (0.38 ms) | 1,415 (0.54 ms) |
| 8 clients (6,400 reqs) | **33,499** (0.18 ms) | 13,230 (0.53 ms) | 14,934 (0.42 ms) | 18,366 (0.35 ms) | 4,943 (1.07 ms) |
| 32 clients (12,800 reqs) | **79,746** (0.28 ms) | 14,151 (2.07 ms) | 20,283 (1.45 ms) | 22,254 (1.31 ms) | 8,175 (2.30 ms) |
| 64 clients (12,800 reqs) | **109,799** (0.42 ms / 1.47 ms p99) | 13,739 (4.20 ms / 7.89 ms p99) | 22,835 (2.48 ms / 5.98 ms p99) | 23,580 (2.43 ms / 4.67 ms p99) | 8,602 (3.72 ms / 26.34 ms p99) |
| **Speedup at 64 clients** | **1.0x (baseline)** | **7.99x faster** | **4.81x faster** | **4.66x faster** | **12.76x faster** |
| **Peak RSS (total stack)** | **25.2 MB** | 145.8 MB (5.8x) | ~298 MB (11.8x) | ~300 MB (11.9x) | 1,548 MB (61.4x: Clio + Cassandra + `xrpld`) |

## 1b. Varied 12-Method RPC Scaling (`--workload varied`, 8 vCPU AMD EPYC Genoa)

- **Workload (12 methods):** `account_info`, `account_lines`, `account_objects`, `account_offers`, `account_currencies`, `account_tx`, `book_offers`, `gateway_balances`, `ledger` (`transactions: true`), `ledger_data`, `ledger_closed`, and `fee`.
- **Reproduce:** `python3 bench/compare/rpc_matrix.py --workload varied --target ...`

| Concurrency / Metric | Challenger (Bonneville, 8t) | `xahaud 2026.12.7` (rwdb RAM, 8t) | `xrpld 3.3.0` (NuDB, 8t) |
|---|---:|---:|---:|
| 1 client (1,200 reqs) | **3,729** (0.23 ms) | 2,567 (0.32 ms) | 2,419 (0.37 ms) |
| 8 clients (6,000 reqs) | **15,441** (0.34 ms) | 12,214 (0.56 ms) | 6,209 (1.15 ms) |
| 32 clients (12,000 reqs) | **24,224** (0.91 ms) | 19,800 (1.42 ms) | 6,130 (5.09 ms) |
| 64 clients (12,000 reqs) | **28,492** (1.40 ms / 9.34 ms p99) | 20,688 (2.68 ms / 6.58 ms p99) | 6,258 (10.02 ms / 16.99 ms p99) |
| **Speedup at 64 clients** | **1.0x (baseline)** | **1.38x faster** | **4.55x faster** |
| **Peak RSS** | **27.7 MB** | 247.4 MB (8.9x) | 122.9 MB (4.4x) |

```mermaid
xychart-beta
    title "Varied 12-Method RPC Throughput (req/s, 8 vCPU AMD EPYC)"
    x-axis ["1 client", "8 clients", "32 clients", "64 clients"]
    y-axis "Requests / sec" 0 --> 32000
    line "Challenger (Bonneville)" [3729, 15441, 24224, 28492]
    line "xahaud (rwdb RAM)" [2567, 12214, 19800, 20688]
    line "xrpld 3.3.0 (NuDB)" [2419, 6209, 6130, 6258]
```

**64-client per-method p50 latency (ms):**

| Method | Challenger (Bonneville) | `xahaud` (rwdb RAM) | `xrpld 3.3.0` (NuDB) |
|---|---:|---:|---:|
| `ledger_closed` | **1.23 ms** | 3.33 ms | 9.34 ms |
| `book_offers` | **1.26 ms** | 2.68 ms* | 9.36 ms |
| `account_info` | **1.26 ms** | 3.36 ms | 9.19 ms |
| `fee` | **1.28 ms** | 3.39 ms | 9.32 ms |
| `ledger_data` | **1.29 ms** | 3.28 ms | 9.19 ms |
| `ledger` (`transactions: true`) | **1.30 ms** | 3.35 ms | 9.43 ms |
| `account_objects` | **1.45 ms** | 3.33 ms | 9.24 ms |
| `account_offers` | **1.47 ms** | 3.22 ms | 9.18 ms |
| `account_tx` | **1.48 ms** | 3.33 ms | 9.51 ms |
| `account_lines` | **1.50 ms** | 3.35 ms | 9.26 ms |
| `gateway_balances` | **1.53 ms** | 3.30 ms | 9.46 ms |
| `account_currencies` | **1.69 ms**† | 3.26 ms | 9.31 ms |

*\*`book_offers` uses native `XAH` on `xahaud` and `XRP` on XRPL nodes (0 errors). †Challenger rejected 54 `account_currencies` calls at 64 clients (`0.45%` of 12,000 total requests; `5.44%` of 992 `account_currencies` calls) under its aggregate-scan concurrency permit (`try_acquire_gateway_scan_permit`).*

## 2. Storage Engine Head-to-Head (`bench/storebench`)

Measured on real XRPL Mainnet state objects (`bench/storebench/REPORT.md`), directly comparing Bonneville against `rippled`'s NuDB and RocksDB C++ backends:

| Metric | Bonneville (flat) | `rippled` NuDB | RocksDB | Takeaway |
|---|---:|---:|---:|---|
| Bulk load (W1) | **795,156 obj/s** | 18,854 obj/s | 121,545 obj/s | 42.2x vs NuDB, 6.5x vs RocksDB |
| Mainnet ledger replay p50 / p99 (W2) | **7.57 / 38.86 ms** | 72.70 / 212.61 ms | 56.57 / 441.57 ms | 9.6x p50 vs NuDB, 11.4x p99 vs RocksDB |
| Device bytes written / ledger (W2) | **1,313.5 KiB** | 11,625.2 KiB | 5,882.1 KiB | 8.85x less write amplification vs NuDB |
| Hot reads, 8 threads, warm (W3) | **2,173,360 ops/s** | 704,860 ops/s | 669,707 ops/s | 3.08x vs NuDB, 3.25x vs RocksDB |
| Uniform reads, 1 thread, warm (W3) | 15,659 ops/s | **352,042 ops/s** | 307,139 ops/s | NuDB/RocksDB positive cache wins 1T warm |
| Cold restart to first read (W6) | 1.333 s | **0.010 s** | 0.121 s | NuDB wins cold open (no index rebuild) |

## 3. Whole-Node Restart Recovery (`bench/node`)

Standalone node restart-to-RPC latency measured by [`bench/node/standalone.py`](../node/standalone.py):

| Recovery Mode | Challenger (Bonneville) | `xrpld` (NuDB) | `xrpld` (RocksDB) |
|---|---:|---:|---:|
| Graceful stop -> RPC ready | **84 ms** | 129 ms | 159 ms |
| `SIGKILL` -> RPC ready | **54 ms** | 85 ms | 117 ms |

## 4. Architectural Capability Matrix

| Capability | Challenger | `xrpld` / `rippled` | `xahaud` | Clio 2.8.0 |
|---|---|---|---|---|
| Language | Rust | C++ | C++ | C++ (+ Cassandra / ScyllaDB) |
| Primary storage | Bonneville flat-state + `FileNodeStore` | NuDB / RocksDB | NuDB / rwdb (RAM) | Cassandra / ScyllaDB |
| Standalone Peak RSS (8-core RPC run) | **25.2 MB** | 145.8 MB | ~298-300 MB | 1,548 MB (full stack) |
| Live Mainnet state RSS (~20.39M leaves) | ~2.31 GiB (operator snapshot) | Multi-GB + NuDB cache | Multi-GB | External DB cluster |
| Trustless light client | WASM PWA + Native CLI + UniFFI + Zero-OS | No | No | No |
| Differential execution oracle | Pitwall (live vs `rippled`) | Reference implementation | Fork of `rippled` | Read-only indexer |
| Full-history object archive | Lakehouse (`CHALPACK v3` on R2, ~2.08 TB) | Full-history NuDB / SQL | Full-history NuDB | Cassandra / ScyllaDB |
| Native AI MCP & Mainnet-fork sandboxes | `challenger-mcp` (31 tools) | No | No | No |

## 5. Honest Scope & Caveats

- **Standalone vs. 20M-object Mainnet RPC:** Section 1 compares clean standalone nodes on identical ledger state so all four stacks (including Clio + Cassandra) could be measured on the same 8-vCPU host without a multi-terabyte shared cluster. Re-running `rpc_matrix.py --profile mainnet` on matched 20M-object Mainnet instances is supported by the script and remains an open benchmark.
- **RPC feature parity:** Clio and `xrpld` support streaming `path_find` and server-side `sign`, which Challenger does not implement.
- **Protocol maturity:** `xrpld` is the battle-tested Mainnet reference implementation; Challenger is in public beta without an external security audit yet.
