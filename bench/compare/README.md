# Head-to-Head Comparison: Challenger vs. `xrpld` vs. `xahaud` vs. Clio (`bench/compare/`)

Reproducible multi-node RPC scaling harness and side-by-side report comparing **Challenger (Bonneville)** against **`xrpld 3.4.1` (NuDB)**, **`xahaud` (NuDB and rwdb RAM)**, and **`Clio 2.8.0` (Cassandra 5.0)**.

- **Full recorded comparison report:** [`REPORT.md`](REPORT.md)
- **Zero-dependency Python 3 driver:** [`rpc_matrix.py`](rpc_matrix.py)

## Quick Start

Point `rpc_matrix.py` at any subset (or all four) of your local or remote JSON-RPC endpoints:

```bash
python3 bench/compare/rpc_matrix.py \
  --target challenger=http://127.0.0.1:5005 \
  --target xrpld=http://127.0.0.1:5006 \
  --target xahaud=http://127.0.0.1:5007 \
  --target clio=http://127.0.0.1:5008 \
  --profile standalone \
  --workload varied \
  --concurrency 1,8,32,64 \
  --json bench/compare/results.json
```

Pass `--workload core` for the 4-method mix (`account_info`, `ledger_data`, `book_offers`, `ledger_closed`) or `--workload varied` for the 12-method mix (adds `account_lines`, `account_objects`, `account_offers`, `account_currencies`, `account_tx`, `gateway_balances`, `ledger`, and `fee`).

For live Mainnet-synced nodes (queries `ledger_index: "validated"` and Bitstamp USD orderbook):

```bash
python3 bench/compare/rpc_matrix.py \
  --target challenger=http://127.0.0.1:5005 \
  --target xrpld=http://127.0.0.1:5006 \
  --target clio=http://127.0.0.1:5008 \
  --profile mainnet \
  --concurrency 1,8,32,64 \
  --json bench/compare/results-mainnet.json
```

## Matched Configuration Checklist (Fair Comparison)

To reproduce the 8-vCPU comparison in [`REPORT.md`](REPORT.md):

1. **Same hardware & OS:** Run each node sequentially (or pinned to identical cores) on the same host (recorded run: 8-vCPU AMD EPYC Genoa, Linux 6.8.0).
2. **Same thread budget:** 8 worker threads for Challenger (`tokio` default on 8 vCPU), `workers = 8` / 8 JobQueue threads for `xrpld` and `xahaud`, and 8 IO threads for Clio.
3. **Warning-level logging:** Disable verbose debug/trace RPC logging on all nodes so disk I/O does not bottleneck HTTP throughput.
4. **Keep-alive load generator:** `rpc_matrix.py` uses multiple worker processes (`ProcessPoolExecutor`) with persistent HTTP/1.1 keep-alive connections so Python's GIL does not cap client load.
5. **Measure total stack RSS:** Record `VmHWM` / Peak RSS for the entire serving stack (for Clio, include `clio_server` + Cassandra + backing `xrpld`).
