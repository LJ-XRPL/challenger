# XRPL Whole-Node Baseline Suite (`bench/node/`)

Six-stage whole-node benchmark harness comparing `challenger` (Bonneville) against `xrpld` (NuDB and RocksDB) on peer bootstrap, Pitwall historical replay, mixed RPC throughput, consensus convergence, graceful/SIGKILL restart-to-RPC, and compaction/retention.

Run the baseline in stage order from the repository root after building the Challenger and Pitwall release binaries. Set `XRPLD_BIN` to an absolute path to the `xrpld` binary. `REPLAY_RPC` can override the historical RPC endpoint. Output logs, `status.tsv`, and `environment.txt` are written under `bench/node/runs/<timestamp>/`.

```bash
cargo build --release -p xrpl-validator -p xrpl-pitwall
XRPLD_BIN=/absolute/path/to/xrpld bash bench/node/run-baselines.sh
```

## Results

| Stage | Observed result | Open comparison |
|---|---|---|
| 1. Peer sync | Challenger acquired a published hash from a controlled TLS peer and verified it after reopening. The integration test took 0.31 s including fixture setup. A separate consensus test also confirmed a lagging Challenger node could rejoin. | Identical populated peer fixture for both node implementations, 100/1,000-ledger backlog, traffic and resource counters |
| 2. Transaction execution | Pitwall matched 395 of 395 transactions over 10 historical mainnet ledgers with post-state checking enabled. The 133 s stage includes remote RPC fetches. | Offline execution timings in both implementations and per-ledger state and transaction roots |
| 3. RPC | Eight clients issued 2,560 mixed requests per backend with zero RPC errors. Throughput was 2,113 req/s for Challenger + Bonneville, 3,932 for xrpld + NuDB, and 3,698 for xrpld + RocksDB. | Mainnet-size state, a populated order book, transaction lookup, and RPC during peer catch-up |
| 4. Consensus | Four Challenger cases passed on the initial run, including convergence, disputed transactions, and catch-up. The quorum observer used plaintext against a TLS port and saw a reset. The observer passed when rerun against a plaintext loopback cluster. | Matched private clusters, fixed workload and measured propagation under controlled RTT and loss |
| 5. Restart | All three reopened with the expected account state. Graceful/SIGKILL-to-RPC times in ms were 84/54 for Challenger, 129/85 for NuDB, and 159/117 for RocksDB. Bonneville also passed all ten storage crash tests. | Populated database, repeat trials and SIGKILL during an active write followed by catch-up |
| 6. Retention | Bonneville compacted its synthetic object log from 933 MB to 321 MB in 1.21 s after 1,200 ledgers with 3,000 changes each. Retention and soak tests passed. | Multi-backend sustained history rotation, device writes and RPC tail latency during maintenance |

The RPC and restart results compare whole node processes on one shared VM. The mixed probe used a small ledger, one page of `ledger_data`, and an empty order book. The xrpld standalone restart probe initially failed to resolve the latest ledger via its SQL index and succeeded when given the closed ledger hash explicitly. The SIGKILL probe killed an already reopened node. The compaction result is a storage-level probe using a synthetic dataset and deferred sync.
