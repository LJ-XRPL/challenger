# Challenger Alphanet 350ms

Challenger Alphanet (`NetworkID: 21339`) is a live 5-validator, 4-region, 3-continent XRPL consensus network running sub-second deterministic finality (~365 ms p50 ledger close) on the unified `challenger` Rust binary.

- **Live dashboard & race demo:** <https://challenger.sh/alphanet>
- **Engineering write-up:** <https://challenger.sh/blog/lowering-xrpl-finality-to-350ms/>
- **Mainnet compatibility:** Alphanet 350ms runs from the exact same `challenger` binary as XRPL Mainnet (`NetworkID: 0`). Sub-second timings and high-TPS overlay tuning are activated purely via `[consensus]` in config, with zero changes to Mainnet defaults.

Test XRP on Alphanet has no monetary value.

## Live Cluster Topology

| Region | Validators | Transport |
|---|---|---|
| EU (Falkenstein) | 2 | TLS 1.3 + `txzstd=1` (direct eager push) |
| US-East (Ashburn) | 1 | TLS 1.3 + `txzstd=1` (direct eager push) |
| US-West (Hillsboro) | 1 | TLS 1.3 + `txzstd=1` (direct eager push) |
| APAC (Singapore) | 1 | TLS 1.3 + `txzstd=1` (direct eager push) |

Quorum is 4 of 5 validators (80% BFT threshold), tolerating 1 offline or slow validator without stalling ledger close.

## Key Engineering Highlights

1. **Zero wire-format breaking changes:** Keeps the standard 118-byte `LedgerHeader` (`close_time: u32`, `parent_close_time: u32`) and full `rippled` binary serialization compatibility. Sub-second consensus pacing runs on monotonic millisecond timers while preserving strictly monotonic `close_time` resolution.
2. **Adaptive quorum-RTT tx cutover (`tx_cutover_before_close_ms`):** Defers late-arriving transactions right before ledger close into the next open round so 80% of validators enter `Establish` with identical transaction sets, avoiding avalanche disputes. The cutover adapts automatically to the 80% BFT quorum peer RTT (ignoring slow outliers, preserving at least 45 ms of live open admission runway, and latching strictly on `Open` round entry).
3. **High-TPS sub-second overlay (`txzstd=1`, direct eager push):** Uses 2 ms micro-batched zstd-compressed eager push (`txrr2_enabled = false`, `tx_relay_fanout = 0`), targeting approximately 0.5 RTT propagation to eligible peers (plus batching, queueing, and transport overhead) without 1.5-RTT short-ID pull delays. Traditional 3.5s Mainnet keeps `txrr2=1` enabled for bandwidth savings across 50+ peers.
4. **Parallel Block-STM execution & async persistence:** Multi-threaded optimistic parallel transaction execution with off-loop Bonneville flat-state persistence and jittered background compaction (`300s + jitter(0..120s)`).

## Build the Unified Binary

```bash
git clone https://github.com/LJ-XRPL/challenger
cd challenger
cargo build --release --locked -p xrpl-validator --bin challenger
```

Requires stable Rust **1.89+**, a C toolchain, Make, and Perl (for vendored OpenSSL).

## Sub-Second `[consensus]` Configuration

To run a local 350ms test cluster or private sub-second XRPL network using the unified `challenger` binary, add a `[consensus]` section (legacy `[consensus_parms]` is also accepted as an alias, though the two are mutually exclusive) to your validator config:

```ini
[network_id]
21339

[consensus]
ledger_idle_interval_ms = 170
ledger_min_close_ms = 166
ledger_min_consensus_ms = 180
ledger_max_consensus_ms = 600
ledger_granularity_ms = 50
tx_cutover_before_close_ms = 95
use_monotonic_idle_timer = true
enforce_resolution_idle_floor = false
allow_subsecond_validation_signing_time = true
```

When `[consensus]` specifies a sub-second target close window (`min(ledger_idle_interval_ms, ledger_min_close_ms) + ledger_min_consensus_ms < 1000`), `challenger` automatically enables:

- `2 ms` outbound `TMTransactions` micro-batching with `txzstd=1`
- Direct eager push (`txrr2_enabled = false`, targeting approximately 0.5 RTT propagation plus batching, queueing, and transport overhead) in sub-second mode; `txrr2=1` stays enabled on 3.5s Mainnet
- `5 s` peer RTT ping interval for adaptive quorum-RTT cutover tuning
- `16,384 tx/s` per-peer admission budget and `32,768`-entry TxSet SHAMap node cache

When `[consensus]` is omitted (Mainnet, Testnet, Devnet), all standard `rippled`-compatible 3.5s consensus timings and default overlay limits remain unchanged.

## Running a Local 5-Validator Cluster

```bash
./scripts/one-click-validator.sh --cluster 5
```

This generates 5 validator identities, TLS 1.3 certificates, and configs for local testing. Add the `[consensus]` block above to each node config to test 350ms local finality.

## Public Read-Only Status & Telemetry

Query the live Alphanet status API:

```bash
curl -s https://challenger.sh/api/alphanet/status | jq '{server_state, validated_seq, p50_ms: .stats.p50_ms, p90_ms: .stats.p90_ms}'
```

For full architecture, benchmarks, and protocol clock FAQ (including `LedgerHeader` compatibility, `close_time` monotonicity, and oracle behavior), see the [350ms engineering post](https://challenger.sh/blog/lowering-xrpl-finality-to-350ms/).
