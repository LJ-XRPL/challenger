![XRPL Pitwall — Challenger Parity Engine](assets/pitwall-banner.jpg)

# `xrpl-pitwall`

**Pitwall** is Challenger's differential execution oracle and auto-minimized reproducer harness against [`rippled`](https://github.com/XRPLF/rippled).

Instead of syncing a full node and chasing `wrongLedger` hashes after the fact, Pitwall streams real validated ledgers from any `rippled` JSON-RPC endpoint (Mainnet, Testnet, or Devnet), executes every transaction through `xrpl-tx-engine`, and asserts **exact byte-for-byte equality** on:

1. the `TER` result code (`tesSUCCESS`, `tec*`),
2. the canonical binary `TransactionMetaData` (`SND\0`), and
3. the final post-state ledger entries (catching hidden `smd::NEVER` fields such as `DirectoryNode.Indexes`).

Whenever any transaction diverges by even a single byte, Pitwall prints a field-level diff and automatically saves a self-contained **~2–10 KB JSON reproducer** that replays offline in milliseconds.

---

## How lazy state-slicing works

Replaying a transaction from a 5-million-account Mainnet ledger does **not** require downloading the full ledger state:

1. Pitwall fetches the target ledger (`binary: true, expand: true`), its parent header, and the parent `Amendments` + `FeeSettings` entries in parallel.
2. It batch-prefetches every `ModifiedNode` and `DeletedNode` key referenced by the ledger's `AffectedNodes` from `seq - 1` (12-way concurrent `ledger_entry` calls over a shared TLS connector).
3. Each transaction runs inside `OpenView` with `set_read_tracker(...)` enabled. If `xrpl-tx-engine` reads any additional read-only dependency (such as an `MPTokenIssuance`, `Vault`, `LoanBroker`, `PermissionedDomain`, or `Credential`), Pitwall fetches those missing keys in one concurrent batch and re-applies until no new keys are read.
4. The resulting `pre_state` map contains **only the ~4–15 SLEs** that transaction actually touched — making every saved reproducer tiny, deterministic, and completely offline.

---

## Quickstart

Build the release binary:

```bash
cargo build -p xrpl-pitwall --release
```

### 1. Replay a slice of live ledgers

**Devnet** (`NetworkID = 2`), verifying post-state SLEs and saving any divergences:

```bash
./target/release/xrpl-pitwall replay \
  --rpc https://s.devnet.rippletest.net:51234 \
  --network-id 2 \
  --label devnet \
  --count 10 \
  --check-post-state \
  --out divergences/
```

**Mainnet** (no `--network-id`):

```bash
./target/release/xrpl-pitwall replay \
  --rpc https://xrplcluster.com \
  --label mainnet \
  --count 5 \
  --out divergences/
```

### 2. Follow a live network continuously

Stream validated ledgers as they close and dump a minimized reproducer the instant any transaction diverges:

```bash
./target/release/xrpl-pitwall follow \
  --rpc https://s.devnet.rippletest.net:51234 \
  --network-id 2 \
  --label devnet \
  --check-post-state \
  --out divergences/
```

### 3. Harvest golden fixtures & verify offline

Harvest one passing reproducer per unique `(TransactionType, TER)` pair into `fixtures/`:

```bash
./target/release/xrpl-pitwall replay \
  --rpc https://s.devnet.rippletest.net:51234 \
  --network-id 2 \
  --label devnet \
  --count 20 \
  --check-post-state \
  --harvest-golden tools/xrpl-pitwall/fixtures
```

Verify a single reproducer or an entire directory completely offline:

```bash
./target/release/xrpl-pitwall verify tools/xrpl-pitwall/fixtures
# or run the Cargo integration test suite:
cargo test -p xrpl-pitwall --offline
```

---

## CLI reference

| Flag | Commands | Description |
|---|---|---|
| `--rpc <URL>` | `replay`, `follow` | `rippled` JSON-RPC endpoint (`http://` or `https://`). Required. |
| `--start <SEQ>` | `replay`, `follow` | First ledger sequence to replay (defaults to latest validated tip). |
| `--count <N>` | `replay` | Number of consecutive ledgers to replay (default: `10`). |
| `--poll-ms <MS>` | `follow` | Polling interval in milliseconds when waiting for new validated ledgers (default: `2500`). |
| `--network-id <ID>` | `replay`, `follow` | `NetworkID` for replay-protection checks (`2` for Devnet, `1` for Testnet, omit for Mainnet). |
| `--label <NAME>` | `replay`, `follow` | Prefix for reproducer labels and saved filenames (default: `xrpl`). |
| `--out <DIR>` | `replay`, `follow` | Directory where diverging transactions are auto-saved as minimized JSON reproducers. |
| `--harvest-golden <DIR>` | `replay`, `follow` | Directory where one passing reproducer per unique `(TransactionType, TER)` is saved. |
| `--check-post-state` | `replay`, `follow` | Also fetch and assert exact binary equality on post-state SLEs (catches `smd::NEVER` diffs). |

Exit codes for `replay` and `verify`:
- `0`: all transactions/fixtures matched `rippled` byte-for-byte.
- `2` (`replay`) / `1` (`verify`): one or more divergences detected.

---

## Turning a divergence into a permanent regression test

1. Pitwall detects a mismatch and writes `divergences/<label>_<seq>_tx<idx>_<type>_<hash>.json`.
2. Re-run just that file offline while iterating on your fix in `xrpl-tx-engine`:
   ```bash
   cargo run -p xrpl-pitwall -- verify divergences/<file>.json
   ```
3. Once it prints `PASS`, move the JSON file into [`tools/xrpl-pitwall/fixtures/`](fixtures/).
4. `cargo test -p xrpl-pitwall --offline` will permanently guard against that regression in milliseconds.
