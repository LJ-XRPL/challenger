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
| `--exec <CMD>` | `verify` | Run fixtures against any external XRPL client speaking the `exec-response-v1` stdin/stdout JSON contract. |
| `--client <SPEC>` | `matrix` | Add a client column (`builtin` or `name=<CMD>`). May be repeated for N-way differential comparison. |
| `--markdown` | `matrix` | Emit a GitHub-flavored Markdown compatibility matrix table. |

Exit codes for `replay`, `verify`, and `matrix`:
- `0`: all transactions/fixtures matched `rippled` byte-for-byte across all clients.
- `2` (`replay`, `matrix`) / `1` (`verify`): one or more divergences detected.

---

## Multi-client interoperability (any language)

Pitwall fixtures are pure JSON + canonical XRPL hex with **zero Rust-specific encoding**, so any team building an XRPL client in Go, Zig, C++, TypeScript, Python, or Rust can use the exact same test bench.

### 1. Versioned JSON Schemas
- **Input fixture**: [`schema/fixture-v1.schema.json`](schema/fixture-v1.schema.json) (`"schema": "xrpl-pitwall/fixture/1.0.0"`, with `parent_drops` encoded as a decimal string for JS/TypeScript IEEE-754 safety, plus optional `apply_flags` and `provenance`)
- **Adapter output**: [`schema/exec-response-v1.schema.json`](schema/exec-response-v1.schema.json)

Example `fixture-v1` payload (abbreviated hex):

```json
{
  "schema": "xrpl-pitwall/fixture/1.0.0",
  "label": "devnet#97227/tx009/Payment/ABCD1234",
  "network_id": 2,
  "ledger_seq": 97227,
  "parent_hash": "8F1B...9C02",
  "parent_close_time": 849272980,
  "close_time_resolution": 10,
  "parent_drops": "99999986610278912",
  "enabled_amendments": ["41765F66...013D3A"],
  "fees": {
    "base_drops": 10,
    "reserve_base_drops": 1000000,
    "reserve_increment_drops": 200000,
    "reference_fee_units": 10
  },
  "tx_index": 9,
  "tx_blob": "1200002280000000...",
  "pre_state": {
    "1B90C220...51D8": "1100612200000000...",
    "59A3E4E6...34E2": "1100612200000000..."
  },
  "expected_ter": "tesSUCCESS",
  "expected_meta_blob": "201C00000009F8...",
  "expected_post_state": {
    "1B90C220...51D8": "1100612200000000...",
    "59A3E4E6...34E2": "1100612200000000..."
  },
  "provenance": {
    "network": "devnet",
    "tx_hash": "ABCD1234..."
  }
}
```

### 2. Execution semantics checklist (for adapter authors)
To match `rippled` byte-for-byte on every `fixture-v1` vector, an external client adapter **must**:

1. **Closing-view `close_time`**: Initialize the closing view's `close_time` to `parent_close_time + close_time_resolution` (matching `rippled`'s `Ledger::Ledger(open_ledger_t, prevLedger)`). Leaving `close_time = 0` will diverge on time-stamping transactors such as `LoanSet.StartDate`.
2. **Retired amendments**: Union `enabled_amendments` with all permanently-active `XRPL_RETIRE` amendments (e.g., `SortedDirectories`). Modern `rippled` omits retired amendments from Devnet/Testnet genesis `Amendments` SLEs.
3. **`TransactionIndex`**: Set the view's transaction counter to `tx_index` so `sfTransactionIndex` in `TransactionMetaData` matches `rippled`'s exact binary metadata.
4. **`ApplyFlags` & `NetworkID`**: Apply `apply_flags` (default `0` = `tapNONE`) and enforce `network_id` replay protection when `network_id` is non-null.
5. **`post_state` response**: Return every key present in the input fixture's `expected_post_state` mapped to its post-execution canonical SLE hex, or `null` if the entry was deleted. Any diagnostic logging should go to `stderr` so `stdout` remains pure JSON; exit non-zero on internal errors.

### 3. Plug in any client with `--exec <CMD>`
Minimal adapter skeleton (Python pseudo-code — works identically in Go, Zig, C++, TypeScript, or Rust):

```python
#!/usr/bin/env python3
import json, sys

fixture = json.load(sys.stdin)
# 1. Build in-memory view from fixture["pre_state"], fixture["enabled_amendments"] (+ XRPL_RETIRE),
#    fixture["fees"], parent_close_time, close_time = parent_close_time + close_time_resolution,
#    and tx_index = fixture["tx_index"].
# 2. Execute bytes.fromhex(fixture["tx_blob"]) with apply_flags and network_id.
ter, meta_bytes, view = execute_tx(fixture)

post_state = {
    key: (view.get_raw(key).hex().upper() if view.get_raw(key) is not None else None)
    for key in fixture.get("expected_post_state", {})
}
json.dump({"ter": ter, "meta_blob": meta_bytes.hex().upper(), "post_state": post_state}, sys.stdout)
```

Verify your client directly against Pitwall's harvested fixtures:

```bash
./target/release/xrpl-pitwall verify tools/xrpl-pitwall/fixtures \
  --exec "./my-xrpl-client --pitwall-eval"
```

Challenger ships its own reference adapter via `xrpl-pitwall eval` (reads `fixture-v1` on `stdin`, writes `exec-response-v1` on `stdout`).

### 4. N-way differential compatibility matrix (`matrix`)
Compare `rippled` (reference) against Challenger and any number of third-party clients in a single pass:

```bash
./target/release/xrpl-pitwall matrix tools/xrpl-pitwall/fixtures \
  --client builtin \
  --client "other-client=./my-xrpl-client --pitwall-eval" \
  --markdown
```

Example output:

```markdown
| Fixture | rippled | challenger | other-client |
|---|---|---|---|
| `devnet#97227/tx009/Payment/` | `tesSUCCESS` | PASS | PASS |
| `devnet#97228/tx007/LoanBrokerCoverDeposit/` | `tecFROZEN` | PASS | PASS |
| **Total** | **ref** | **15/15 (100.0%)** | **15/15 (100.0%)** |
```

### 5. Standalone corpus releases (no Rust required)
Run [`scripts/package-corpus.sh`](scripts/package-corpus.sh) (or copy the ready-to-use GitHub Actions workflow [`ci/pitwall-corpus.yml`](ci/pitwall-corpus.yml) into `.github/workflows/`) to package `schema/` + `fixtures/` + `README.md` into a standalone `xrpl-pitwall-corpus-<tag>.tar.gz` + `SHA256SUMS` release artifact that non-Rust client teams can download directly without cloning the Rust workspace.

---

## Known limitations & troubleshooting

- **`--network-id` values**: Pass `--network-id 2` for Devnet, `--network-id 1` for Testnet, and **omit** `--network-id` for Mainnet (`NetworkID` is only required on networks with ID > 1024 or when explicitly checked).
- **Public RPC rate limits**: Public endpoints (`s.devnet.rippletest.net`, `xrplcluster.com`) may throttle large `--count` sweeps when `--check-post-state` is enabled. For continuous 24/7 `follow` runs, point `--rpc` at a private or local `rippled` node.
- **Orderbook range scans (`OfferCreate` / pathfinding)**: `OpenView`'s read tracker captures point lookups (`read`/`exists`), not `SHAMap::succ` range scans across arbitrary orderbook quality pages. `OfferCreate` transactions that cross resting offers outside their `AffectedNodes` may require pre-seeding the resting `BookDirectory` root in `pre_state`.

---

## Turning a divergence into a permanent regression test

1. Pitwall detects a mismatch and writes `divergences/<label>_<seq>_tx<idx>_<type>_<hash>.json`.
2. Re-run just that file offline while iterating on your fix in `xrpl-tx-engine`:
   ```bash
   cargo run -p xrpl-pitwall -- verify divergences/<file>.json
   ```
3. Once it prints `PASS`, move the JSON file into [`tools/xrpl-pitwall/fixtures/`](fixtures/).
4. `cargo test -p xrpl-pitwall --offline` will permanently guard against that regression in milliseconds.
