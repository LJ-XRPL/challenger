# xrpl-light-client (`challenger-light`)

A standalone, **truly trustless local XRPL JSON-RPC server** (`http://127.0.0.1:5005`) for laptops and desktops.

`challenger-light` dials public XRPL hubs directly over `XRPL/2.3` TLS (zero relay required, zero database, zero keys), verifies the signed UNL, every validator's `VAL\0` signature, 80% UNL quorum, `LWR\0` ledger headers, and 16-way SHAMap Merkle proofs locally via [`xrpl-light-core`](../xrpl-light-core), and exposes a standard `rippled`-compatible JSON-RPC endpoint on loopback.

If any remote peer lies about a single drop of XRP, `challenger-light` rejects the SHAMap proof and refuses to return forged data.

## Install & Run (1 command, any folder)

```bash
cargo install --git https://github.com/LJ-XRPL/challenger xrpl-light-client
challenger-light
```

Defaults to `--network mainnet --rpc 127.0.0.1:5005`. Then point `curl`, `xrpl.js`, or any wallet at `http://127.0.0.1:5005`:

```bash
curl -s http://127.0.0.1:5005/ \
  -d '{"method":"account_info","params":[{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"}]}'
```

## Supported JSON-RPC methods
- `server_info` — quorum-validated ledger tip, connected hubs, verified signature count
- `ledger` — quorum-verified `LedgerHeader` (`ledger_index`, `ledger_hash`, `account_hash`, `transaction_hash`, `total_coins`)
- `account_info` — locally verified 16-way SHAMap Merkle proof for `AccountRoot` (`Balance`, `Sequence`, `OwnerCount`, `Flags`)
- `ledger_entry` — locally verified 16-way SHAMap Merkle proof for any 32-byte `index` keylet
