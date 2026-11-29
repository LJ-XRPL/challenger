# xrpl-light-wasm

WebAssembly verification core for **Challenger Light**, compiled from `xrpl-crypto`, `xrpl-codec`, and `xrpl-shamap`.

This crate is excluded from the default workspace (`exclude` in root `Cargo.toml`) so validator contributors do not need a `wasm32-unknown-unknown` toolchain.

## Build & Test

```bash
# Native unit tests
cargo test

# Lint
cargo clippy --all-targets -- -D warnings

# Build optimized browser WASM bundle into ../../light/pkg
rustup target add wasm32-unknown-unknown
wasm-pack build --target web --out-dir ../../light/pkg
```

## Exported API

- `new LightVerifier(publisherKeyHex)` — initializes a verifier pinned to a 33-byte hex UNL publisher master key.
- `ingest_unl(unlJson, nowRippleEpoch)` — verifies the publisher `MNF\0` manifest, UNL blob signature, effective/expiration window, and validator manifests. Returns a JSON summary.
- `ingest_manifest(rawHex)` — verifies a live `TMManifest` (`MNF\0`) and updates master → ephemeral key mappings.
- `verify_validation(rawHex)` — decodes `STValidation`, verifies its `VAL\0` signature (`secp256k1` / `Ed25519`), checks UNL membership, and updates 80% quorum tracking.
- `verify_ledger_header(rawHex)` — decodes a 118-byte (or 150-byte) `LedgerHeader`, recomputes its `LWR\0` hash, and checks parent linkage & quorum status.
- `verify_account_proof(ledgerHashHex, ledgerHeaderHex?, address, pathHexJson)` — verifies a 16-way SHAMap inclusion or exclusion proof against `header.account_hash` and decodes the `AccountRoot` balance, sequence, and owner count.
- `account_to_keylet(address)` — converts a classic `r...` XRPL address into its 32-byte `AccountRoot` SHAMap keylet hex.

See [docs/LIGHT.md](../../docs/LIGHT.md) for full architecture, wire protocol, and deployment docs.
