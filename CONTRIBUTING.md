# Contributing

`xrpl-rs` is a Rust reimplementation of the XRP Ledger server. `rippled` is the reference for protocol behaviour. A change that disagrees with `rippled` on a hash, a wire byte, a `TER` code, or a consensus rule is a bug unless the test states why this tree intentionally differs.

This tree is experimental. Do not test it with real funds or mainnet keys. See [SECURITY.md](SECURITY.md) and [docs/STATUS.md](docs/STATUS.md).

The project is MIT licensed ([LICENSE](LICENSE)). Contributions are accepted under the same licence.

## Build

From the repository root:

```bash
cargo build -p xrpl-validator
```

The binary is `target/debug/challenger` (crate `xrpl-validator`). Release builds are `cargo build -p xrpl-validator --release`.

Rust edition is 2021 with `rust-version = "1.89"` (`Cargo.toml`) and a `rust-toolchain.toml` specifying the `stable` channel with `rustfmt` and `clippy`.

Runtime entry points are the `challenger` CLI (`--conf`, `--start`, `--standalone`, `--quorum`, `--peer-tls`, `init`, `tui`, `peer-probe`). Flags are listed by `challenger --help` and in `CliArgs::help_text` (`crates/xrpl-validator/src/config.rs`).

## Quality gate

Every change must pass, from the repository root:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
```

There is no `rustfmt.toml` or `clippy.toml`. Defaults apply, and warnings are denied.

`cargo test --workspace` does not run `e2e/`. If you change the validator's CLI, config, RPC, overlay handshake, or ledger behaviour, also run the relevant end-to-end tier. How to do that is in [docs/TESTING.md](docs/TESTING.md).

```bash
cargo build -p xrpl-validator
python3 e2e/run_e2e.py --tier selftest -v
python3 e2e/run_e2e.py --tier 1 -v
```

## Code style

- Format with `cargo fmt`. Do not hand-align code that rustfmt will undo.
- `clippy -D warnings` is the bar, including tests (`--all-targets`).
- Library crates enable `#![warn(missing_docs)]`. Document public items.
- Crates enable `#![deny(unsafe_op_in_unsafe_fn)]`. Do not add `unsafe`. The one existing block is `zeroize_bytes` in `crates/xrpl-crypto/src/keys.rs` (volatile zero of a seed buffer). New code does not get a second one.
- Prefer the existing error enums (`thiserror`) over panics on library paths. Tests may `unwrap` on setup.
- Keep protocol constants named and commented with the `rippled` source they follow, when you know the file. Do not invent a constant to make a test pass.

### Crate layering

Dependencies are the `[dependencies]` tables in each crate's `Cargo.toml`. Do not add an edge that points upward.

| Crate | May depend on |
|---|---|
| `xrpl-crypto` | external crates only |
| `xrpl-codec` | `xrpl-crypto` |
| `xrpl-shamap` | `xrpl-crypto` |
| `xrpl-nodestore` | `xrpl-crypto`, `xrpl-shamap` |
| `xrpl-overlay` | `xrpl-crypto`, `xrpl-codec`, `xrpl-shamap` |
| `xrpl-consensus` | `xrpl-crypto`, `xrpl-codec`, `xrpl-shamap` |
| `xrpl-tx-engine` | `xrpl-crypto`, `xrpl-codec`, `xrpl-shamap` |
| `xrpl-validator` | all of the above |

`xrpl-consensus` must not depend on `xrpl-tx-engine`. `xrpl-tx-engine` must not depend on `xrpl-consensus`, `xrpl-overlay`, or `xrpl-nodestore`. The validator crate is the only place those layers meet. Nodestore does not depend on the codec; do not add that edge unless a review shows the header format cannot live without it.

## Adding a transactor

High level. The pipeline is `preflight -> preclaim -> apply -> invariants` (`crates/xrpl-tx-engine/src/transactor.rs`).

1. If the type code is new, add it to `TransactionType` in `crates/xrpl-codec/src/types.rs` with the `rippled` numeric value. Do not renumber an existing variant.
2. Implement `Transactor` under `crates/xrpl-tx-engine/src/tx/`. Gate behaviour on `Rules` and the amendment id in `crates/xrpl-tx-engine/src/amendments.rs`. If `rippled` does not support the amendment, set `supported: false` rather than claiming support.
3. Register the type in `transactor_for` (`crates/xrpl-tx-engine/src/tx/mod.rs`) and export it from that module and from `crates/xrpl-tx-engine/src/lib.rs` if it is public. A type that is missing here returns `TemDisabled` even if the amendment flag says `supported: true`.
4. Add tests under `crates/xrpl-tx-engine/tests/` that cover success, the `TER` failures `rippled` returns, and the invariant checks. Compare field writes and metadata with `rippled`, not with a guess.
5. The running node applies transactions through `TransactionEngine`, which already calls `transactor_for`. No validator change is required unless the RPC or consensus layer must treat the type specially.

## Adding an RPC method

The HTTP server is JSON-RPC over `POST` on `[port_rpc_admin_local]` only. There is no WebSocket server. Do not add a method that pretends `[port_ws_admin_local]` is listening; that section is parsed into `ws_addr` and never bound (`crates/xrpl-validator/src/config.rs`, `src/node.rs`).

1. Match the method name in `ValidatorHandle::call_rpc` (`crates/xrpl-validator/src/node.rs`).
2. Add a `NodeCommand` variant and handle it in `NodeRuntime::handle_command` in the same file.
3. Return a `result` object shaped like `rippled`'s for that method, including `status` and the error codes already used by `RpcError` (`crates/xrpl-validator/src/error.rs`). Unknown methods must keep returning `unknownCmd`.
4. Add a test in `crates/xrpl-validator/src/rpc.rs` or `crates/xrpl-validator/tests/validator_cluster.rs`, and an end-to-end case if the method is part of the external contract.
5. Do not put consensus or ledger mutation in `rpc.rs`. That file only reads HTTP and forwards to the node task.

## Commit messages

Recent history uses a conventional-commit prefix:

```text
fix(validator): derive snapshot validated flag on cache hit
fix(tx-engine,consensus,validator): handle OfferCreate overflow as tefEXCEPTION
feat(xrpl-codec): implement canonical XRPL binary codec and STAmount math
```

Use `type(scope): imperative summary`. `fix` and `feat` are the prefixes already in the log. Scope is one or more crate names. Keep the subject to one line. The body, if any, should say what changed relative to `rippled` or to the previous behaviour, not a restatement of the diff.

## Tests and the reference

Read [docs/TESTING.md](docs/TESTING.md) before adding a test file. In particular:

- Protocol vectors belong in the crate's `tests/` file, with the source of the vector in a comment.
- Amendment list changes must update both `fixtures/mainnet-features.txt` and `fixtures/xrpld.cfg`. The Rust tests and the end-to-end harness read the same two files.
- Do not weaken a test to match a wrong hash. Fix the implementation, or document a deliberate difference and why `rippled` is not being followed.

If you are unsure whether a behaviour matches `rippled`, say so in the pull request and point at the `rippled` file you compared. Do not describe the result as ready for a public network. It is not. See [docs/STATUS.md](docs/STATUS.md).
