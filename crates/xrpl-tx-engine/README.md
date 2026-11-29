# xrpl-tx-engine

Deterministic XRPL transaction engine: `OpenView` / `ApplyView` / `Sandbox`, canonical `Keylet`s, the `TER` code set, a 96-entry amendment table, directory and fee helpers, 25 post-apply invariant checks, and a four-stage `Transactor` pipeline. `transactor_for` dispatches 72 transaction types. Anything else returns `None`, and `TransactionEngine::apply` reports `TemDisabled`.

It sits on layer 3. `Cargo.toml` depends only on `xrpl-crypto`, `xrpl-codec`, and `xrpl-shamap`. It does not depend on `xrpl-consensus`. Consensus asks a `LedgerExecutor` to close a ledger; the validator implements that trait by calling this crate. Do not add a dependency from `xrpl-consensus` to `xrpl-tx-engine`.

Status: verified against unit tests, `rippled` vectors, live XRPL Devnet, and live XRPL Mainnet differential replay (`xrpl-pitwall`: 2,185/2,185 exact byte-for-byte `TER`, `TxMeta`, and post-state SLE parity across 50 consecutive Mainnet ledgers). Not yet externally audited.

The full dispatch table, invariant list, and the steps to add a transactor are in `docs/TRANSACTIONS.md`.

## Module map

| File | Responsibility |
| --- | --- |
| `src/lib.rs` | Crate root and re-exports. |
| `src/transactor.rs` | `Transactor`, `PreflightContext`, `PreclaimContext`, `ApplyContext`, `apply_with_transactor`, fee/sequence/signature checks, delegation permissions. |
| `src/tx/mod.rs` | `transactor_for`, `TransactionEngine`, `apply_transaction`, batch helpers. |
| `src/tx/*.rs` | One module per family. See the table in `docs/TRANSACTIONS.md`. |
| `src/tx/flow.rs` | Payment and offer-crossing path engine (`flow`). |
| `src/tx/amm_math.rs` | AMM pool math used by `src/tx/amm.rs`. |
| `src/view.rs` | `ReadView`, `OpenView`, `ApplyView`, `Sandbox`, `PaymentSandbox`, `ApplyResult`. |
| `src/keylet.rs` | `Keylet` constructors (`account`, `offer`, `escrow`, `nftoken_page`, `amm`, `mptoken`, ...). |
| `src/ter.rs` | `TER`: 205 codes (`tel` / `tem` / `tef` / `ter` / `tes` / `tec`). |
| `src/amendments.rs` | `Rules`, `AmendmentTable`, `AMENDMENTS_96`, `feature_ids`, config parsers. |
| `src/invariants.rs` | `enforce_invariants` and the 25 checks. |
| `src/directory.rs` | Owner and book directory pages (`dir_add`, `dir_remove`, owner-count). |
| `src/fees.rs` | `FeeSettings`, `LoadFeeTrack`, reserve and reference-fee defaults. |
| `src/flags.rs` | `ApplyFlags` and `tf*` / `asf*` / `lsf*` constants. |
| `src/helpers.rs` | Balances, freeze, reserves, signer lists, trust-line create/delete. |
| `src/metadata.rs` | `TransactionMetaData` and affected-node threading. |
| `src/error.rs` | `TxEngineError`. |

## Public API

`apply_transaction` builds a default `TransactionEngine` (no load-fee track, no network id) and dispatches on `sfTransactionType`. `OpenView::new_open` is the open child of a parent header; `new_closing` is the consensus close view (`open = false`).

```rust,ignore
use xrpl_tx_engine::{apply_transaction, ApplyFlags, ApplyResult, OpenView, Rules, TER};

let mut view: OpenView = OpenView::new_open(&parent_header, &parent_state, Rules::default(), fees);
let result: ApplyResult = apply_transaction(&mut view, signed_tx, ApplyFlags::NONE)?;
// result.ter is a TER; result.applied is true only when the view committed.
assert_eq!(result.ter, TER::TesSuccess);
```

`TransactionEngine::new().with_load_fee_track(track).with_network_id(id).apply(&mut view, &tx, flags)` is the same pipeline with those checks enabled. `transactor_for(tt)` returns `Option<&'static dyn Transactor>`. `preflight_tx` and `calculate_base_fee_tx` run the matching transactor without committing. Batch inner transactions go through `apply_inner_batch_tx` / `apply_batch_transactions` (`tfAllOrNothing`, `tfOnlyOne`, `tfUntilFailure`, `tfIndependent`).

`Keylet::account(&id)`, `Keylet::offer(&id, seq)`, `Keylet::escrow(&src, seq)`, and the other constructors in `src/keylet.rs` are the ledger-entry locators. `Rules::enabled(&feature_ids::AMM)` is how a transactor reads an amendment. `load_mainnet_features_str` / `parse_amendments_cfg` parse the fixture files. `AmendmentTable` tracks votes, vetoes, and majority timing (`DEFAULT_AMENDMENT_MAJORITY_TIME` is 1_209_600 seconds).

## Protocol rules

### Pipeline

`apply_with_transactor_with_batch` runs four stages, matching the rippled split of preflight, preclaim, doApply, and invariants:

1. Preflight (stateless): `check_extra_features`, flag mask, `preflight`, signature (`check_sign`), `preflight_sig_validated`. A missing or unknown type never gets here; dispatch already returned `TemUnknown` or `TemDisabled`.
2. Preclaim (read-only view): sequence or ticket (`check_seq_proxy`), last-ledger sequence, fee (`check_fee`, including load escalation when a `LoadFeeTrack` is set), then `preclaim`.
3. Apply: fee is claimed, `do_apply` mutates a `Sandbox`, metadata is built.
4. Invariants: `enforce_invariants`. On `tecINVARIANT_FAILED` the sandbox is reset to the fee-only result and protocol invariants run again (`InvariantScope::ProtocolOnly`).

`ApplyFlags::RETRY` turns a `tec*` preclaim into a retryable `ter*`. `FAIL_HARD` does not claim a fee on `tec*`. `DRY_RUN` builds metadata without committing. `BATCH` marks an inner batch transaction. `UNLIMITED` skips load-fee privilege checks.

Signature checks accept a single secp256k1 or ed25519 signature and a multisign signer list (`K_MAX_MULTI_SIGNERS`). Pseudo-transactions (`EnableAmendment`, `SetFee`, `UNLModify`) skip the normal account signature path; `is_pseudo_tx` identifies them. `get_initiator` is `sfDelegate` when present, otherwise `sfAccount`. Delegation is rejected unless `feature_ids::PERMISSION_DELEGATION_V1_1` is enabled (`check_permission`). `permission_for_tx` is `(type code as u32) + 1`. Granular permissions exist only for `TrustSet`, `AccountSet`, `Payment`, and `MPTokenIssuanceSet`.

### Views, keylets, fees

`ReadView` is the read API (peek/read by `Keylet`, fees, rules, parent close time). `OpenView` owns the child state and transaction SHAMaps. `Sandbox` is a nested copy-on-write overlay; `PaymentSandbox` adds deferred IOU credits so a payment strand does not observe its own intermediate balances. `dir_add` / `dir_remove` maintain owner and book directories with `K_DIR_NODE_MAX_ENTRIES` per page.

`FeeSettings` carries reference fee, reserve base, and reserve increment. Defaults are the XRPL constants re-exported from `fees.rs` (`DEFAULT_BASE_FEE_DROPS`, `DEFAULT_RESERVE_BASE_DROPS`, `DEFAULT_RESERVE_INCREMENT_DROPS`, `DEFAULT_REFERENCE_FEE_UNITS`). `default_base_fee` is `base_drops * (1 + signer_count)`. Individual transactors override `calculate_base_fee` (escrow fulfillment, multisign, batch, and others).

### Amendments

`AMENDMENTS_96` is a 96-element table. Each `AmendmentInfo` has a name, `sha512Half(name)` id, a `supported` flag, and a `VoteBehavior` (`DefaultNo`, `DefaultYes`, `Obsolete`, `Retired`). `Rules` is the enabled-id set consulted by every transactor. Gating is per type, in `check_extra_features`, not a single central switch: if the required feature is off the transactor returns `TemDisabled`. Several classic types have no such gate in this tree; the dispatch table in `docs/TRANSACTIONS.md` records exactly what the code checks. `ENFORCE_INVARIANTS` gates the invariant runner itself: if it is off, `enforce_invariants` returns the transaction result unchanged.

### Flow and pathing

`xrpl_tx_engine::tx::flow::flow` is the payment and DEX crossing engine (`Payment` and `OfferCreate` call it). It walks default and explicit paths, direct steps, book steps, and XRP endpoints, and honors `SendMax`, partial payment, limit quality, permissioned-domain books, and MPT amounts when `MP_TOKENS_V2` is on. AMM pools are crossed from the same path when the pool is on the book. The function takes a `PaymentSandbox` and returns `FlowOutput`.

### Invariants

After a successful or fee-claiming apply, `enforce_invariants` runs the checks in `src/invariants.rs`. The `InvariantScope` comment says the first pass runs "11 protocol invariants"; the function body constructs 25 checks. The 25 are listed in `docs/TRANSACTIONS.md`. A failing check escalates the result to `tecINVARIANT_FAILED`.

## Tests

| File | What it covers |
| --- | --- |
| `tests/foundation_vectors.rs` | All 205 `TER` codes; `AMENDMENTS_96` against `fixtures/mainnet-features.txt` and `fixtures/xrpld.cfg`; keylets; sandbox metadata; directories; invariant pass/fail; signature, sequence, ticket, and multisign pipeline. |
| `tests/group_a_transactors.rs` | `AccountSet`, `SetRegularKey`, `SignerListSet`, `TicketCreate`, escrow create/finish/cancel, including PREIMAGE-SHA-256 conditions. |
| `tests/group_b_transactors.rs` | `TrustSet`, `OfferCreate` / `OfferCancel`, `Payment` through `flow`. |
| `tests/specialized_group_a.rs` | Checks, payment channels, `DepositPreauth`, `AccountDelete`. |
| `tests/specialized_group_b.rs` | NFToken mint/burn/offers/accept/modify and `Clawback`. |
| `tests/specialized_group_c.rs` | AMM create/deposit/withdraw/vote/bid/delete/clawback and AMM invariants. |
| `tests/specialized_group_d.rs` | DID, oracle, MPT, credentials, permissioned domains, `DelegateSet`, `Batch`, `SetFee`, `UNLModify`. |
| `tests/m7_cross_cutting.rs` | MPT and IOU payments through `flow`, check-cash of an MPT, offer crossing against XRP/IOU and XRP/MPT AMM pools, `SetFee` refreshing the open-view fee cache. |

## Known limits

- 60 types are dispatched. Still unwired, so they apply as `TemDisabled`: `VaultWithdraw`, `VaultClawback`, every lending type except `LoanBrokerSet`, `SponsorshipTransfer`, `ConfidentialMPTConvert`, `ConfidentialMPTConvertBack`, `ConfidentialMPTSend`, `ConfidentialMPTClawback`, plus XChain and the hook/nickname placeholders. Wired does not mean a public-ledger follow is safe. Withdraw, clawback, and the lending math types were left unwired because a partial apply would disagree with `rippled`. `VaultDeposit` is wired and locally verified for a first XRP deposit into an empty public vault; a FixedPrecision cash credit still returns `tecPATH_DRY`.
- Amendment gates are whatever `check_extra_features` / `preflight` return. Several long-enabled families (escrow, payment channels, checks, NFToken mint/burn/offer, account delete) have no type-level `TemDisabled` gate in this crate. Whether that matches current rippled for retired amendments was not re-checked here.
- `InvariantScope`'s doc comment says 11 protocol invariants; `enforce_invariants` runs 25 checks.
- Live Devnet & Mainnet differential parity is continuously checked via `tools/xrpl-pitwall`; see `docs/STATUS.md`.
