# Architecture

`xrpl-rs` is a Rust reimplementation of an XRP Ledger server, organised as an eight-crate Cargo workspace (`Cargo.toml`, edition 2021, package version `0.1.0`, MIT licensed). The binary is `xrpl-validator` (`crates/xrpl-validator/src/main.rs`). Lower crates do not talk to the network. The validator is the only crate that wires them together.

Verified with workspace unit tests, `rippled`-derived vectors, multi-validator clusters (`crates/xrpl-validator/tests/validator_cluster.rs`, `crates/xrpl-consensus/tests/multi_validator.rs`, `e2e/`), live XRPL Devnet following, and live XRPL Mainnet peering & differential execution (`xrpl-pitwall`). See [STATUS.md](STATUS.md) for current scope and audit status.

## Crate graph

Direct dependencies are the `Cargo.toml` edges below. `xrpl-shamap` already depends on `xrpl-codec`, so `xrpl-nodestore` reaches the codec only through SHAMap. The four layer-3 crates do not depend on each other. In particular, `xrpl-consensus` does not depend on `xrpl-tx-engine`.

```mermaid
flowchart BT
  crypto["xrpl-crypto<br/>layer 0"]
  codec["xrpl-codec<br/>layer 1"]
  shamap["xrpl-shamap<br/>layer 2"]
  nodestore["xrpl-nodestore"]
  overlay["xrpl-overlay"]
  consensus["xrpl-consensus"]
  tx["xrpl-tx-engine"]
  validator["xrpl-validator<br/>layer 4"]

  codec --> crypto
  shamap --> codec
  shamap --> crypto
  nodestore --> shamap
  nodestore --> crypto
  overlay --> shamap
  overlay --> codec
  overlay --> crypto
  consensus --> shamap
  consensus --> codec
  consensus --> crypto
  tx --> shamap
  tx --> codec
  tx --> crypto
  validator --> nodestore
  validator --> overlay
  validator --> consensus
  validator --> tx
  validator --> shamap
  validator --> codec
  validator --> crypto
```

ASCII fallback (direct edges only; layer-3 crates are siblings):

```
                         xrpl-validator
            ____________/    |    |    \____________
           /                 |    |                 \
  xrpl-nodestore   xrpl-overlay  xrpl-consensus  xrpl-tx-engine
           \                 |    |                 /
            \________________|____|________________/
                              |
                         xrpl-shamap
                              |
                         xrpl-codec
                              |
                         xrpl-crypto
```

| Crate | Layer | Direct dependencies | Owns |
| --- | --- | --- | --- |
| `xrpl-crypto` | 0 | none in-workspace | SHA-512Half, `HashPrefix`, Base58Check, keys, signatures |
| `xrpl-codec` | 1 | crypto | `STObject` binary codec, `SField` registry, `STAmount`, signing bytes |
| `xrpl-shamap` | 2 | crypto, codec | 16-way SHAMap, ledger header, proofs, tree sync helpers |
| `xrpl-nodestore` | 3 | crypto, shamap | `NodeObject` blobs, memory and file stores, ledger snapshots |
| `xrpl-overlay` | 3 | crypto, codec, shamap | 6-byte framing, protobuf messages, handshake, peer manager |
| `xrpl-consensus` | 3 | crypto, codec, shamap | RCPA state machine, proposals, validations, sans-IO actions |
| `xrpl-tx-engine` | 3 | crypto, codec, shamap | `OpenView`, transactors, fees, amendments, invariants |
| `xrpl-validator` | 4 | all seven | process, JSON-RPC, open ledger, `LedgerManager`, sync |

## What each crate owns

**`xrpl-crypto`** (`crates/xrpl-crypto/src/lib.rs`). Hashing and identity. `sha512_half` is SHA-512 truncated to 32 bytes. `HashPrefix` is the 4-byte big-endian domain tag prepended before that hash (`crates/xrpl-crypto/src/hash.rs`). Account IDs are `RIPEMD160(SHA256(33-byte public key))` (`crates/xrpl-crypto/src/account.rs`). Seeds, secp256k1, and Ed25519 live in `crates/xrpl-crypto/src/keys.rs`.

**`xrpl-codec`** (`crates/xrpl-codec/src/lib.rs`). Canonical field-sorted binary objects and JSON conversion. It does not apply transactions. Signing helpers (`sign_transaction`, `transaction_id`, proposal and validation bytes) call into crypto; they do not keep key material.

**`xrpl-shamap`** (`crates/xrpl-shamap/src/lib.rs`). The ledger's Merkle trees and the 118-byte header that commits to them. A `SHAMap` is copy-on-write: clone and snapshot share `Arc` nodes and copy only the path that a write touches (`crates/xrpl-shamap/src/map.rs`). It does not persist nodes and it does not decide which transactions belong in a ledger.

**`xrpl-nodestore`** (`crates/xrpl-nodestore/src/lib.rs`). Content-addressed blobs plus helpers that save and load a closed ledger. The 9-byte object prefix matches `rippled`'s `NodeObject` header. The on-disk log (`nodes.log` / `nodes.idx`) is this crate's own format, not NuDB or RocksDB (`crates/xrpl-nodestore/src/file.rs`).

**`xrpl-overlay`** (`crates/xrpl-overlay/src/lib.rs`). Peer transport. Frames are 6 bytes, uncompressed, or 10 bytes when LZ4-compressed (`crates/xrpl-overlay/src/framing.rs`). The handshake is HTTP/1.1 `Upgrade: XRPL/2.2` or `XRPL/2.3` with a session signature (`crates/xrpl-overlay/src/handshake.rs`). Message bodies are encoded by a small protobuf codec in `crates/xrpl-overlay/src/wire.rs` (no `protoc`). `OverlayManager` broadcasts and tracks peers; it does not close ledgers.

**`xrpl-consensus`** (`crates/xrpl-consensus/src/lib.rs`). A deterministic, sans-IO Ripple Consensus Protocol Algorithm machine (`crates/xrpl-consensus/src/engine.rs`). Callers feed it time, proposals, transaction sets, and validations. It returns `ConsensusAction` values. It never imports the transaction engine.

**`xrpl-tx-engine`** (`crates/xrpl-tx-engine/src/lib.rs`). Deterministic transaction execution against an `OpenView` (a parent header plus mutable state and transaction SHAMaps). `TransactionEngine::apply` dispatches on `sfTransactionType` (`crates/xrpl-tx-engine/src/tx/mod.rs`). Amendments, fees, directories, and invariant checks live here. It does not speak to peers and it does not write the node store.

**`xrpl-validator`** (`crates/xrpl-validator/src/lib.rs`). The process. `ValidatorNode` owns the consensus engine, the open view, the overlay handle, the sync engine, and the ledger manager (`crates/xrpl-validator/src/node.rs`). `LedgerManager` is the `LedgerExecutor` / `ConsensusAdaptor` (`crates/xrpl-validator/src/ledger_store.rs`). JSON-RPC is `crates/xrpl-validator/src/rpc.rs`. Configuration is a `rippled`-style INI plus CLI (`crates/xrpl-validator/src/config.rs`); the checked-in sample is `fixtures/xrpld.cfg`.

## Types that cross crate boundaries

| Type | Defined in | Used as |
| --- | --- | --- |
| `Hash256`, `HashPrefix`, `AccountId`, `PublicKey`, `SecretKey` | `xrpl-crypto` | hash and identity tokens everywhere above layer 0 |
| `STObject`, `STAmount`, `SField` (`sf::`) | `xrpl-codec` | transactions, ledger entries, signing payloads |
| `SHAMap`, `SHAMapKind`, `LedgerHeader` | `xrpl-shamap` | open view, closed snapshot, consensus parent header |
| `NodeObject`, `NodeStore`, `LedgerSnapshot` | `xrpl-nodestore` | persistence; validator holds `Arc<dyn NodeStore>` |
| `ConsensusAction`, `CloseLedgerRequest`, `CloseLedgerResult` | `xrpl-consensus` | the only consensus-to-executor messages |
| `LedgerExecutor`, `ConsensusAdaptor` | `xrpl-consensus` | traits the validator implements |
| `OpenView`, `ApplyResult`, `TER`, `TransactionEngine` | `xrpl-tx-engine` | execution; not visible to consensus |
| `PeerMessage`, `TMProposeSet`, `TMValidation`, `TMTransaction`, `TMGetLedger`, `TMLedgerData` | `xrpl-overlay` | bytes on the wire; validator translates them into consensus and sync calls |

`TxSet` (`crates/xrpl-consensus/src/dispute.rs`) is consensus's view of a candidate set: raw serialized transactions in a `SHAMapKind::TransactionNoMeta` tree. The transaction engine never sees a `TxSet`. It sees deserialized `STObject` values and an `OpenView`.

## Consensus and the transaction engine

`xrpl-consensus` depends on crypto, codec, and shamap only (`crates/xrpl-consensus/Cargo.toml`). Execution is a trait in `crates/xrpl-consensus/src/adaptor.rs`:

- `LedgerExecutor::close_ledger` must apply `CloseLedgerRequest::ordered_txs` to `parent_header` and return a closed `LedgerHeader`.
- `close_ledger_with_outcome` also returns which transactions applied, failed, or should be retried, plus amendment IDs to put on a flag-ledger validation. The default method treats every ordered transaction as applied. The validator overrides it.
- `ConsensusAdaptor` adds `get_ledger` and `get_tx_set` for local cache lookups.

`ConsensusEngine` is sans-IO. `timer_entry`, `peer_proposal`, `peer_validation`, and `got_tx_set` return `Vec<ConsensusAction>`. The action that asks for execution is `ConsensusAction::CloseLedger(CloseLedgerRequest)`. After the executor returns, the validator calls `ConsensusEngine::on_ledger_closed_with_amendments`, which moves the phase to `Accepted` and may emit `BroadcastValidation`.

`LedgerManager` in `crates/xrpl-validator/src/ledger_store.rs` is the implementation. `close_ledger_with_outcome` builds an `OpenView` on the parent snapshot, runs `TransactionEngine` for up to three passes, then `OpenView::close`, then `save_ledger_with_base`. Consensus never names `TransactionEngine`, `TER`, or `OpenView`.

## Life of a transaction

1. **Submit.** JSON-RPC `submit` takes a hex `tx_blob` (`ValidatorNode::handle_submit_rpc` in `crates/xrpl-validator/src/node.rs`). Peers deliver the same bytes as `TMTransaction` (`crates/xrpl-overlay/src/messages.rs`). Both paths `deserialize` the blob and compute `transaction_id` (`sha512_half(TXN\0 || serialize(tx))` in `crates/xrpl-codec/src/sign.rs`).

2. **Open-ledger probe.** If consensus is in `Open`, `TransactionEngine::apply` runs against the live `OpenView`. Otherwise it runs against a clone, so a transaction cannot mutate a ledger that consensus has already closed. `fail_hard` sets `ApplyFlags::FAIL_HARD`.

3. **Keep, hold, or drop.** An applied transaction is remembered, removed from the held set, and stored in `deferred_txs`. During `Open` it is also inserted into the consensus open set with `ConsensusEngine::submit_open_tx` and broadcast as `TMTransaction` with status `TsNew`. A retryable `ter*` result is held (cap 1024, initial retry budget 6) unless `fail_hard` was set. Anything else is not kept.

4. **Propose.** While the phase is `Open`, the engine's open `TxSet` is the candidate position. `timer_entry` calls `should_close_ledger` (`crates/xrpl-consensus/src/engine.rs`). On close, the phase becomes `Establish`, pseudo-transactions (flag-ledger `EnableAmendment` and similar) are injected, and the node emits `BroadcastProposal` / `ShareTxSet` if it is proposing.

5. **Dispute.** Peer proposals (`TMProposeSet`) become `peer_proposal`. Missing sets become `AcquireTxSet`. Disputed transaction IDs are voted with the avalanche cutoffs in `ConsensusParms` (`crates/xrpl-consensus/src/parms.rs`). The validator relays proposals and shares disputed raw bytes as `TMTransaction`.

6. **Agree and order.** `check_consensus` returns `Yes`, `MovedOn`, or `Expired`. The engine emits `CloseLedger` with a canonically ordered list (`canonical_tx_order` in `crates/xrpl-consensus/src/dispute.rs`), an effective close time, and `close_time_agreed`.

7. **Apply into the closed ledger.** `LedgerManager` applies that ordered list on a closing view for at most three passes (`LEDGER_TOTAL_PASSES` in `ledger_store.rs`). The first pass uses `ApplyFlags::RETRY`. A later pass stays on `RETRY` only while the previous pass still applied something and the retry budget (`LEDGER_RETRY_PASSES`, 1) has not been spent; the last pass is `ApplyFlags::NONE`. `tes*` / `tec*` count as applied, `tef*` / `tem*` / `tel*` as failed, remaining `ter*` as retried. Retried IDs go back to the validator's held set.

8. **Validate.** The closed header is persisted, then `on_ledger_closed_with_amendments` signs an `STValidation` (`VAL\0`) when the node is proposing, the round did not fail consensus, and the sequence enforcer allows it. Peers' validations are fed to `peer_validation`. At UNL quorum (`calculate_quorum` in `crates/xrpl-consensus/src/validation.rs`: `max(ceil(0.8 * effective_unl), ceil(0.6 * unl))`) the engine emits `LedgerValidated`.

9. **Next open ledger.** The validator calls `start_round_with_pseudo_txs`, builds a fresh `OpenView` from the new parent (`sync_open_view_to_engine`), and replays deferred and held transactions into that view and into `submit_open_tx`.

Standalone mode skips the peer timer and calls `ConsensusEngine::simulate` instead (`on_tick` in `node.rs`).

## Life of a ledger close

A close is the `Establish` to `Processing` to `Accepted` path, not a separate object.

- The parent is a `LedgerHeader` (`crates/xrpl-shamap/src/ledger_header.rs`): sequence, total drops, parent hash, transaction-tree root, state-tree root, parent close time, close time, resolution, flags. `validated` and `accepted` are local flags and are not part of the 118-byte hashed body.
- Close time is Ripple epoch seconds. `RIPPLE_EPOCH_UNIX_OFFSET` is `946_684_800` (`crates/xrpl-consensus/src/timing.rs`). The same offset is used by the overlay handshake clock.
- Resolution walks `LEDGER_POSSIBLE_TIME_RESOLUTIONS` (`10, 20, 30, 60, 90, 120`). Genesis uses 10. The next resolution depends on whether the parent agreed and on the new sequence (`get_next_ledger_time_resolution`).
- If close-time consensus fails, `close_flags` is `LCF_NO_CONSENSUS_TIME` (`0x01`) and the effective close time is the parent's close time plus one (`CloseLedgerRequest` in `adaptor.rs`).
- `OpenView::close` (`crates/xrpl-tx-engine/src/view.rs`) writes `account_hash` and `tx_hash` from the two SHAMap roots, sets close time, resolution, and flags, marks the view closed, and sets `hash` to `sha512_half(LWR\0 || 118-byte body)`.
- On a flag ledger (`seq % 256 == 0`, `is_flag_ledger` in `crates/xrpl-tx-engine/src/tx/pseudo.rs`) the closer updates the negative UNL before applying transactions, then folds amendment votes into the amendments ledger object. When `(closed_seq + 1) % 256 == 0`, `do_validation` supplies the amendment vector attached to the validation.

The header hash does not cover the SHAMap nodes themselves. It covers the two roots. Node hashes are defined in `crates/xrpl-shamap/src/node.rs` (see the SHAMap README).

## State machines

### Consensus phase

`ConsensusPhase` in `crates/xrpl-consensus/src/adaptor.rs`:

| Phase | Meaning | What advances it |
| --- | --- | --- |
| `Open` | Collecting candidates in `open_txs` | `timer_entry` / `should_close_ledger`, or enough peers already closed |
| `Establish` | Proposals, disputes, close time | `check_consensus` yields `Yes`, `MovedOn`, or `Expired` |
| `Processing` | Waiting for the executor | `CloseLedger` has been emitted; `timer_entry` does nothing |
| `Accepted` | Header closed; validation may be in flight | `on_ledger_closed_with_amendments`; next `start_round*` returns to `Open` |

`timer_entry` returns immediately in `Processing` and `Accepted` (`engine.rs`).

### Consensus mode

`ConsensusMode`: `Proposing`, `Observing`, `WrongLedger`, `SwitchedLedger`. A node in `WrongLedger` does not establish. It emits `AcquireLedger` and waits for sync. `SwitchedLedger` means it adopted the preferred prior ledger and observes for the rest of that round. Mode changes are `ConsensusAction::ModeChanged`.

Avalanche stages on disputed transactions are `Init`, `Mid`, `Late`, `Stuck` (`crates/xrpl-consensus/src/parms.rs`). `ConsensusParms::default` documents the spec cutoffs; `ConsensusParms::rippled_modern` is the alternate tuning. Do not treat the two as interchangeable.

### Transactor pipeline

`apply_with_transactor` in `crates/xrpl-tx-engine/src/transactor.rs` is four stages. `TransactionEngine::apply` selects the `Transactor` and calls this.

1. **Preflight** (`run_preflight`), stateless. Amendment gates, network ID, flag mask, account and fee shape, type-specific `preflight`, then `check_preflight_signatures` (canonical signature bytes, not ledger authority), then `preflight_sig_validated`.
2. **Preclaim**, read-only against the view. Sequence or ticket, last-ledger sequence and duplicate tx ID, `check_sign` (master, regular key, or multi-sign against the account root), permission, fee, then type-specific `preclaim`. A result that will not claim a fee returns here without a sandbox.
3. **Apply**, inside a `Sandbox`. Sequence is consumed and the fee is paid, then `do_apply`. `tec*` can roll the sandbox back and still claim the fee, with a few persistent deletions (unfunded offers, expired credentials, and similar) re-applied. `ApplyFlags::FAIL_HARD` discards `tec*` instead.
4. **Invariants.** `enforce_invariants` (`crates/xrpl-tx-engine/src/invariants.rs`) runs at `InvariantScope::Full`, including any type-specific check. `tecINVARIANT_FAILED` discards unless the implementation's fee-claim path still applies. Success commits the sandbox into the `OpenView` and appends transaction-plus-metadata to the tx SHAMap.

Pseudo-transactions skip fee and signature checks. Inner batch transactions are a separate entry (`apply_with_transactor_with_batch`).

### Sync and catch-up

`SyncEngine` (`crates/xrpl-validator/src/sync.rs`) is not a consensus phase. It serves inbound `TMGetLedger` and tracks outbound fetches.

- A ledger fetch is `AwaitingBase`, then `FetchingNodes` with a `State` SHAMap and a `TransactionWithMeta` SHAMap built by `SHAMap::new_syncing` plus `add_root_node_*` / `add_known_node_*` (`crates/xrpl-shamap/src/sync.rs`).
- A transaction-set fetch is the same pattern on `TransactionNoMeta`.
- Missing-node batches are capped (`SYNC_MAX_MISSING_BATCH` is 64). Retries are polled from `on_tick`.
- Completion is `CompletedSync::Ledger` or `CompletedSync::TxSet`. The validator then calls `got_tx_set` or `on_ledger_acquired`.
- `WrongLedger` recovery is this path plus `ConsensusAction::AcquireLedger`.

Peer ledger sequence comes from the handshake and from `TMStatusChange`.

## Hash prefixes

All ledger hashes are SHA-512Half: SHA-512, first 32 bytes (`crates/xrpl-crypto/src/hash.rs`). The prefix is four big-endian ASCII bytes including the trailing NUL.

| `HashPrefix` | Bytes | Used for |
| --- | --- | --- |
| `TransactionId` | `TXN\0` | transaction ID; also `TransactionNoMeta` leaf hash (data only, key not appended) |
| `TxNode` | `SND\0` | `TransactionWithMeta` leaf (`data \|\| key`) |
| `LeafNode` | `MLN\0` | account-state leaf (`data \|\| key`); empty data hashes to zero |
| `InnerNode` | `MIN\0` | 16-child inner node; this is the canonical tree hash |
| `InnerNodeV2` | `INR\0` | sparse inner hash; computed, not used as the ledger root |
| `LedgerMaster` | `LWR\0` | ledger header hash over the 118-byte body |
| `TxSign` | `STX\0` | single-signature transaction signing |
| `TxMultiSign` | `SMT\0` | multi-sign payload, account ID appended |
| `Validation` | `VAL\0` | validation signing |
| `Proposal` | `PRP\0` | proposal signing |
| `Manifest` | `MAN\0` | validator manifest |
| `PaymentChannelClaim` | `CLM\0` | payment-channel claim |

`BATCH_HASH_PREFIX` (`BCH\0`) is a codec constant, not a `HashPrefix` variant (`crates/xrpl-codec/src/sign.rs`). It prefixes batch inner-transaction signing bytes.

secp256k1 signs `sha512_half(prefix || payload)` as low-S DER. Ed25519 signs the raw `prefix || payload` (`PublicKey::verify_prefixed` in `crates/xrpl-crypto/src/keys.rs`).

## Persistence

Closed ledgers are `NodeObject` values (`crates/xrpl-nodestore/src/object.rs`):

| `NodeObjectType` | Byte | Payload |
| --- | --- | --- |
| `HotUnknown` | 0 | accepted on read (NuDB v1 inner nodes); not used as a write type for new trees |
| `HotLedger` | 1 | 122 bytes: `LWR\0` plus the 118-byte header |
| `HotTransaction` | 2 | legacy; this crate can encode it; ledger save never emits it |
| `HotAccountNode` | 3 | state SHAMap node, prefix `MLN\0` or `MIN\0` |
| `HotTransactionNode` | 4 | tx SHAMap node, prefix `SND\0` or `MIN\0` |

The stored blob is 8 zero bytes, the type byte, then the payload. The lookup key is the 32-byte node hash. `NodeObject` itself does not check that the key equals the hash of the payload; SHAMap and `load_ledger` do.

`save_ledger_with_base` (`crates/xrpl-nodestore/src/ledger.rs`) writes state nodes that differ from the previous state map, then all transaction-tree nodes, and only then the `HotLedger` object and the sequence-to-hash index. A header is never recorded before the nodes it names. `load_ledger` / `load_ledger_by_seq` reverse that and reject a hash mismatch.

`FileNodeStore` (`crates/xrpl-nodestore/src/file.rs`) is an append-only log:

- `nodes.log` magic `XRPLNSL1`, 16-byte header, then records of `key[32] || blob_len[4] || 9-byte-prefixed blob || IEEE CRC-32`.
- `nodes.idx` magic `XRPLNSI1`, written via a temp file and rename. It stores log end, key to offset, and sequence to ledger hash, plus a CRC-32.
- Torn tails are truncated on open. First write of a key wins. Default read cache is 16_384 entries; `sync_on_write` defaults to true.
- Compaction rewrites the unique live set. The validator does not compact on the close path (`ledger_store.rs`).

The validator opens this store under the configured node-db directory. `init` names that directory `db/nudb` (`crates/xrpl-validator/src/config.rs`). The name matches a `rippled` layout; the bytes inside are `XRPLNSL1`, not a NuDB volume. A side file `validated.dat` records the validated tip (`VALIDATED_TIP_FILENAME` in `ledger_store.rs`). Shutdown calls `LedgerManager::sync_on_shutdown`.

`MemoryNodeStore` is the same trait with a map. Tests and `LedgerManager::new_in_memory_genesis` use it. Genesis construction (`init_genesis_with_store`) inserts the genesis account (`rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh`, balance `K_MAX_NATIVE_N` drops), the fee ledger object, and the amendments object, then saves ledger 1.

## What is not claimed

Local tests and local clusters are the verification that exists in this repository. Nothing here is evidence of agreement with a live XRPL network. The file store is not a drop-in replacement for a `rippled` NuDB or RocksDB directory. `HotTransaction` (type 2) is not written by ledger save and is rejected by current `rippled` decoders; see `crates/xrpl-nodestore/src/object.rs`.
