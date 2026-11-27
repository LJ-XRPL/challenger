# `xrpl-rs` Disk-Backed Swarm Kanban Board

> **Anti-Compaction Architecture**: This file and `specs/*.md` are the authoritative state for the `xrpl-rs` rewrite (Option A: Consensus + Ledger-Sync Validator First, expanding to core transaction execution). Every subagent worker reads its assigned spec in `specs/`, implements its crate, passes `cargo test`, and updates its card status here.

## Columns

### Backlog

### Ready

### In Progress

### Verify

### Done
- [x] **CARD-01**: Workspace Scaffolding, Kanban Board & Crate Specifications (`/home/luke/xrpl-rs`)
- [x] **CARD-02**: `xrpl-crypto` — SHA-512Half, HashPrefix, AccountID (RIPEMD160(SHA256)), Base58Check (`rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz`), Ed25519 & secp256k1 signing/verification, NodePublic/NodePrivate (`specs/01-crypto.md`)
- [x] **CARD-03**: `xrpl-codec` — Canonical XRPL Binary Codec: Type/Field header encoding, `UInt8/16/32/64/128/160/256`, `STAmount` (XRP drops & IOU exponent/mantissa canonical math), `Blob`, `AccountID`, `STObject`, `STArray`, signing-hash (`STX`/`TXN`/`VAL`/`PRP`) serialization (`specs/02-codec.md`)
- [x] **CARD-04**: `xrpl-shamap` — 16-way SHAMap Radix/Merkle Tree (`SHAMapInnerNode` `MIN\0` + `INR\0` v2 16-branch bitmask, `SHAMapLeafNode` for `AccountState` `MLN\0`, `TransactionNoMeta` `TXN\0`, `TransactionWithMeta` `SND\0`), canonical root hash computation (`LWR\0` ledger header hash), CoW snapshots, delta/diff, inclusion/exclusion proofs & partial sync (`specs/03-shamap.md`)
- [x] **CARD-05**: `xrpl-nodestore` — Content-addressable 256-bit key-value NodeObject store (`NodeObjectType`: `hotLEDGER`, `hotACCOUNT_NODE`, `hotTRANSACTION_NODE`, `hotTRANSACTION`), 9-byte NuDB/RocksDB prefix format, in-memory + disk-backed WAL/blob store, ledger header + state tree persistence (`specs/04-nodestore.md`)
- [x] **CARD-06**: `xrpl-overlay` — XRPL P2P Overlay & Wire Protocol: 6-byte big-endian header (4-byte payload size + 2-byte `MessageType`), HTTP Upgrade handshake (`Upgrade: XRPL/2.2`, `Public-Key`, `Session-Signature`), and wire messages (`mtHELLO`, `mtPING`, `mtSTATUS_CHANGE`, `mtPROPOSE_LEDGER`, `mtVALIDATION`, `mtTRANSACTION`, `mtGET_LEDGER`, `mtLEDGER_DATA`) + peer manager (`specs/05-overlay.md`)
- [x] **CARD-07**: `xrpl-consensus` — RCPA (Ripple Consensus Protocol Algorithm) State Machine: `Open` → `Establish` → `Processing` → `Accepted`, avalanche thresholds (`50% -> 65% -> 75% -> 80%`), UNL quorum calculation (`>= 80%`), disputed transaction voting, close-time rounding, and canonical `STValidation` signing (`specs/06-consensus.md`)
- [x] **CARD-08**: `xrpl-tx-engine` — Deterministic Ledger State View & Core Transactors: `LedgerHeader`, Keylet derivation (`account`, `line`, `offer`, `directory`, `escrow`, `paychan`, `check`, `amendments`, `fees`), `TER` result codes, invariant checker (XRP not created, account roots match), and core transactors (`Payment` XRP+IOU, `AccountSet`, `TrustSet`, `OfferCreate`, `OfferCancel`, `EscrowCreate/Finish/Cancel`, `TicketCreate`, `SetRegularKey`, `SignerListSet`) (`specs/07-tx-engine.md`)
- [x] **CARD-09**: Full Historical Amendment Matrix Parity (`96` mainnet amendments in `/home/luke/xrpl-local/mainnet-features.txt`) — `xrpl-tx-engine` 96/96 matrix + `AmendmentTable` wired to `[amendments]`/`[veto_amendments]`, Genesis `Keylet::amendments()`, `AmendmentSet` voting (`do_validation`/`do_voting` on flag ledgers), and `feature` JSON-RPC (`specs/08-validator.md`)
- [x] **CARD-10**: `xrpl-validator` — Validator Client Binary & Multi-Node Consensus Harness: Combines `xrpl-overlay`, `xrpl-consensus`, `xrpl-shamap`, `xrpl-nodestore`, and `xrpl-tx-engine` into a live validator node (`xrpl-validator`), CLI + config loader (`xrpld.cfg` compatible), JSON-RPC status server (`server_info`, `ledger`, `account_info`, `consensus_info`, `submit`, `feature`), `SyncEngine` catchup & `WrongLedger` recovery, persistent `NodeStore` recovery, and multi-validator integration tests proving chain progression and bit-exact ledger hash consensus (`specs/08-validator.md`)
