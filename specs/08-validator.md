# Spec 08: `xrpl-validator` (`crates/xrpl-validator`)

## Objective
Build the complete Rust XRPL Validator Client binary and library (`xrpl-validator`) that parses `xrpld.cfg`, runs the P2P overlay + RCPA consensus loop + ledger state machine, stays in sync with peer validators, emits canonical signed validations, exposes an `xrpld`-compatible JSON-RPC endpoint, and passes multi-node consensus and chain-progression tests.

## Requirements
1. **Configuration Parser (`xrpld.cfg` compatible)**:
   - Parse `[server]`, `[port_rpc_admin_local]`, `[port_peer]`, `[node_db]`, `[validator_token]` / `[validation_seed]`, `[validators]`, and `[amendments]` sections directly from `/home/luke/xrpl-local/xrpld.cfg` format.
2. **Validator Node Coordinator (`ValidatorNode`)**:
   - Holds:
     - Validator keypair (`NodePublicKey` / `NodePrivateKey`)
     - Trusted UNL set (`HashSet<NodePublicKey>`)
     - Active `Ledger` (`LedgerHeader`, State `SHAMap`, Tx `SHAMap`) + `NodeStore`
     - `ConsensusEngine` (RCPA state machine)
     - `OverlayManager` (P2P connections)
     - Open ledger candidate transaction pool
   - Event loop:
     - Accepts inbound transactions (`submit` RPC or `TMTransaction` from peers), runs `xrpl-tx-engine` preflight/apply against open ledger, broadcasts valid transactions.
     - Drives RCPA consensus ticks (`Open` -> `Establish` -> `Processing` -> `Accepted`), exchanging `TMProposeSet` and `TMValidation` with peers.
     - On consensus close: applies the agreed transaction set deterministically, computes the new `LedgerHeader` (`LWR\0`), `AccountHash`, and `TransactionHash`, persists `NodeObject`s to `NodeStore`, signs and broadcasts `STValidation` (`VAL\0`).
     - Tracks peer validations; when `>= 80%` UNL quorum validates a ledger, marks it `Validated`. If the network moves ahead or forks, uses `TMGetLedger` / `TMLedgerData` to fetch and verify the missing ledger and stay in sync with the chain.
3. **JSON-RPC Admin Server (`port 5005` compatible)**:
   - Support standard `xrpld` JSON-RPC methods:
     - `server_info` (returns `build_version`, `complete_ledgers`, `server_state: "proposing" | "validating"`, `validated_ledger`, `pubkey_node`, `pubkey_validator`, `quorum`)
     - `ledger` (returns ledger header, state/tx hashes, transactions)
     - `account_info` (queries `Keylet::account` from state `SHAMap`)
     - `submit` (submits signed tx blob, applies to open ledger, queues for consensus)
     - `consensus_info` (returns live RCPA phase, propose_seq, peer proposals, disputed txs)
     - `feature` (returns enabled amendment hashes from `xrpld.cfg`)
4. **End-to-End Multi-Validator Consensus Verification**:
   - Integration test suite spinning up a 5-validator UNL network (including our Rust `ValidatorNode` and simulated/peer `xrpld` validators) over multiple consecutive ledgers with concurrent transactions (XRP payments, trustlines, IOU issuance, DEX offers, escrows, disputed transactions, and lagging-node catchup via `TMGetLedger`/`TMLedgerData`), proving:
     - All validators reach 100% agreement on every closed ledger's `LedgerHash` (`LWR\0`), `AccountHash`, and `TransactionHash`.
     - Validations signed with `VAL\0` verify against each validator's `n9...` public key and achieve quorum.
     - A lagging validator catches up with the chain and resumes validating in consensus.
