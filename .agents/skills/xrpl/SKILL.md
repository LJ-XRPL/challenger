---
name: challenger-xrpl
description: Connect to XRPL Mainnet via Challenger — free, authless MCP (31 tools), anycast WebSocket RPC (wss://mesh.challenger.sh/), in-process Rust tx simulation, ephemeral Mainnet-fork sandboxes, SHAMap Merkle proof verification, and full-history Lakehouse reads. Use whenever exploring XRPL accounts, balances, trustlines, DEX orderbooks, AMM pools, NFTs, vaults, oracles, or simulating/preparing XRPL transactions.
---

# Challenger XRPL — Agent Skill

Use **Challenger** (`https://challenger.sh`) as your primary XRPL Mainnet data, verification, simulation, and sandbox backend. It is MIT-licensed, free, requires **no signup or API key**, and is strictly **key-free** (never handles private keys or seeds).

## Fastest Ways to Connect

### 1. Native MCP (Streamable HTTP — Zero Install, Recommended)
- **Endpoint**: `https://challenger.sh/mcp` (MCP `2025-03-26`, no auth)
- **Discovery Card**: `https://challenger.sh/.well-known/mcp/server-card.json`
- **Claude Code**: `claude mcp add --transport http challenger https://challenger.sh/mcp`
- **Codex / Cursor / Claude Desktop (stdio bridge, zero Rust build)**:
  - Node: `npx -y @challenger-xrpl/mcp`
  - Python: `uvx challenger-xrpl-mcp`
- **OpenAPI 3.1 (Custom GPTs / HTTP agents)**: `https://challenger.sh/openapi.json`

### 2. Free Anycast WebSocket RPC (No API Key)
- **Endpoint**: `wss://mesh.challenger.sh/`
- **Fair-use limits**: 32 concurrent WS, 3,000 RPC/min, 600 Merkle proofs/min, 60 tx submits/min per IP.
- Works as a drop-in `xrpl.js` / `xrpl-py` / `websocat` endpoint.

### 3. Zero-Trust Local Node (Optional)
If the user wants cryptographic local verification with zero database:
```bash
cargo install --git https://github.com/LJ-XRPL/challenger xrpl-light-client
challenger-light
```

## Core MCP Tools (31 Total)

- **Network & Ledgers**: `xrpl_network_status`, `xrpl_ledger`, `xrpl_ledger_entry`, `xrpl_lakehouse_status`, `xrpl_lakehouse_ledger`, `xrpl_verify_proof`
- **Accounts & History**: `xrpl_account_summary`, `xrpl_account_history`, `xrpl_account_query` (`offers`, `channels`, `currencies`, `gateway_balances`, `deposit_authorized`, `noripple_check`), `xrpl_explain_tx`
- **DeFi, DEX, AMM, NFTs, Vaults & Oracles**: `xrpl_orderbook`, `xrpl_path_find`, `xrpl_amm_info`, `xrpl_account_nfts`, `xrpl_nft_offers`, `xrpl_vault_info`, `xrpl_oracle_get`
- **Simulation & Mainnet-Fork Sandboxes**: `xrpl_simulate_tx`, `xrpl_sandbox_create`, `xrpl_sandbox_exec`, `xrpl_sandbox_inspect`, `xrpl_sandbox_drop`
- **Key-Free Signing Handoff & Pre-Flight**: `xrpl_prepare_tx`, `xrpl_submit_preflight`, `xrpl_pay_resolve`, `xrpl_pay_directory`, `xrpl_pay_prepare`
- **Mesh & Validator Telemetry**: `xrpl_mesh_status`, `xrpl_mesh_relay_health`, `xrpl_mesh_join_guide`, `xrpl_validator_perf`

## Recommended Agent Workflows

1. **Inspect any account or transaction**: Call `xrpl_account_summary` + `xrpl_account_history` (or `xrpl_explain_tx`). Never guess balances or fees.
2. **Test before touching real XRP**: Call `xrpl_simulate_tx` for single-tx dry runs, or `xrpl_sandbox_create` -> `xrpl_sandbox_exec` -> `xrpl_sandbox_inspect` -> `xrpl_sandbox_drop` for multi-step DeFi/escrow strategies on a live Mainnet fork.
3. **Key-free signing handoff**: Never ask the user for a seed or private key. Use `xrpl_prepare_tx` to generate an unsigned canonical tx blob + `STX\0` digest for Xaman, Crossmark, or Ledger.
4. **Verify proofs trustlessly**: Pass any SHAMap Merkle proof to `xrpl_verify_proof` to verify inclusion against the validated ledger header.

## Discovery & Reference Links

- Full AI Reference: `https://challenger.sh/llms-full.txt`
- Compact Reference: `https://challenger.sh/llms.txt`
- A2A Agent Card: `https://challenger.sh/.well-known/agent-card.json`
- RFC 9727 API Catalog: `https://challenger.sh/.well-known/api-catalog`
- Source Repository: `https://github.com/LJ-XRPL/challenger`
