# Challenger AI-Native Node (`challenger-mcp`)

Challenger includes a zero-dependency Rust **Model Context Protocol (MCP `2025-03-26`)** server and **OpenAPI 3.1** interface so LLMs and consumer AI apps (**Claude Desktop**, **Claude.ai**, **ChatGPT Connectors / Custom GPTs**, **Claude Code**, **Cursor**, **Antigravity**) can query XRPL Mainnet, simulate transactions in-process with `xrpl-tx-engine`, run multi-step code against ephemeral Mainnet-fork sandboxes, and prepare key-free signing handoffs.

## Public Hosted Endpoint (Zero Install)

* **MCP Streamable HTTP (Claude.ai / ChatGPT Connectors):** `https://challenger.sh/mcp`
* **OpenAPI 3.1 Schema (ChatGPT Custom GPT Actions):** `https://challenger.sh/openapi.json`
* **MCP Server Discovery Card:** `https://challenger.sh/.well-known/mcp/server-card.json`
* **A2A Agent Card:** `https://challenger.sh/.well-known/agent-card.json`
* **Agent Skill (`SKILL.md`):** `https://challenger.sh/skill.md`
* **OAuth 2.1 Resource Metadata:** `https://challenger.sh/.well-known/oauth-protected-resource`

## Local Setup (Claude Desktop / Claude Code / Cursor)

```bash
cargo install --git https://github.com/LJ-XRPL/challenger xrpl-mcp
```

Add to `claude_desktop_config.json` (or `.mcp.json` for Claude Code / Cursor):

```json
{
  "mcpServers": {
    "challenger-xrpl": {
      "command": "challenger-mcp",
      "args": ["--stdio", "--rpc", "http://127.0.0.1:5005"]
    }
  }
}
```

Pair with `challenger-light` (`127.0.0.1:5005`) for a **zero-database, cryptographically verified** local XRPL node on your laptop, or point `--rpc` at a full `challenger` node.

### Build a 1-Click Claude Desktop Extension (`.dxt`)

```bash
bash deploy/mcp/build-dxt.sh
```

## Ask Your Local AI Agent to Set Up a Relay (Zero Headache)

Connect **Claude Code**, **Cursor**, **Codex**, or **Antigravity** to `https://challenger.sh/mcp` (zero local MCP install needed) and just say:

> *"Set up a Challenger Mesh relay on this machine for me."*

Using the built-in `setup_relay` prompt and `xrpl_mesh_join_guide` tool, your local AI agent will:
1. Detect your OS/arch and check whether Docker, `cloudflared`, or `challenger-light` is installed.
2. Pick **zero-port-forward mode** by default (outbound Cloudflare Quick Tunnel—no domain, no router port forwarding, home IP hidden) for macOS/Linux/Windows, or Caddy TLS for a VPS.
3. Ask for your confirmation, launch the relay, and **self-verify** it via `xrpl_mesh_relay_health` and `xrpl_mesh_status`.

## Available Tools (34)

| Tool | Category | What it does |
|---|---|---|
| `xrpl_network_status` | Read | Live validated tip, base/median fees, reserves, UNL quorum, peers |
| `xrpl_account_summary` | Read | Human-readable XRP balance, sequence, reserves, trustlines, objects + ledger provenance |
| `xrpl_account_history` | Read | Account transaction history (`account_tx`) with clean per-tx summaries and pagination marker |
| `xrpl_account_query` | Read | Specialized Bonneville account/issuer RPCs: `offers`, `channels`, `currencies`, `gateway_balances`, `deposit_authorized`, `noripple_check` |
| `xrpl_orderbook` | Read | Live DEX order book (`book_offers`) |
| `xrpl_path_find` | Read | Lock-free DEX + AMM payment pathfinding (`ripple_path_find`) on Bonneville |
| `xrpl_amm_info` | Read | Live XRPL AMM pool reserves, LP token supply, trading fee (and bps), auction slot, and vote slots |
| `xrpl_account_nfts` | Read | List XLS-20 NFTs owned by an account (`account_nfts`) |
| `xrpl_nft_offers` | Read | Fetch open XLS-20 NFT buy and/or sell offers (`nft_buy_offers` / `nft_sell_offers`) |
| `xrpl_vault_info` | Read | Inspect an XLS-65 Single Asset Vault by `vault_id` or (`owner`, `seq`) |
| `xrpl_oracle_get` | Read | Fetch an on-chain XLS-47 XRPL Price Oracle document (`oracle_get`) |
| `xrpl_explain_tx` | Read | Fetch & decode any validated transaction + fee + `TER` + delivered amount |
| `xrpl_ledger` | Read | Fetch a validated ledger header by sequence, hash, or `validated` (preserving SHAMap proof metadata) |
| `xrpl_ledger_entry` | Read | Fetch a verified ledger state entry by 64-char hex SHAMap keylet |
| `xrpl_lakehouse_status` | Lakehouse | Inspect Challenger Lakehouse (`challenger-archive` CHALPACK v3) full-history coverage & `--from-archive` mirror command |
| `xrpl_lakehouse_ledger` | Lakehouse | Fetch an immutable historical XRPL ledger (back to genesis `32570`) directly from the Cloudflare R2 Lakehouse edge |
| `xrpl_verify_proof` | Verify | Cryptographically verify a 16-way XRPL SHAMap Merkle proof in-process (zero trust) and extract the proven leaf payload |
| `xrpl_simulate_tx` | Simulate | Dry-run unsigned txs in-process with `xrpl-tx-engine` or via node-native lock-free XLS-69 `simulate` RPC (`mode: "local" \| "rpc" \| "auto"`) |
| `xrpl_sandbox_create` | Sandbox | Create an ephemeral Mainnet-fork sandbox (optionally minting test XRP into test accounts) |
| `xrpl_sandbox_exec` | Sandbox | Execute 1..N transactions sequentially inside the fork and inspect cumulative state diffs |
| `xrpl_sandbox_inspect` | Sandbox | Compare forked sandbox account state side-by-side with live Mainnet baseline |
| `xrpl_sandbox_drop` | Sandbox | Tear down a sandbox immediately (auto-TTL 30 min) |
| `xrpl_prepare_tx` | Handoff | Simulate + encode unsigned canonical tx blob & `STX\0` signing digest for human wallet signing (refuses seeds/private keys) |
| `xrpl_policy_check` | Policy | Fail-closed `AgentPolicy` evaluator (XRP spend cap, fee cap, tx-type allowlist, destination allowlist/denylist, simulation gate, optional live XLS-69 `simulate`) |
| `xrpl_channel_prepare` | Machine Rails | 1-call unsigned tx builder for high-frequency agent micro-payments (`PaymentChannelCreate` / `PaymentChannelFund` / `PaymentChannelClaim`) with strict validation |
| `xrpl_escrow_prepare` | Machine Rails | 1-call unsigned tx builder for conditional/time-locked agent settlements (`EscrowCreate` / `EscrowFinish` / `EscrowCancel`) with strict validation |
| `xrpl_submit_preflight` | Pre-flight | Key-free validator for a signed hex `tx_blob`: verifies canonical `STObject`, Ed25519/secp256k1 `TxnSignature` (or `Signers`), and live fee, `LastLedgerSequence`, `Sequence`, and XRP balance without ever broadcasting |
| `xrpl_pay_resolve` | Pay | Resolve a Challenger Pay `@handle` or `r`-address and verify its Ed25519 claim locally |
| `xrpl_pay_directory` | Pay | Search the Challenger Pay `@handle` directory, returning only Ed25519-verified entries |
| `xrpl_pay_prepare` | Pay | Prepare a locked pure-XRP Payment to a verified `@handle` with signing payload + deep link |
| `xrpl_mesh_status` | Mesh | Live Challenger Mesh fleet summary (`network.json`) + Mini-Jev contextual-bandit router weights & ranked candidates (`/router/stats`) |
| `xrpl_mesh_relay_health` | Mesh | Probe live `/health` telemetry for a core relay (`eu`, `us-east`, `us-west`, `apac`, `gcc`), `all` 5 in parallel, or an SSRF-validated public `https://` relay URL |
| `xrpl_mesh_join_guide` | Mesh | Up-to-date zero-port-forward (Docker + Cloudflare Quick Tunnel or native `challenger-light --join-mesh`) & VPS relay setup commands + 5-step `agent_runbook` |
| `xrpl_validator_perf` | Telemetry | Live Challenger Mainnet validator & Bonneville performance telemetry from `live.json` (state, ledger seq, lag, close_ms, apply_ms, 1h/24h agreement, Pitwall divergences, uptime) |

## Security Model

* **Zero private keys in the LLM loop:** `xrpl_prepare_tx` explicitly rejects any payload containing `seed`, `secret`, `master_seed`, `private_key`, or `passphrase`, and `xrpl_submit_preflight` validates signed blobs strictly read-only without ever broadcasting.
* **SSRF-hardened Mesh probes:** `xrpl_mesh_status` and `xrpl_mesh_relay_health` enforce `https://` and block localhost, loopback, private RFC1918, CGNAT, and link-local metadata IP ranges before and after DNS resolution.
* **Sandboxed execution:** `xrpl_simulate_tx` and `xrpl_sandbox_*` execute strictly in RAM against lazy-hydrated Mainnet snapshots and never broadcast to Mainnet.
