# Challenger AI-Native Node (`challenger-mcp`)

Challenger includes a zero-dependency Rust **Model Context Protocol (MCP `2025-03-26`)** server and **OpenAPI 3.1** interface so LLMs and consumer AI apps (**Claude Desktop**, **Claude.ai**, **ChatGPT Connectors / Custom GPTs**, **Claude Code**, **Cursor**, **Antigravity**) can query XRPL Mainnet, simulate transactions in-process with `xrpl-tx-engine`, run multi-step code against ephemeral Mainnet-fork sandboxes, and prepare key-free signing handoffs.

## Public Hosted Endpoint (Zero Install)

* **MCP Streamable HTTP (Claude.ai / ChatGPT Connectors):** `https://challenger.lukejudges.com/mcp`
* **OpenAPI 3.1 Schema (ChatGPT Custom GPT Actions):** `https://challenger.lukejudges.com/openapi.json`
* **OAuth 2.1 Resource Metadata:** `https://challenger.lukejudges.com/.well-known/oauth-protected-resource`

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

## Available Tools (23)

| Tool | Category | What it does |
|---|---|---|
| `xrpl_network_status` | Read | Live validated tip, base/median fees, reserves, UNL quorum, peers |
| `xrpl_account_summary` | Read | Human-readable XRP balance, sequence, reserves, trustlines, objects + ledger provenance |
| `xrpl_account_history` | Read | Account transaction history (`account_tx`) with clean per-tx summaries and pagination marker |
| `xrpl_orderbook` | Read | Live DEX order book (`book_offers`) |
| `xrpl_amm_info` | Read | Live XRPL AMM pool reserves, LP token supply, trading fee (and bps), auction slot, and vote slots |
| `xrpl_explain_tx` | Read | Fetch & decode any validated transaction + fee + `TER` + delivered amount |
| `xrpl_ledger` | Read | Fetch a validated ledger header by sequence, hash, or `validated` (preserving SHAMap proof metadata) |
| `xrpl_ledger_entry` | Read | Fetch a verified ledger state entry by 64-char hex SHAMap keylet |
| `xrpl_verify_proof` | Verify | Cryptographically verify a 16-way XRPL SHAMap Merkle proof in-process (zero trust) and extract the proven leaf payload |
| `xrpl_simulate_tx` | Simulate | In-process Rust `xrpl-tx-engine` dry-run against live Mainnet state (exact `TER` + balance diffs) |
| `xrpl_sandbox_create` | Sandbox | Create an ephemeral Mainnet-fork sandbox (optionally minting test XRP into test accounts) |
| `xrpl_sandbox_exec` | Sandbox | Execute 1..N transactions sequentially inside the fork and inspect cumulative state diffs |
| `xrpl_sandbox_inspect` | Sandbox | Compare forked sandbox account state side-by-side with live Mainnet baseline |
| `xrpl_sandbox_drop` | Sandbox | Tear down a sandbox immediately (auto-TTL 30 min) |
| `xrpl_prepare_tx` | Handoff | Simulate + encode unsigned canonical tx blob & `STX\0` signing digest for human wallet signing (refuses seeds/private keys) |
| `xrpl_submit_preflight` | Pre-flight | Key-free validator for a signed hex `tx_blob`: verifies canonical `STObject`, Ed25519/secp256k1 `TxnSignature` (or `Signers`), and live fee, `LastLedgerSequence`, `Sequence`, and XRP balance without ever broadcasting |
| `xrpl_pay_resolve` | Pay | Resolve a Challenger Pay `@handle` or `r`-address and verify its Ed25519 claim locally |
| `xrpl_pay_directory` | Pay | Search the Challenger Pay `@handle` directory, returning only Ed25519-verified entries |
| `xrpl_pay_prepare` | Pay | Prepare a locked pure-XRP Payment to a verified `@handle` with signing payload + deep link |
| `xrpl_mesh_status` | Mesh | Live Challenger Mesh fleet summary (`network.json`) + Mini-Jev contextual-bandit router weights & ranked candidates (`/router/stats`) |
| `xrpl_mesh_relay_health` | Mesh | Probe live `/health` telemetry for a core relay (`eu`, `us-east`, `us-west`, `apac`, `gcc`), `all` 5 in parallel, or an SSRF-validated public `https://` relay URL |
| `xrpl_mesh_join_guide` | Mesh | Ready-to-run commands for `challenger-light`, `--join-mesh` / live `r` TUI toggle, 1-click Docker relay installer, self-registration API, and unified TUI hotkeys |
| `xrpl_validator_perf` | Telemetry | Live Challenger Mainnet validator & Bonneville performance telemetry from `live.json` (state, ledger seq, lag, close_ms, apply_ms, 1h/24h agreement, Pitwall divergences, uptime) |

## Security Model

* **Zero private keys in the LLM loop:** `xrpl_prepare_tx` explicitly rejects any payload containing `seed`, `secret`, `master_seed`, `private_key`, or `passphrase`, and `xrpl_submit_preflight` validates signed blobs strictly read-only without ever broadcasting.
* **SSRF-hardened Mesh probes:** `xrpl_mesh_status` and `xrpl_mesh_relay_health` enforce `https://` and block localhost, loopback, private RFC1918, CGNAT, and link-local metadata IP ranges before and after DNS resolution.
* **Sandboxed execution:** `xrpl_simulate_tx` and `xrpl_sandbox_*` execute strictly in RAM against lazy-hydrated Mainnet snapshots and never broadcast to Mainnet.
