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

## Available Tools (10)

| Tool | Category | What it does |
|---|---|---|
| `xrpl_network_status` | Read | Live validated tip, base/median fees, reserves, UNL quorum, peers |
| `xrpl_account_summary` | Read | Human-readable XRP balance, sequence, reserves, trustlines, objects + ledger provenance |
| `xrpl_orderbook` | Read | Live DEX order book (`book_offers`) |
| `xrpl_explain_tx` | Read | Fetch & decode any validated transaction + fee + `TER` + delivered amount |
| `xrpl_simulate_tx` | Simulate | In-process Rust `xrpl-tx-engine` dry-run against live Mainnet state (exact `TER` + balance diffs) |
| `xrpl_sandbox_create` | Sandbox | Create an ephemeral Mainnet-fork sandbox (optionally minting test XRP into test accounts) |
| `xrpl_sandbox_exec` | Sandbox | Execute 1..N transactions sequentially inside the fork and inspect cumulative state diffs |
| `xrpl_sandbox_inspect` | Sandbox | Compare forked sandbox account state side-by-side with live Mainnet baseline |
| `xrpl_sandbox_drop` | Sandbox | Tear down a sandbox immediately (auto-TTL 30 min) |
| `xrpl_prepare_tx` | Handoff | Simulate + encode unsigned canonical tx blob & `STX\0` signing digest for human wallet signing (refuses seeds/private keys) |

## Security Model

* **Zero private keys in the LLM loop:** `xrpl_prepare_tx` explicitly rejects any payload containing `seed`, `secret`, `master_seed`, `private_key`, or `passphrase`.
* **Sandboxed execution:** `xrpl_simulate_tx` and `xrpl_sandbox_*` execute strictly in RAM against lazy-hydrated Mainnet snapshots and never broadcast to Mainnet.
