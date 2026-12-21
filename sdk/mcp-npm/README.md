# @challenger-xrpl/mcp

Instant, zero-dependency stdio MCP bridge to **Challenger XRPL Mainnet** (`https://challenger.sh/mcp`).

## Usage

```bash
npx -y @challenger-xrpl/mcp
```

Add to `claude_desktop_config.json`, Cursor `.mcp.json`, or Codex:

```json
{
  "mcpServers": {
    "challenger-xrpl": {
      "command": "npx",
      "args": ["-y", "@challenger-xrpl/mcp"]
    }
  }
}
```

Override the remote endpoint with `--url https://...` or `CHALLENGER_MCP_URL`.
