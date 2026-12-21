# @challenger-xrpl/agent

Zero-dependency, zero-trust XRPL verification, fail-closed policy simulation, and anti-censorship mesh broadcast SDK for autonomous AI agents (Node.js / TypeScript + MCP).

## Quickstart

```ts
import { createAgentClient } from "@challenger-xrpl/agent";

const agent = createAgentClient({
  meshUrl: "https://light.lukejudges.com",
  mcpUrl: "https://challenger.lukejudges.com/mcp",
  policy: { maxSpendDrops: 5_000_000n, maxFeeDrops: 100_000n, allowedDestinations: ["rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe"] },
});

const acct = await agent.verifyAccount("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh");
const paid = await agent.verifyPaymentFinality(txHash, { expectedDestination: "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe", minDrops: 1_000_000n });
const check = await agent.simulateAndCheckPolicy({ TransactionType: "Payment", Account: acct.account, Destination: "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe", Amount: "1000000", Fee: "12" });
if (check.safeToSign) await agent.broadcastMesh(signedTxBlob);
```

## API

- **`createAgentClient({ meshUrl, meshUrls, mcpUrl, policy, lightClient, ... })`** — Creates a zero-trust agent client.
- **`verifyAccount(account)`** — Fetches `account_info` at `ledger_index: "validated"` with SHAMap proof, verifies `validated === true` and proof structural/quorum integrity, and rejects unvalidated state.
- **`verifyPaymentFinality(txHash, { expectedDestination, minDrops })`** — Verifies validated inclusion, `tesSUCCESS`, exact destination, and `meta.delivered_amount >= minDrops` (immune to `tfPartialPayment` spoofing).
- **`simulateAndCheckPolicy(txJson, policy?)`** — Enforces local fail-closed spend, fee, and destination allowlist rules, dry-runs via MCP `xrpl_simulate_tx` or XRPL `simulate`, and returns `{ safeToSign, verdict, reasons, simulation }`.
- **`broadcastMesh(txBlob)`** — Fans out a signed `tx_blob` across all configured mesh endpoints for anti-censorship delivery and returns `{ txHash, engineResult, accepted, fanout }`.

## Testing

```bash
npm test
```

## License

MIT
