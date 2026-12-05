# `challenger-light-xrpl`

Drop-in embeddable zero-trust XRPL light-client library for wallets, browser extensions, Node.js services, and `xrpl.js` apps.

Verifies 80% UNL validator quorum (`VAL\0`) and 16-way SHAMap Merkle proofs locally:
- **Core verified methods (`CORE_VERIFIED_COMMANDS` — browser WASM & local daemon):** `account_info`, `ledger`, `ledger_entry`, `tx`, `submit`, `server_info`.
- **Full local daemon methods (`WALLET_WS_VERIFIED_COMMANDS` — `challenger-light --wallet-ws` & local JSON-RPC):** adds `account_lines`, `account_objects`, `fee`, `server_state`, `ledger_closed`, `ledger_current`, `ping`, plus live `ledgerClosed` WebSocket subscriptions (`streams: ["ledger"]` on `--wallet-ws`).

## 1. Install / Embed

For production wallets, pin `challenger-light-xrpl` via npm/workspace (or vendor with Subresource Integrity hashes) rather than importing an unpinned remote URL:

```js
import { createEmbeddedClient } from "challenger-light-xrpl";

const client = await createEmbeddedClient({
  walletWs: "ws://127.0.0.1:6006", // probes local challenger-light --wallet-ws (600ms) first
  // lightClient: wasmClient,      // automatic fallback if no local daemon is running
});

const balance = await client.getXrpBalance("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh");
console.log({ balance, transport: client.transportKind() });
```

For quick prototyping in a browser `<script type="module">`, a hosted ESM mirror is available at `https://light.lukejudges.com/embed/challenger-xrpl.js`.

## 2. 2-Line `xrpl.js` Wallet Upgrade

Wrap any existing `xrpl.Client` so every supported read is verified locally while unsupported or historical/DEX calls (`account_tx`, `book_offers`, `accounts` subscriptions) fall through seamlessly to your cluster:

```js
import { Client } from "xrpl";
import { wrapXrplClient } from "challenger-light-xrpl";

const client = wrapXrplClient(new Client("wss://xrplcluster.com"), {
  walletWs: "ws://127.0.0.1:6006", // or localRpc: "http://127.0.0.1:5005" or lightClient: wasmClient
  maxFeeDrops: 2_000_000n,         // clamps fee/server_info/server_state on both verified & fallback paths
});
await client.connect();

// Cryptographically verified locally via 16-way SHAMap proof:
const info = await client.request({
  command: "account_info",
  account: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
});
console.log(info.result._challenger_verified); // true
console.log(info.result.challenger_proof);    // { verified_locally: true, quorum_validated: true, shamap_depth: 8 }
```

## 3. Live Quorum `ledgerClosed` Stream

```js
import { createVerifiedClient } from "challenger-light-xrpl";

const client = createVerifiedClient({ walletWs: "ws://127.0.0.1:6006" });
await client.connect();

client.on("ledgerClosed", (ev) => {
  console.log("Verified ledger:", ev.ledger_index, ev.challenger_proof.verified_locally);
});
await client.request({ command: "subscribe", streams: ["ledger"] });
```

`LocalWalletWsTransport` includes automatic reconnect with exponential backoff (500ms → 10s), 25s `ping` keepalive, and automatic `ledger` stream re-subscription after reconnect.

## 4. Strict Mode (Zero Unverified RPCs)

Pass `strict: true` to fail closed on any method not supported by the active verified transport (`account_tx`, `book_offers`, non-ledger subscriptions, etc.). In strict mode, `fallbackClient` is never connected or called (including `submitAndWait()`), and direct `client.connection` access on wrapped clients is blocked.
