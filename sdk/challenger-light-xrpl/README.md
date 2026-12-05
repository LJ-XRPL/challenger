# `challenger-light-xrpl`

Drop-in embeddable zero-trust XRPL light-client library for wallets, browser extensions, Node.js services, and `xrpl.js` apps.

Verifies 80% UNL validator quorum (`VAL\0`) and 16-way SHAMap Merkle proofs locally for `account_info`, `account_lines`, `account_objects`, `fee`, `ledger`, `ledger_closed`, `ledger_entry`, `server_info`, `server_state`, `tx`, `submit`, and live `ledgerClosed` WebSocket streams.

## 1. Zero-Build Browser Embed (Hosted ESM)

```html
<script type="module">
  import { createEmbeddedClient } from "https://light.lukejudges.com/embed/challenger-xrpl.js";

  const client = await createEmbeddedClient({
    walletWs: "ws://127.0.0.1:6006", // auto-detects local challenger-light --wallet-ws
  });

  const balance = await client.getXrpBalance("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh");
  const lines   = await client.getAccountLines("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", { limit: 10 });
  console.log({ balance, trustlines: lines.length, transport: client.transportKind() });
</script>
```

## 2. 2-Line `xrpl.js` Wallet Upgrade

Wrap any existing `xrpl.Client` so every balance, fee, trustline, object, and tx proof is verified locally while historical/DEX calls (`account_tx`, `book_offers`) continue working seamlessly:

```js
import { Client } from "xrpl";
import { wrapXrplClient } from "challenger-light-xrpl";

const client = wrapXrplClient(new Client("wss://xrplcluster.com"), {
  walletWs: "ws://127.0.0.1:6006", // or localRpc: "http://127.0.0.1:5005"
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

## 4. Strict Mode (Zero Unverified RPCs)

Pass `strict: true` to fail closed on any method that cannot be cryptographically proven locally (`account_tx`, `book_offers`, etc.).
