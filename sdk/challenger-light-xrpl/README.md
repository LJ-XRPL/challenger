# `challenger-light-xrpl`

Drop-in zero-trust XRPL light-client adapter for `xrpl.js`.

Intercepts `account_info`, `ledger`, `ledger_entry`, `tx`, `server_info`, and `submit` and verifies UNL 80% quorum + 16-way SHAMap Merkle proofs locally — without rewriting your `xrpl.js` app.

## 2-Line `xrpl.js` Upgrade

### Desktop / Node.js (zero relay via local `challenger-light`)

```js
import { Client } from "xrpl";
import { wrapXrplClient } from "challenger-light-xrpl";

const client = wrapXrplClient(new Client("wss://xrplcluster.com"), {
  localRpc: "http://127.0.0.1:5005",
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

### Browser (multi-relay failover & anti-censorship via `ChallengerLightClient`)

```js
import { Client } from "xrpl";
import { ChallengerLightClient } from "../../light/challenger-light.js";
import { wrapXrplClient } from "challenger-light-xrpl";

const light = new ChallengerLightClient({
  relays: [
    "https://relay-eu.example.com",
    "https://relay-us.example.com",
  ],
});
const client = wrapXrplClient(new Client("wss://xrplcluster.com"), { lightClient: light });
await client.connect();
```

### Strict Mode (Zero Unverified RPCs)

Pass `strict: true` to reject any method that cannot be cryptographically proven locally (`account_tx`, `book_offers`, etc.).
