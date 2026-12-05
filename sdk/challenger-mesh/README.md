# challenger-mesh

Zero-dependency JS/TS on-device router for the Challenger XRPL light-client mesh.

`challenger-mesh` discovers public Challenger relays via `/network.json`, races the top candidates in parallel directly from the user's device, tracks live RTT with an EWMA, and applies exponential cooldown penalties (`30s -> 60s -> 120s -> 240s -> 300s`) when a node fails or serves an invalid proof.

## Quick Start with `challenger-light-xrpl`

```js
import { discoverBestNodes } from "challenger-mesh";
import { createVerifiedClient } from "challenger-light-xrpl";

const { relayUrls, router, bestNode } = await discoverBestNodes();
console.log("Fastest relay:", bestNode?.id, `${bestNode?.rttMs}ms`);

// Pass ranked failover relays straight into your light client
const lightClient = new ChallengerLightClient({ relays: relayUrls });
const xrpl = createVerifiedClient({ lightClient });

// Report runtime outcomes so the router adapts automatically
router.reportSuccess(bestNode.id, 42);
// Or on proof/transport failure:
router.reportFailure(bestNode.id, "invalid_shamap_proof");
const nextNode = router.pickBest();
```

## Custom Domains & Seamless Migrations (`networkUrls`)

Pass `networkUrls` in priority order. If the first domain is unreachable or returns an invalid manifest, the router automatically falls through to the next URL (and finally `fallbackNodes`).

```js
import { ChallengerMeshRouter, DEFAULT_MESH_URLS } from "challenger-mesh";

const router = new ChallengerMeshRouter({
  networkUrls: [
    "https://mesh.mywallet.app/network.json",
    ...DEFAULT_MESH_URLS,
  ],
  maxRace: 4,
  probeTimeoutMs: 2000,
});

await router.discover();
const relays = router.relayUrls();
```

## Filtering by Tier (`x402` / `free`) or Region

```js
import { discoverBestNodes } from "challenger-mesh";

const { bestNode, relayUrls } = await discoverBestNodes({
  tier: "x402",
  region: "us-east",
});
```

You can also discover all nodes once and filter per request:

```js
const router = new ChallengerMeshRouter();
await router.discover();

const paidNode = router.pickBest({ tier: "x402" });
const freeRelays = router.relayUrls({ tier: "free" });
```

## API

- `DEFAULT_MESH_URLS` — Default bootstrap manifest list (`["https://challenger.lukejudges.com/network.json"]`).
- `new ChallengerMeshRouter(options)` — Stateful on-device router:
  - `discover()` — Fetch manifest, filter healthy/tier/region candidates, race top `maxRace` `/ready` endpoints, and rank by RTT.
  - `pickBest(opts?)` — Pick fastest reachable non-blacklisted node (or least-recently-failed if all are blacklisted, preventing deadlocks).
  - `relayUrls(opts?)` — Ranked non-blacklisted relay URLs ready for `ChallengerLightClient({ relays })`.
  - `reportFailure(nodeId, reason?)` — Apply exponential cooldown (`30s -> 60s -> 120s -> 240s -> 300s`).
  - `reportSuccess(nodeId, rttMs)` — Clear cooldown and update EWMA RTT (`0.7 * prev + 0.3 * rttMs`).
  - `status()` — Inspect `{ manifestUrl, network, nodes }` including `rttMs`, `blacklistedUntil`, and `failures`.
- `discoverBestNodes(options)` — One-shot helper returning `{ manifestUrl, network, localWsDefault, rankedNodes, bestNode, relayUrls, router }`.

## Testing

```bash
npm test
```

## License

MIT
