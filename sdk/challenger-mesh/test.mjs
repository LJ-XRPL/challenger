import assert from "node:assert/strict";
import {
  ChallengerMeshRouter,
  DEFAULT_MESH_URLS,
  discoverBestNodes,
} from "./index.js";

function jsonResponse(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    async json() {
      return body;
    },
  };
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function testMultiDomainBootstrapFallback() {
  const attempted = [];
  const manifest = {
    network: "mainnet",
    local_ws_default: "ws://127.0.0.1:6006",
    nodes: [
      {
        id: "node-eu",
        url: "https://eu.example.test",
        ready_url: "https://eu.example.test/ready",
        kind: "relay",
        region: "eu-central",
        tier: "free",
        healthy: true,
      },
    ],
  };

  const mockFetch = async (url) => {
    attempted.push(url);
    if (url === "https://primary.broken.test/network.json") {
      throw new Error("DNS resolution failed");
    }
    if (url === "https://secondary.ok.test/network.json") {
      return jsonResponse(manifest);
    }
    if (url === "https://eu.example.test/ready") {
      return jsonResponse({ ok: true });
    }
    return jsonResponse({}, 404);
  };

  const result = await discoverBestNodes({
    networkUrls: [
      "https://primary.broken.test/network.json",
      "https://secondary.ok.test/network.json",
    ],
    fetch: mockFetch,
  });

  assert.equal(DEFAULT_MESH_URLS[0], "https://challenger.lukejudges.com/network.json");
  assert.equal(result.manifestUrl, "https://secondary.ok.test/network.json");
  assert.equal(result.network, "mainnet");
  assert.equal(result.localWsDefault, "ws://127.0.0.1:6006");
  assert.equal(result.bestNode?.id, "node-eu");
  assert.deepEqual(result.relayUrls, ["https://eu.example.test"]);
  assert.equal(attempted[0], "https://primary.broken.test/network.json");
  assert.equal(attempted[1], "https://secondary.ok.test/network.json");
  assert.ok(result.router instanceof ChallengerMeshRouter);
}

async function testParallelRttRacing() {
  const manifest = {
    network: "mainnet",
    nodes: [
      {
        id: "slow-first",
        url: "https://slow.example.test",
        kind: "relay",
        region: "ap-south",
        tier: "free",
        healthy: true,
      },
      {
        id: "fast-second",
        url: "https://fast.example.test",
        kind: "relay",
        region: "eu-central",
        tier: "free",
        healthy: true,
      },
      {
        id: "unhealthy-ignored",
        url: "https://down.example.test",
        kind: "relay",
        region: "us-east",
        tier: "free",
        healthy: false,
      },
    ],
  };

  let inFlight = 0;
  let maxConcurrent = 0;

  const mockFetch = async (url) => {
    if (url.endsWith("/network.json")) {
      return jsonResponse(manifest);
    }
    inFlight += 1;
    maxConcurrent = Math.max(maxConcurrent, inFlight);
    try {
      if (url === "https://slow.example.test/ready") {
        await delay(90);
        return jsonResponse({ ok: true });
      }
      if (url === "https://fast.example.test/ready") {
        await delay(10);
        return jsonResponse({ ok: true });
      }
      return jsonResponse({}, 500);
    } finally {
      inFlight -= 1;
    }
  };

  const router = new ChallengerMeshRouter({
    networkUrl: "https://mesh.example.test/network.json",
    fetch: mockFetch,
  });

  const ranked = await router.discover();
  assert.equal(maxConcurrent, 2, "probes must race in parallel");
  assert.equal(ranked.length, 2, "unhealthy nodes must be filtered out");
  assert.equal(router.pickBest()?.id, "fast-second");
  assert.deepEqual(router.relayUrls(), [
    "https://fast.example.test",
    "https://slow.example.test",
  ]);
  assert.ok(ranked[0].rttMs < ranked[1].rttMs);
}

async function testFailureBlacklistingFailoverAndRecovery() {
  let fakeNow = 1_000_000;
  const manifest = {
    network: "mainnet",
    nodes: [
      {
        id: "relay-1",
        url: "https://r1.example.test",
        kind: "relay",
        tier: "free",
        healthy: true,
      },
      {
        id: "relay-2",
        url: "https://r2.example.test",
        kind: "relay",
        tier: "free",
        healthy: true,
      },
    ],
  };

  const mockFetch = async (url) => {
    if (url.endsWith("/network.json")) return jsonResponse(manifest);
    if (url === "https://r1.example.test/ready") {
      await delay(5);
      return jsonResponse({ ok: true });
    }
    if (url === "https://r2.example.test/ready") {
      await delay(40);
      return jsonResponse({ ok: true });
    }
    return jsonResponse({}, 404);
  };

  const router = new ChallengerMeshRouter({
    networkUrl: "https://mesh.example.test/network.json",
    fetch: mockFetch,
    now: () => fakeNow,
  });

  await router.discover();
  assert.equal(router.pickBest()?.id, "relay-1");

  // 1st failure -> 30s cooldown, automatic failover to relay-2
  const f1 = router.reportFailure("relay-1", "bad_proof");
  assert.equal(f1.failures, 1);
  assert.equal(f1.blacklistedUntil, fakeNow + 30_000);
  assert.equal(router.pickBest()?.id, "relay-2");
  assert.deepEqual(router.relayUrls(), ["https://r2.example.test"]);

  // Exponential backoff checks: 60s -> 120s -> 240s -> capped at 300s
  fakeNow += 1_000;
  assert.equal(router.reportFailure("relay-1").blacklistedUntil, fakeNow + 60_000);
  fakeNow += 1_000;
  assert.equal(router.reportFailure("relay-1").blacklistedUntil, fakeNow + 120_000);
  fakeNow += 1_000;
  assert.equal(router.reportFailure("relay-1").blacklistedUntil, fakeNow + 240_000);
  fakeNow += 1_000;
  assert.equal(router.reportFailure("relay-1").blacklistedUntil, fakeNow + 300_000);

  // If relay-2 also fails later, pickBest() must not deadlock and should pick least-recently-failed (relay-1)
  fakeNow += 5_000;
  router.reportFailure("relay-2", "timeout");
  assert.equal(router.pickBest()?.id, "relay-1");

  // Recovery via reportSuccess clears cooldown and updates EWMA (0.7 * prev + 0.3 * sample)
  const before = router.status().nodes.find((n) => n.id === "relay-1").rttMs;
  const recovered = router.reportSuccess("relay-1", 10);
  assert.equal(recovered.failures, 0);
  assert.equal(recovered.blacklistedUntil, 0);
  assert.ok(Math.abs(recovered.rttMs - (0.7 * before + 0.3 * 10)) < 1e-9);
  assert.equal(router.pickBest()?.id, "relay-1");
  assert.deepEqual(router.relayUrls(), ["https://r1.example.test"]);
}

async function testX402TierFiltering() {
  const manifest = {
    network: "mainnet",
    nodes: [
      {
        id: "free-relay",
        url: "https://free.example.test",
        kind: "relay",
        region: "eu-central",
        tier: "free",
        healthy: true,
      },
      {
        id: "x402-relay",
        url: "https://paid.example.test",
        kind: "relay",
        region: "us-east",
        tier: "x402",
        healthy: true,
      },
    ],
  };

  const mockFetch = async (url) => {
    if (url.endsWith("/network.json")) return jsonResponse(manifest);
    return jsonResponse({ ok: true });
  };

  // Constructor-level tier filter
  const paidResult = await discoverBestNodes({
    networkUrl: "https://mesh.example.test/network.json",
    tier: "x402",
    fetch: mockFetch,
  });

  assert.equal(paidResult.rankedNodes.length, 1);
  assert.equal(paidResult.bestNode?.id, "x402-relay");
  assert.deepEqual(paidResult.relayUrls, ["https://paid.example.test"]);

  // Per-call tier filter on an unfiltered router
  const allRouter = new ChallengerMeshRouter({
    networkUrl: "https://mesh.example.test/network.json",
    fetch: mockFetch,
  });
  await allRouter.discover();
  assert.equal(allRouter.pickBest({ tier: "x402" })?.id, "x402-relay");
  assert.deepEqual(allRouter.relayUrls({ tier: "x402" }), ["https://paid.example.test"]);
  assert.deepEqual(allRouter.relayUrls({ tier: "free" }), ["https://free.example.test"]);
}

async function run() {
  const tests = [
    ["multi-domain bootstrap fallback", testMultiDomainBootstrapFallback],
    ["parallel on-device RTT racing", testParallelRttRacing],
    ["failure blacklisting, failover, and recovery", testFailureBlacklistingFailoverAndRecovery],
    ["x402 tier filtering", testX402TierFiltering],
  ];

  for (const [name, fn] of tests) {
    await fn();
    console.log(`PASS ${name}`);
  }
  console.log(`\nAll ${tests.length} challenger-mesh tests passed.`);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
