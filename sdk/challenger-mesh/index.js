/**
 * challenger-mesh — Zero-dependency on-device router for the Challenger XRPL light-client mesh.
 *
 * Fetches `/network.json` across one or more bootstrap URLs, races top candidate
 * nodes in parallel directly from the user's device, tracks real RTT via EWMA,
 * and applies exponential cooldown penalties on failures so wallets and dApps
 * automatically fail over without deadlocking.
 */

export const DEFAULT_MESH_URLS = [
  "https://challenger.lukejudges.com/network.json",
];

const DEFAULT_FALLBACK_NODES = [
  {
    id: "eu-hetzner-primary",
    url: "https://light.lukejudges.com",
    ws_url: "wss://light.lukejudges.com/ws",
    ready_url: "https://light.lukejudges.com/ready",
    kind: "relay",
    region: "eu-central",
    tier: "free",
    healthy: true,
  },
];

const BASE_COOLDOWN_MS = 30_000;
const MAX_COOLDOWN_MS = 300_000;
const EWMA_PREV_WEIGHT = 0.7;
const EWMA_SAMPLE_WEIGHT = 0.3;

function createTimeoutSignal(timeoutMs) {
  if (
    typeof AbortSignal !== "undefined" &&
    typeof AbortSignal.timeout === "function" &&
    Number.isFinite(timeoutMs) &&
    timeoutMs > 0
  ) {
    return AbortSignal.timeout(timeoutMs);
  }
  return undefined;
}

function nowHighRes() {
  return typeof performance !== "undefined" && typeof performance.now === "function"
    ? performance.now()
    : Date.now();
}

function reachabilityRank(reachable) {
  if (reachable === true) return 0;
  if (reachable === null || reachable === undefined) return 1;
  return 2;
}

function compareNodes(a, b) {
  const rankDiff = reachabilityRank(a.reachable) - reachabilityRank(b.reachable);
  if (rankDiff !== 0) return rankDiff;
  const rttA = Number.isFinite(a.rttMs) ? a.rttMs : Infinity;
  const rttB = Number.isFinite(b.rttMs) ? b.rttMs : Infinity;
  return rttA - rttB;
}

function cloneNode(node) {
  return { ...node };
}

export class ChallengerMeshRouter {
  /**
   * @param {object} [options]
   * @param {string} [options.networkUrl]
   * @param {string[]} [options.networkUrls]
   * @param {number} [options.maxRace=3]
   * @param {number} [options.probeTimeoutMs=2500]
   * @param {number} [options.manifestTimeoutMs=5000]
   * @param {"free"|"x402"} [options.tier]
   * @param {string} [options.region]
   * @param {typeof fetch} [options.fetch]
   * @param {Array<object>} [options.fallbackNodes]
   * @param {() => number} [options.now]
   */
  constructor(options = {}) {
    if (Array.isArray(options.networkUrls) && options.networkUrls.length > 0) {
      this.networkUrls = [...options.networkUrls];
    } else if (typeof options.networkUrl === "string" && options.networkUrl.length > 0) {
      this.networkUrls = [options.networkUrl];
    } else {
      this.networkUrls = [...DEFAULT_MESH_URLS];
    }

    const parsedMaxRace = Number(options.maxRace);
    this.maxRace =
      Number.isFinite(parsedMaxRace) && parsedMaxRace >= 1
        ? Math.floor(parsedMaxRace)
        : 3;

    const parsedProbeTimeout = Number(options.probeTimeoutMs);
    this.probeTimeoutMs =
      Number.isFinite(parsedProbeTimeout) && parsedProbeTimeout > 0
        ? parsedProbeTimeout
        : 2500;

    const parsedManifestTimeout = Number(options.manifestTimeoutMs);
    this.manifestTimeoutMs =
      Number.isFinite(parsedManifestTimeout) && parsedManifestTimeout > 0
        ? parsedManifestTimeout
        : 5000;

    this.tier = options.tier || undefined;
    this.region = options.region || undefined;
    this.fetch = options.fetch || undefined;
    this.fallbackNodes = Array.isArray(options.fallbackNodes)
      ? options.fallbackNodes.map(cloneNode)
      : DEFAULT_FALLBACK_NODES.map(cloneNode);
    this._now = typeof options.now === "function" ? options.now : () => Date.now();

    this.manifestUrl = null;
    this.network = "mainnet";
    this.localWsDefault = "ws://127.0.0.1:6006";

    this._nodes = [];
    this._stateById = new Map();
  }

  _getFetch() {
    const impl = this.fetch || globalThis.fetch;
    if (typeof impl !== "function") {
      throw new Error("Global fetch is unavailable; pass options.fetch");
    }
    return impl;
  }

  _nodeKey(node) {
    return node.id || node.url;
  }

  _isBlacklisted(node, nowMs) {
    return typeof node.blacklistedUntil === "number" && node.blacklistedUntil > nowMs;
  }

  _findNode(nodeId) {
    if (!nodeId) return null;
    return (
      this._nodes.find((n) => n.id === nodeId || n.url === nodeId) || null
    );
  }

  _filterNodes(opts = {}) {
    const tier = opts.tier;
    const kind = opts.kind;
    const region = opts.region;
    return this._nodes.filter((n) => {
      if (tier && n.tier !== tier) return false;
      if (kind && n.kind !== kind) return false;
      if (region && n.region !== region) return false;
      return true;
    });
  }

  /**
   * Fetches `/network.json` across `networkUrls` (falling back to `fallbackNodes`),
   * filters healthy + optional `tier`/`region`, races top `maxRace` nodes in parallel
   * via `ready_url || url + "/ready"`, and stores sorted ranked nodes.
   */
  async discover() {
    const fetchImpl = this._getFetch();

    let manifest = null;
    let succeededUrl = null;
    for (const url of this.networkUrls) {
      try {
        const signal = createTimeoutSignal(this.manifestTimeoutMs);
        const resp = await fetchImpl(url, signal ? { signal } : undefined);
        if (!resp || !resp.ok) continue;
        const data = await resp.json();
        if (data && Array.isArray(data.nodes) && data.nodes.length > 0) {
          manifest = data;
          succeededUrl = url;
          break;
        }
      } catch {
        // Try next bootstrap URL
      }
    }

    this.manifestUrl = succeededUrl;
    this.network = manifest?.network || "mainnet";
    this.localWsDefault = manifest?.local_ws_default || "ws://127.0.0.1:6006";

    const rawNodes = manifest?.nodes || this.fallbackNodes;
    let candidates = rawNodes.filter(
      (n) => n && typeof n.url === "string" && n.url.length > 0 && n.healthy !== false
    );

    if (this.tier) {
      candidates = candidates.filter((n) => n.tier === this.tier);
    }
    if (this.region) {
      candidates = candidates.filter((n) => n.region === this.region);
    }

    const toRace = candidates.slice(0, this.maxRace);
    const rest = candidates.slice(this.maxRace).map((node) => this._hydrateNode(node, {
      reachable: null,
      rttMs: Infinity,
    }));

    const probed = await Promise.all(
      toRace.map(async (node) => {
        const readyUrl =
          node.ready_url || `${node.url.replace(/\/+$/, "")}/ready`;
        const t0 = nowHighRes();
        try {
          const signal = createTimeoutSignal(this.probeTimeoutMs);
          const resp = await fetchImpl(readyUrl, signal ? { signal } : undefined);
          const rttMs = Math.max(0, Math.round(nowHighRes() - t0));
          const ok = Boolean(resp && resp.ok);
          return this._hydrateNode(node, {
            reachable: ok,
            rttMs: ok ? rttMs : Infinity,
          });
        } catch {
          return this._hydrateNode(node, {
            reachable: false,
            rttMs: Infinity,
          });
        }
      })
    );

    const merged = [...probed, ...rest].sort(compareNodes);
    this._nodes = merged;
    return this._nodes.map(cloneNode);
  }

  _hydrateNode(node, probe) {
    const key = this._nodeKey(node);
    const prev = this._stateById.get(key);
    const entry = {
      ...node,
      id: key,
      reachable: probe.reachable,
      rttMs: probe.rttMs,
      failures: prev ? prev.failures : 0,
      blacklistedUntil: prev ? prev.blacklistedUntil : 0,
      lastFailureAt: prev ? prev.lastFailureAt : 0,
      lastFailureReason: prev ? prev.lastFailureReason : "",
    };
    this._stateById.set(key, {
      failures: entry.failures,
      blacklistedUntil: entry.blacklistedUntil,
      lastFailureAt: entry.lastFailureAt,
      lastFailureReason: entry.lastFailureReason,
    });
    return entry;
  }

  /**
   * Returns the fastest reachable, non-blacklisted node (honoring optional `tier`
   * or `kind` filter). If all matching nodes are blacklisted, falls back to the
   * least-recently-failed node so wallets never deadlock.
   */
  pickBest(opts = {}) {
    const matching = this._filterNodes(opts);
    if (matching.length === 0) return null;

    const nowMs = this._now();
    const available = matching.filter((n) => !this._isBlacklisted(n, nowMs));

    if (available.length > 0) {
      available.sort(compareNodes);
      return cloneNode(available[0]);
    }

    // All matching nodes are blacklisted: fall back to least-recently-failed.
    const fallback = [...matching].sort((a, b) => {
      const failTimeDiff = (a.lastFailureAt || 0) - (b.lastFailureAt || 0);
      if (failTimeDiff !== 0) return failTimeDiff;
      const untilDiff = (a.blacklistedUntil || 0) - (b.blacklistedUntil || 0);
      if (untilDiff !== 0) return untilDiff;
      return compareNodes(a, b);
    });
    return cloneNode(fallback[0]);
  }

  /**
   * Returns ranked non-blacklisted relay URLs ready to pass directly into
   * `ChallengerLightClient({ relays })`.
   */
  relayUrls(opts = {}) {
    const nowMs = this._now();
    const matching = this._filterNodes({
      tier: opts.tier,
      region: opts.region,
      kind: opts.kind,
    }).filter((n) => {
      if (opts.kind) return true;
      return n.kind === "relay" || !n.kind;
    });

    const available = matching
      .filter((n) => !this._isBlacklisted(n, nowMs))
      .sort(compareNodes);

    const seen = new Set();
    const urls = [];
    for (const node of available) {
      if (node.url && !seen.has(node.url)) {
        seen.add(node.url);
        urls.push(node.url);
      }
    }
    return urls;
  }

  /**
   * Records a failure for a node and applies an exponential cooldown penalty
   * (30s -> 60s -> 120s -> 240s -> max 300s).
   */
  reportFailure(nodeId, reason = "") {
    const node = this._findNode(nodeId);
    if (!node) return null;

    const nowMs = this._now();
    node.failures = (node.failures || 0) + 1;
    const cooldownMs = Math.min(
      MAX_COOLDOWN_MS,
      BASE_COOLDOWN_MS * 2 ** (node.failures - 1)
    );
    node.blacklistedUntil = nowMs + cooldownMs;
    node.lastFailureAt = nowMs;
    node.lastFailureReason = reason ? String(reason) : "";

    this._stateById.set(this._nodeKey(node), {
      failures: node.failures,
      blacklistedUntil: node.blacklistedUntil,
      lastFailureAt: node.lastFailureAt,
      lastFailureReason: node.lastFailureReason,
    });

    return cloneNode(node);
  }

  /**
   * Clears cooldown penalty for a node and updates its EWMA latency
   * (`0.7 * prev + 0.3 * rttMs`).
   */
  reportSuccess(nodeId, rttMs) {
    const node = this._findNode(nodeId);
    if (!node) return null;

    node.failures = 0;
    node.blacklistedUntil = 0;
    node.lastFailureReason = "";
    node.reachable = true;

    if (typeof rttMs === "number" && Number.isFinite(rttMs) && rttMs >= 0) {
      if (Number.isFinite(node.rttMs)) {
        node.rttMs = EWMA_PREV_WEIGHT * node.rttMs + EWMA_SAMPLE_WEIGHT * rttMs;
      } else {
        node.rttMs = rttMs;
      }
    }

    this._stateById.set(this._nodeKey(node), {
      failures: node.failures,
      blacklistedUntil: node.blacklistedUntil,
      lastFailureAt: node.lastFailureAt,
      lastFailureReason: node.lastFailureReason,
    });

    this._nodes.sort(compareNodes);
    return cloneNode(node);
  }

  /**
   * Returns a snapshot of the router's current manifest metadata and tracked nodes.
   */
  status() {
    return {
      manifestUrl: this.manifestUrl,
      network: this.network,
      nodes: this._nodes.map((n) => ({
        ...n,
        rttMs: n.rttMs,
        blacklistedUntil: n.blacklistedUntil,
        failures: n.failures,
      })),
    };
  }
}

/**
 * Convenience helper that creates a `ChallengerMeshRouter`, runs `discover()`,
 * and returns the ranked nodes, best node, relay URLs, and router instance.
 */
export async function discoverBestNodes(options = {}) {
  const router = new ChallengerMeshRouter(options);
  const rankedNodes = await router.discover();
  return {
    manifestUrl: router.manifestUrl,
    network: router.network,
    localWsDefault: router.localWsDefault,
    rankedNodes,
    bestNode: router.pickBest(),
    relayUrls: router.relayUrls(),
    router,
  };
}
