export declare const DEFAULT_MESH_URLS: readonly string[];

export type MeshTier = "free" | "x402";

export interface MeshNodeDescriptor {
  id: string;
  url: string;
  ws_url?: string;
  ready_url?: string;
  kind?: string;
  region?: string;
  tier?: MeshTier | string;
  healthy?: boolean;
  [key: string]: unknown;
}

export interface RankedMeshNode extends MeshNodeDescriptor {
  reachable: boolean | null;
  rttMs: number;
  failures: number;
  blacklistedUntil: number;
  lastFailureAt: number;
  lastFailureReason: string;
}

export interface ChallengerMeshRouterOptions {
  /** Single bootstrap manifest URL (e.g. `https://challenger.example.com/network.json`). */
  networkUrl?: string;
  /** Ordered list of bootstrap manifest URLs tried in sequence on failure. */
  networkUrls?: string[];
  /** Maximum number of top candidate nodes to race in parallel. Default: `3`. */
  maxRace?: number;
  /** Per-node readiness probe timeout in milliseconds. Default: `2500`. */
  probeTimeoutMs?: number;
  /** Manifest fetch timeout in milliseconds. Default: `5000`. */
  manifestTimeoutMs?: number;
  /** Optional tier filter (`"free"` or `"x402"`). */
  tier?: MeshTier;
  /** Optional region filter (e.g. `"eu-central"`, `"us-east"`). */
  region?: string;
  /** Custom `fetch` implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof fetch;
  /** Fallback nodes used if all `networkUrls` fail. */
  fallbackNodes?: MeshNodeDescriptor[];
  /** Optional clock function returning epoch milliseconds (defaults to `Date.now`). */
  now?: () => number;
}

export interface NodeSelectionOptions {
  tier?: MeshTier | string;
  kind?: string;
  region?: string;
}

export interface MeshRouterStatus {
  manifestUrl: string | null;
  network: string;
  nodes: RankedMeshNode[];
}

export declare class ChallengerMeshRouter {
  readonly networkUrls: string[];
  readonly maxRace: number;
  readonly probeTimeoutMs: number;
  readonly manifestTimeoutMs: number;
  readonly tier?: MeshTier;
  readonly region?: string;
  readonly fetch?: typeof fetch;
  readonly fallbackNodes: MeshNodeDescriptor[];
  manifestUrl: string | null;
  network: string;
  localWsDefault: string;

  constructor(options?: ChallengerMeshRouterOptions);

  /**
   * Fetches `/network.json` across `networkUrls` (with fallback to `fallbackNodes`),
   * filters healthy + optional `tier`/`region`, races top `maxRace` nodes in parallel
   * via `ready_url || url + "/ready"`, and stores sorted ranked nodes.
   */
  discover(): Promise<RankedMeshNode[]>;

  /**
   * Returns the fastest reachable, non-blacklisted node matching optional filters.
   * If all matching nodes are blacklisted, falls back to the least-recently-failed node.
   */
  pickBest(opts?: NodeSelectionOptions): RankedMeshNode | null;

  /**
   * Returns ranked non-blacklisted relay URLs ready to pass into `ChallengerLightClient({ relays })`.
   */
  relayUrls(opts?: NodeSelectionOptions): string[];

  /**
   * Applies an exponential cooldown penalty (30s -> 60s -> 120s -> 240s -> max 300s)
   * so a misbehaving or proof-failing node is skipped automatically.
   */
  reportFailure(nodeId: string, reason?: string): RankedMeshNode | null;

  /**
   * Clears cooldown penalty and updates EWMA latency (`0.7 * prev + 0.3 * rttMs`).
   */
  reportSuccess(nodeId: string, rttMs?: number): RankedMeshNode | null;

  /**
   * Returns the current manifest metadata and tracked nodes with latency and penalty state.
   */
  status(): MeshRouterStatus;
}

export interface DiscoverBestNodesResult {
  manifestUrl: string | null;
  network: string;
  localWsDefault: string;
  rankedNodes: RankedMeshNode[];
  bestNode: RankedMeshNode | null;
  relayUrls: string[];
  router: ChallengerMeshRouter;
}

export declare function discoverBestNodes(
  options?: ChallengerMeshRouterOptions
): Promise<DiscoverBestNodesResult>;
