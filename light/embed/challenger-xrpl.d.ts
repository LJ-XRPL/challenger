export declare const CORE_VERIFIED_COMMANDS: Set<string>;
export declare const WALLET_WS_VERIFIED_COMMANDS: Set<string>;
export declare const VERIFIED_COMMANDS: Set<string>;

export interface RelayStatus {
  url: string;
  connected: boolean;
  peers: number;
  lastError: string | null;
}

export interface LightTransport {
  connect(timeoutMs?: number): Promise<unknown>;
  disconnect(): void | Promise<void>;
  isConnected(): boolean;
  request(req: Record<string, unknown>): Promise<{ result: Record<string, unknown> }>;
  supportsCommand?(cmd: string): boolean;
  relaysStatus?(): RelayStatus[];
  transportKind?(): "wallet-ws" | "local-rpc" | "wasm";
  on?(event: string, fn: (payload: Record<string, unknown>) => void): this | (() => void);
  off?(event: string, fn: (payload: Record<string, unknown>) => void): this;
}

export interface LocalWalletWsOptions {
  WebSocket?: typeof WebSocket;
  timeoutMs?: number;
  /** Reconnect automatically with exponential backoff (500ms -> 10s) on unexpected disconnect (default: `true`). */
  autoReconnect?: boolean;
  /** Periodic `ping` keepalive interval in ms (default: 25000; set 0 to disable). */
  keepaliveMs?: number;
  reconnectBaseMs?: number;
  reconnectMaxMs?: number;
}

export interface VerifiedClientOptions {
  /** Browser `ChallengerLightClient` instance (multi-relay WASM) or custom `LightTransport`. */
  lightClient?: LightTransport;
  /** URL of local/Tailscale `challenger-light --wallet-ws` WebSocket server (e.g. `ws://127.0.0.1:6006`). */
  walletWs?: string;
  /** URL of local zero-relay `challenger-light` JSON-RPC daemon (default: `http://127.0.0.1:5005`). */
  localRpc?: string;
  /** Optional `xrpl.js` `Client` used for unverified convenience methods (`account_tx`, `book_offers`). */
  fallbackClient?: {
    connect(): Promise<void>;
    disconnect(): Promise<void>;
    isConnected?(): boolean;
    request(req: Record<string, unknown>): Promise<{ result: Record<string, unknown> }>;
    on?(event: string, fn: (...args: unknown[]) => void): unknown;
    off?(event: string, fn: (...args: unknown[]) => void): unknown;
    feeCushion?: number;
    maxFeeXRP?: string;
  };
  /** If `true`, throws on unverified methods instead of falling back, and never connects `fallbackClient`. */
  strict?: boolean;
  /** Maximum autofilled fee ceiling in drops (default: 2_000_000n = 2 XRP). */
  maxFeeDrops?: bigint | number | string;
  /** Fee cushion multiplier exposed for `xrpl.js` compatibility (default: 1.2). */
  feeCushion?: number;
  /** Max fee in XRP exposed for `xrpl.js` compatibility (derived from `maxFeeDrops` by default). */
  maxFeeXRP?: string;
  /** Optional custom `fetch` implementation. */
  fetch?: typeof fetch;
  /** Optional custom `WebSocket` constructor. */
  WebSocket?: typeof WebSocket;
  /** Per-request timeout in ms (default: 15000). */
  timeoutMs?: number;
  /** Reconnect automatically on unexpected `--wallet-ws` disconnect (default: `true`). */
  autoReconnect?: boolean;
  /** Keepalive `ping` interval in ms for `--wallet-ws` (default: 25000). */
  keepaliveMs?: number;
  reconnectBaseMs?: number;
  reconnectMaxMs?: number;
}

export interface EmbeddedClientOptions extends VerifiedClientOptions {
  /** Probe local `ws://127.0.0.1:6006` before falling back (default: `true`). */
  autoLocal?: boolean;
  /** Probe timeout in ms for local `--wallet-ws` auto-detection (default: 600). */
  probeTimeoutMs?: number;
}

export interface AutofillOptions {
  signersCount?: number;
  sponsorSignersCount?: number;
  maxFeeDrops?: bigint | number | string;
}

export interface LocalWalletSigner {
  sign(
    tx: Record<string, unknown>,
    multisign?: boolean | string
  ): string | { tx_blob: string; hash?: string };
  classicAddress?: string;
  address?: string;
}

export interface SubmitOptions {
  wallet?: LocalWalletSigner;
  autofill?: boolean;
  multisign?: boolean | string;
  signersCount?: number;
  maxFeeDrops?: bigint | number | string;
}

export interface SubmitAndWaitOptions extends SubmitOptions {
  txHash?: string;
  hash?: string;
  lastLedgerSequence?: number;
  pollIntervalMs?: number;
  timeoutMs?: number;
  [key: string]: unknown;
}

export class LocalWalletWsTransport implements LightTransport {
  constructor(url?: string, opts?: LocalWalletWsOptions);
  connect(connectTimeoutMs?: number): Promise<{ status: string; url: string }>;
  disconnect(): void;
  isConnected(): boolean;
  transportKind(): "wallet-ws";
  supportsCommand(cmd: string): boolean;
  on(event: string, fn: (payload: Record<string, unknown>) => void): this;
  off(event: string, fn: (payload: Record<string, unknown>) => void): this;
  request(req: Record<string, unknown>): Promise<{ result: Record<string, unknown> }>;
}

export class LocalLightRpcTransport implements LightTransport {
  constructor(url?: string, fetchImpl?: typeof fetch);
  connect(): Promise<unknown>;
  disconnect(): void;
  isConnected(): boolean;
  transportKind(): "local-rpc";
  supportsCommand(cmd: string): boolean;
  request(req: Record<string, unknown>): Promise<{ result: Record<string, unknown> }>;
}

export interface VerifiedXrplClient {
  feeCushion: number;
  maxFeeXRP: string;
  connect(): Promise<void>;
  disconnect(): Promise<void>;
  isConnected(): boolean;
  transportKind(): "wallet-ws" | "local-rpc" | "wasm";
  relaysStatus(): RelayStatus[];
  on(event: string, fn: (payload: Record<string, unknown>) => void): this;
  off(event: string, fn: (payload: Record<string, unknown>) => void): this;
  request(req: Record<string, unknown>): Promise<{ result: Record<string, unknown> }>;
  getLedgerIndex(): Promise<number>;
  getXrpBalance(
    address: string,
    opts?: { ledger_index?: number | string; ledger_hash?: string }
  ): Promise<string>;
  getAccountLines(
    address: string,
    opts?: { peer?: string; limit?: number }
  ): Promise<Record<string, unknown>[]>;
  getAccountObjects(
    address: string,
    opts?: { type?: string; limit?: number }
  ): Promise<Record<string, unknown>[]>;
  autofill(
    tx: Record<string, unknown>,
    signersCount?: number,
    opts?: AutofillOptions
  ): Promise<Record<string, unknown>>;
  autofill(
    tx: Record<string, unknown>,
    opts: AutofillOptions
  ): Promise<Record<string, unknown>>;
  prepareTransaction(
    tx: Record<string, unknown>,
    signersCount?: number,
    opts?: AutofillOptions
  ): Promise<Record<string, unknown>>;
  prepareTransaction(
    tx: Record<string, unknown>,
    opts: AutofillOptions
  ): Promise<Record<string, unknown>>;
  submit(
    txBlob: string,
    opts?: SubmitOptions
  ): Promise<{ result: Record<string, unknown> }>;
  submit(
    txObj: Record<string, unknown>,
    opts: SubmitOptions
  ): Promise<{ result: Record<string, unknown> }>;
  submitAndWait(
    txInput: string | Record<string, unknown>,
    opts?: SubmitAndWaitOptions
  ): Promise<{ result: Record<string, unknown> }>;
}

export declare const DEFAULT_NETWORK_URL: string;

export interface NetworkNode {
  id: string;
  url: string;
  ws_url?: string;
  ready_url?: string;
  health_url?: string;
  kind: "relay" | "wallet-ws" | string;
  region?: string;
  tier?: "free" | "x402" | "local" | string;
  x402?: Record<string, unknown> | null;
  capabilities?: string[];
  healthy?: boolean;
  reachable?: boolean | null;
  rttMs?: number;
}

export interface NodeDiscoveryOptions {
  networkUrl?: string;
  networkUrls?: string[];
  maxRace?: number;
  probeTimeoutMs?: number;
  tier?: string;
  fetch?: typeof fetch;
}

export interface NodeDiscoveryResult {
  manifestUrl: string | null;
  network: string;
  localWsDefault: string;
  rankedNodes: NetworkNode[];
  bestNode: NetworkNode | null;
  relayUrls: string[];
}

export interface AutoClientOptions extends EmbeddedClientOptions, NodeDiscoveryOptions {
  localProbeTimeoutMs?: number;
  relayFactory?: (relayUrls: string[], discovery: NodeDiscoveryResult) => LightTransport | Promise<LightTransport>;
}

export function discoverBestNodes(options?: NodeDiscoveryOptions): Promise<NodeDiscoveryResult>;
export function createAutoClient(options?: AutoClientOptions): Promise<
  VerifiedXrplClient & {
    selectedNode(): NetworkNode | null;
    rankedNodes(): NetworkNode[];
  }
>;
export function createVerifiedClient(options?: VerifiedClientOptions): VerifiedXrplClient;
export function createEmbeddedClient(options?: EmbeddedClientOptions): Promise<VerifiedXrplClient>;
export function wrapXrplClient<T extends object>(
  xrplClient: T,
  options?: VerifiedClientOptions
): T & VerifiedXrplClient;
