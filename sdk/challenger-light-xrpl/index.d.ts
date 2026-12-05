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
  relaysStatus?(): RelayStatus[];
  transportKind?(): "wallet-ws" | "local-rpc" | "wasm";
  on?(event: string, fn: (payload: Record<string, unknown>) => void): this;
  off?(event: string, fn: (payload: Record<string, unknown>) => void): this;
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
  };
  /** If `true`, throws on unverified methods instead of falling back. */
  strict?: boolean;
  /** Maximum autofilled fee ceiling in drops (default: 2_000_000n = 2 XRP). */
  maxFeeDrops?: bigint | number | string;
  /** Optional custom `fetch` implementation. */
  fetch?: typeof fetch;
  /** Optional custom `WebSocket` constructor. */
  WebSocket?: typeof WebSocket;
  /** Per-request timeout in ms (default: 15000). */
  timeoutMs?: number;
}

export interface EmbeddedClientOptions extends VerifiedClientOptions {
  /** Probe local `ws://127.0.0.1:6006` before falling back (default: `true`). */
  autoLocal?: boolean;
  /** Probe timeout in ms for local `--wallet-ws` auto-detection (default: 600). */
  probeTimeoutMs?: number;
}

export class LocalWalletWsTransport implements LightTransport {
  constructor(url?: string, opts?: { WebSocket?: typeof WebSocket; timeoutMs?: number });
  connect(connectTimeoutMs?: number): Promise<{ status: string; url: string }>;
  disconnect(): void;
  isConnected(): boolean;
  transportKind(): "wallet-ws";
  on(event: string, fn: (payload: Record<string, unknown>) => void): this;
  off(event: string, fn: (payload: Record<string, unknown>) => void): this;
  request(req: Record<string, unknown>): Promise<{ result: Record<string, unknown> }>;
}

export class LocalLightRpcTransport implements LightTransport {
  constructor(url?: string, fetchImpl?: typeof fetch);
  connect(): Promise<unknown>;
  disconnect(): void;
  isConnected(): boolean;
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
  getXrpBalance(address: string, opts?: { ledger_index?: number | string; ledger_hash?: string }): Promise<string>;
  getAccountLines(address: string, opts?: { peer?: string; limit?: number }): Promise<Record<string, unknown>[]>;
  getAccountObjects(address: string, opts?: { type?: string; limit?: number }): Promise<Record<string, unknown>[]>;
  autofill(tx: Record<string, unknown>, signersCount?: number): Promise<Record<string, unknown>>;
  prepareTransaction(tx: Record<string, unknown>, signersCount?: number): Promise<Record<string, unknown>>;
  submit(txBlob: string): Promise<{ result: Record<string, unknown> }>;
  submitAndWait(
    txInput: string | Record<string, unknown>,
    opts?: Record<string, unknown>
  ): Promise<{ result: Record<string, unknown> }>;
}

export function createVerifiedClient(options?: VerifiedClientOptions): VerifiedXrplClient;
export function createEmbeddedClient(options?: EmbeddedClientOptions): Promise<VerifiedXrplClient>;
export function wrapXrplClient<T extends object>(xrplClient: T, options?: VerifiedClientOptions): T & VerifiedXrplClient;
