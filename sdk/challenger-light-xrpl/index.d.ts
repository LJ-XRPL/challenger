export declare const VERIFIED_COMMANDS: Set<string>;

export interface RelayStatus {
  url: string;
  connected: boolean;
  peers: number;
  lastError: string | null;
}

export interface LightTransport {
  connect(): Promise<unknown>;
  disconnect(): void | Promise<void>;
  isConnected(): boolean;
  request(req: Record<string, unknown>): Promise<{ result: Record<string, unknown> }>;
  relaysStatus?(): RelayStatus[];
}

export interface VerifiedClientOptions {
  /** Browser `ChallengerLightClient` instance (multi-relay WASM). */
  lightClient?: LightTransport;
  /** URL of local zero-relay `challenger-light` JSON-RPC daemon (default: `http://127.0.0.1:5005`). */
  localRpc?: string;
  /** Optional `xrpl.js` `Client` used for unverified convenience methods (`account_tx`, `book_offers`, `fee`). */
  fallbackClient?: {
    connect(): Promise<void>;
    disconnect(): Promise<void>;
    isConnected?(): boolean;
    request(req: Record<string, unknown>): Promise<{ result: Record<string, unknown> }>;
  };
  /** If `true`, throws on unverified methods instead of falling back. */
  strict?: boolean;
  /** Optional custom `fetch` implementation. */
  fetch?: typeof fetch;
}

export class LocalLightRpcTransport implements LightTransport {
  constructor(url?: string, fetchImpl?: typeof fetch);
  connect(): Promise<unknown>;
  disconnect(): void;
  isConnected(): boolean;
  request(req: Record<string, unknown>): Promise<{ result: Record<string, unknown> }>;
}

export interface VerifiedXrplClient {
  connect(): Promise<void>;
  disconnect(): Promise<void>;
  isConnected(): boolean;
  relaysStatus(): RelayStatus[];
  request(req: Record<string, unknown>): Promise<{ result: Record<string, unknown> }>;
  getXrpBalance(address: string): Promise<string>;
  submit(txBlob: string): Promise<{ result: Record<string, unknown> }>;
}

export function createVerifiedClient(options?: VerifiedClientOptions): VerifiedXrplClient;
export function wrapXrplClient<T extends object>(xrplClient: T, options?: VerifiedClientOptions): T & VerifiedXrplClient;
