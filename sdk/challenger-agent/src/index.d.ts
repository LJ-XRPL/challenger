export declare const DEFAULT_POLICY: Readonly<{
  maxFeeDrops: bigint;
  denyPartialPayment: boolean;
  requireLastLedgerSequence: boolean;
}>;

export declare class AgentVerificationError extends Error {
  readonly code: string;
  readonly details: Record<string, unknown>;
  constructor(code: string, message: string, details?: Record<string, unknown>);
}

export interface AgentPolicy {
  /** Maximum XRP spend in drops for Payment transactions (required for XRP Payments unless `allowUnlimitedSpend: true`). */
  maxSpendDrops?: bigint | number | string;
  /** Maximum transaction fee in drops (default: `1_000_000n` = 1 XRP). */
  maxFeeDrops?: bigint | number | string;
  /** Explicit allowlist of permitted destination XRPL classic addresses. */
  allowedDestinations?: Iterable<string>;
  /** Explicit blocklist of forbidden destination XRPL classic addresses. */
  blockedDestinations?: Iterable<string>;
  /** Optional allowlist of permitted `TransactionType` values (e.g. `["Payment"]`). */
  allowedTxTypes?: Iterable<string>;
  /** Optional allowlist of permitted issued currency codes. */
  allowedCurrencies?: Iterable<string>;
  /** Deny `tfPartialPayment` (`0x00020000`) on outgoing payments (default: `true`). */
  denyPartialPayment?: boolean;
  /** Require a positive integer `LastLedgerSequence` on all transactions (default: `false`). */
  requireLastLedgerSequence?: boolean;
  /** Explicitly opt out of the fail-closed `maxSpendDrops` requirement (default: `false`). */
  allowUnlimitedSpend?: boolean;
}

export interface AgentClientOptions {
  /** Primary Challenger Light Mesh / XRPL JSON-RPC endpoint URL. */
  meshUrl?: string;
  /** Additional mesh endpoints used for anti-censorship fan-out and failover. */
  meshUrls?: string[];
  /** Optional Challenger MCP Streamable HTTP endpoint (e.g. `https://challenger.lukejudges.com/mcp`). */
  mcpUrl?: string;
  /** Default fail-closed spend/fee/allowlist policy. */
  policy?: AgentPolicy;
  /** Optional peer `challenger-light-xrpl` client or compatible transport. */
  lightClient?: {
    request(req: Record<string, unknown>): Promise<{ result: Record<string, unknown> }>;
  };
  /** Require SHAMap/quorum proof on `verifyAccount` (default: `true`). */
  requireProof?: boolean;
  /** Require UNL quorum validation on proofs (default: `true`). */
  requireQuorum?: boolean;
  /** Per-request HTTP timeout in milliseconds (default: `15000`). */
  timeoutMs?: number;
  /** Optional Bearer token for authenticated MCP/RPC endpoints. */
  authToken?: string;
  /** Optional extra HTTP headers. */
  headers?: Record<string, string>;
  /** Optional custom `fetch` implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof fetch;
}

export interface VerifiedProofSummary {
  verified: true;
  mode: "local_quorum" | "shamap_proof";
  rootHash?: string;
  ledgerHash?: string;
  nodeCount?: number;
  raw: Record<string, unknown>;
}

export interface VerifyAccountOptions {
  requireProof?: boolean;
  requireQuorum?: boolean;
}

export interface VerifiedAccountResult {
  verified: true;
  account: string;
  balanceDrops: bigint;
  balanceXrp: string;
  sequence: number;
  ownerCount: number;
  flags: number;
  ledgerIndex: number;
  ledgerHash?: string;
  proof: VerifiedProofSummary | null;
  accountData: Record<string, unknown>;
  raw: Record<string, unknown>;
}

export interface VerifyPaymentExpectations {
  expectedDestination: string;
  minDrops: bigint | number | string;
  expectedAccount?: string;
  expectedDestinationTag?: number;
  requireProof?: boolean;
  requireQuorum?: boolean;
}

export interface VerifiedPaymentResult {
  verified: true;
  txHash: string;
  engineResult: "tesSUCCESS";
  validated: true;
  ledgerIndex: number;
  ledgerHash?: string;
  account: string;
  destination: string;
  destinationTag?: number;
  deliveredDrops: bigint;
  deliveredXrp: string;
  feeDrops?: bigint;
  proof: VerifiedProofSummary | null;
  raw: Record<string, unknown>;
}

export interface PolicyEvaluationResult {
  allowed: boolean;
  reasons: string[];
  checks: Record<string, unknown>;
}

export interface SimulationPolicyResult {
  safeToSign: boolean;
  verdict: "ALLOW" | "DENY";
  reasons: string[];
  policyChecks: Record<string, unknown>;
  simulation: {
    engineResult?: string | null;
    applied?: boolean;
    raw?: Record<string, unknown>;
    error?: string;
    code?: string;
  } | null;
}

export interface BroadcastEndpointOutcome {
  url: string;
  ok: boolean;
  engineResult?: string | null;
  error?: string;
}

export interface BroadcastMeshResult {
  txHash: string | null;
  engineResult: string;
  engineResultCode?: number;
  engineResultMessage?: string;
  accepted: boolean;
  fanout: {
    attempted: number;
    succeeded: number;
    failed: number;
    endpoints: BroadcastEndpointOutcome[];
  };
  raw: Record<string, unknown>;
}

export interface AgentClient {
  verifyAccount(account: string, opts?: VerifyAccountOptions): Promise<VerifiedAccountResult>;
  verifyPaymentFinality(
    txHash: string,
    expectations: VerifyPaymentExpectations
  ): Promise<VerifiedPaymentResult>;
  simulateAndCheckPolicy(
    txJson: Record<string, unknown>,
    policyOverride?: AgentPolicy
  ): Promise<SimulationPolicyResult>;
  broadcastMesh(
    txBlob: string,
    opts?: { extraRelayUrls?: string[] }
  ): Promise<BroadcastMeshResult>;
}

export declare function parseDrops(value: bigint | number | string, label?: string): bigint;
export declare function dropsToXrp(drops: bigint): string;
export declare function verifyShamapProofStructure(
  result: Record<string, unknown>,
  opts?: { requireQuorum?: boolean }
): VerifiedProofSummary;
export declare function evaluateTxPolicy(
  txJson: Record<string, unknown>,
  policy?: AgentPolicy
): PolicyEvaluationResult;
export declare function createAgentClient(options?: AgentClientOptions): AgentClient;
