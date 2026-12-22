/**
 * @challenger-xrpl/agent — Zero-Trust Agent Verification SDK for XRPL.
 *
 * Designed for autonomous AI agent runtimes:
 * - Never trusts unvalidated ledger state or unverified RPC claims
 * - Verifies SHAMap / quorum proof structural integrity on account & finality reads
 * - Enforces fail-closed local spend, fee, and allowlist policy + dry-run simulation
 * - Fans out signed transactions across multiple Challenger Mesh endpoints for anti-censorship
 */

const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const HEX_EVEN_RE = /^(?:[0-9a-fA-F]{2})+$/;
const DROPS_RE = /^\d+$/;
const TF_PARTIAL_PAYMENT = 0x00020000;
const DROPS_PER_XRP = 1_000_000n;

export const DEFAULT_ALLOWED_TX_TYPES = Object.freeze([
  "Payment",
  "PaymentChannelCreate",
  "PaymentChannelFund",
  "PaymentChannelClaim",
  "EscrowCreate",
  "EscrowFinish",
  "OfferCreate",
  "OfferCancel",
]);

export const DEFAULT_POLICY = Object.freeze({
  maxFeeDrops: 1_000_000n, // 1 XRP safety ceiling (matches challenger-mcp MAX_SAFE_FEE_DROPS)
  allowedTxTypes: DEFAULT_ALLOWED_TX_TYPES,
  denyPartialPayment: true,
  requireLastLedgerSequence: false,
});

export class AgentVerificationError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = "AgentVerificationError";
    this.code = code;
    this.details = details;
  }
}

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

/**
 * Parses a non-negative integer drop amount (bigint, safe integer, or digit string) into BigInt.
 * Rejects floats, negative numbers, whitespace, and non-numeric strings.
 *
 * @param {bigint | number | string} value
 * @param {string} [label="drops"]
 * @returns {bigint}
 */
export function parseDrops(value, label = "drops") {
  if (typeof value === "bigint") {
    if (value < 0n) {
      throw new AgentVerificationError("INVALID_AMOUNT", `${label} must be non-negative`, { value: value.toString() });
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new AgentVerificationError("INVALID_AMOUNT", `${label} must be a non-negative safe integer`, { value });
    }
    return BigInt(value);
  }
  if (typeof value === "string" && DROPS_RE.test(value)) {
    return BigInt(value);
  }
  throw new AgentVerificationError("INVALID_AMOUNT", `${label} must be a valid drop integer string, number, or bigint`, {
    value,
  });
}

/**
 * Formats a BigInt drop count as an exact decimal XRP string (6 fractional digits trimmed cleanly).
 *
 * @param {bigint} drops
 * @returns {string}
 */
export function dropsToXrp(drops) {
  const whole = drops / DROPS_PER_XRP;
  const frac = (drops % DROPS_PER_XRP).toString().padStart(6, "0").replace(/0+$/, "");
  return frac.length > 0 ? `${whole}.${frac}` : `${whole}`;
}

/**
 * Verifies structural integrity of a Challenger SHAMap / quorum proof attached to a response.
 * Fails closed if the proof is missing, explicitly unverified, or structurally malformed.
 *
 * @param {Record<string, unknown>} result
 * @param {{ requireQuorum?: boolean }} [opts]
 * @returns {{ verified: boolean, mode: "local_quorum" | "shamap_proof", rootHash?: string, ledgerHash?: string, nodeCount?: number, raw: Record<string, unknown> }}
 */
export function verifyShamapProofStructure(result, opts = {}) {
  const requireQuorum = opts.requireQuorum !== false;
  if (!result || typeof result !== "object") {
    throw new AgentVerificationError("MISSING_PROOF", "RPC response is empty; cannot verify proof");
  }

  const cp = result.challenger_proof && typeof result.challenger_proof === "object"
    ? result.challenger_proof
    : null;
  const rawProof =
    (result.shamap_proof && typeof result.shamap_proof === "object" ? result.shamap_proof : null) ||
    (result.proof && typeof result.proof === "object" ? result.proof : null) ||
    (cp?.shamap_proof && typeof cp.shamap_proof === "object" ? cp.shamap_proof : null) ||
    (cp?.proof && typeof cp.proof === "object" ? cp.proof : null);

  if (!cp && !rawProof) {
    throw new AgentVerificationError(
      "MISSING_PROOF",
      "Response missing SHAMap/Challenger proof; refusing to trust unverified RPC state"
    );
  }

  if (cp) {
    if (cp.verified_locally === false) {
      throw new AgentVerificationError("INVALID_PROOF", "challenger_proof.verified_locally is false", {
        challenger_proof: cp,
      });
    }
    if (requireQuorum && cp.quorum_validated === false) {
      throw new AgentVerificationError("UNVALIDATED_QUORUM", "challenger_proof.quorum_validated is false", {
        challenger_proof: cp,
      });
    }
  }

  // Case 1: Explicit SHAMap Merkle proof object present — validate structure strictly.
  if (rawProof) {
    const rootHash = rawProof.root_hash ?? rawProof.state_root ?? cp?.root_hash ?? cp?.account_hash;
    const key = rawProof.key ?? rawProof.index;
    const nodes = Array.isArray(rawProof.nodes)
      ? rawProof.nodes
      : Array.isArray(rawProof.path)
        ? rawProof.path
        : null;

    if (typeof rootHash !== "string" || !HEX_64_RE.test(rootHash)) {
      throw new AgentVerificationError("INVALID_PROOF", "SHAMap proof missing valid 64-hex root_hash", {
        rootHash,
      });
    }
    if (typeof key !== "string" || !HEX_64_RE.test(key)) {
      throw new AgentVerificationError("INVALID_PROOF", "SHAMap proof missing valid 64-hex key/index", {
        key,
      });
    }
    if (!nodes || nodes.length === 0) {
      throw new AgentVerificationError("INVALID_PROOF", "SHAMap proof must contain at least one proof node");
    }
    for (let i = 0; i < nodes.length; i++) {
      const node = nodes[i];
      const hexVal = typeof node === "string" ? node : node?.hash ?? node?.data ?? node?.wire;
      if (typeof hexVal !== "string" || !HEX_EVEN_RE.test(hexVal)) {
        throw new AgentVerificationError("INVALID_PROOF", `SHAMap proof node[${i}] is not valid hex`, {
          index: i,
        });
      }
    }
    if (requireQuorum && rawProof.quorum_validated !== true) {
      throw new AgentVerificationError("UNVALIDATED_QUORUM", "SHAMap proof must have quorum_validated: true");
    }

    return {
      verified: true,
      mode: "shamap_proof",
      rootHash: rootHash.toUpperCase(),
      ledgerHash:
        typeof (result.ledger_hash ?? cp?.ledger_hash) === "string"
          ? String(result.ledger_hash ?? cp?.ledger_hash).toUpperCase()
          : undefined,
      nodeCount: nodes.length,
      raw: rawProof,
    };
  }

  // Case 2: Local light-client / relay attested proof (`challenger_proof`).
  if (cp.verified_locally !== true) {
    throw new AgentVerificationError(
      "INVALID_PROOF",
      "challenger_proof must have verified_locally: true when no raw SHAMap proof nodes are provided",
      { challenger_proof: cp }
    );
  }
  if (requireQuorum && cp.quorum_validated !== true) {
    throw new AgentVerificationError(
      "UNVALIDATED_QUORUM",
      "challenger_proof must have quorum_validated: true",
      { challenger_proof: cp }
    );
  }
  const rootHash = cp.root_hash ?? cp.account_hash ?? cp.state_root;
  if (rootHash !== undefined && (typeof rootHash !== "string" || !HEX_64_RE.test(rootHash))) {
    throw new AgentVerificationError("INVALID_PROOF", "challenger_proof root_hash is malformed", { rootHash });
  }
  const ledgerHash = result.ledger_hash ?? cp.ledger_hash;
  if (ledgerHash !== undefined && (typeof ledgerHash !== "string" || !HEX_64_RE.test(ledgerHash))) {
    throw new AgentVerificationError("INVALID_PROOF", "ledger_hash is malformed", { ledgerHash });
  }

  return {
    verified: true,
    mode: "local_quorum",
    rootHash: typeof rootHash === "string" ? rootHash.toUpperCase() : undefined,
    ledgerHash: typeof ledgerHash === "string" ? ledgerHash.toUpperCase() : undefined,
    raw: cp,
  };
}

const INVALID_POLICY_SET = Symbol("INVALID_POLICY_SET");

function parsePolicySet(input, fieldName, reasons) {
  if (input === undefined || input === null) return null;
  if (!Array.isArray(input) && !(input instanceof Set)) {
    reasons.push(
      `Invalid ${fieldName}: must be an Array or Set of non-empty strings (single-use iterators/generators are not allowed)`
    );
    return INVALID_POLICY_SET;
  }
  const out = new Set();
  for (const item of input) {
    if (typeof item !== "string" || item.length === 0) {
      reasons.push(`Invalid ${fieldName}: all entries must be non-empty strings`);
      return INVALID_POLICY_SET;
    }
    out.add(item);
  }
  return out;
}

function deepEqualBigIntSafe(a, b) {
  if (Object.is(a, b)) return true;
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") {
    return false;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!deepEqualBigIntSafe(a[i], b[i])) return false;
    }
    return true;
  }
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  if (keysA.length !== keysB.length) return false;
  for (const k of keysA) {
    if (!Object.prototype.hasOwnProperty.call(b, k)) return false;
    if (!deepEqualBigIntSafe(a[k], b[k])) return false;
  }
  return true;
}

function isXrpDropScalar(val) {
  return typeof val === "string" || typeof val === "number" || typeof val === "bigint";
}

/**
 * Evaluates an XRPL transaction JSON object against a fail-closed local policy.
 *
 * @param {Record<string, unknown>} txJson
 * @param {Record<string, unknown>} [policy]
 * @returns {{ allowed: boolean, reasons: string[], checks: Record<string, unknown> }}
 */
export function evaluateTxPolicy(txJson, policy = {}) {
  const reasons = [];
  const checks = {};

  if (!txJson || typeof txJson !== "object" || Array.isArray(txJson)) {
    return {
      allowed: false,
      reasons: ["txJson must be a non-null object"],
      checks,
    };
  }

  const effective = { ...DEFAULT_POLICY, ...(policy || {}) };
  const txType = txJson.TransactionType;

  if (typeof txType !== "string" || txType.length === 0) {
    reasons.push("Missing or invalid TransactionType");
  }

  // 1. Transaction type allowlist
  const allowedTxTypes = parsePolicySet(effective.allowedTxTypes, "policy.allowedTxTypes", reasons);
  if (allowedTxTypes === INVALID_POLICY_SET) {
    checks.allowedTxType = false;
  } else if (allowedTxTypes !== null) {
    const ok = typeof txType === "string" && allowedTxTypes.has(txType);
    checks.allowedTxType = ok;
    if (!ok) {
      reasons.push(`TransactionType "${String(txType)}" is not in policy.allowedTxTypes`);
    }
  }

  // 2. Fee ceiling check (fail-closed)
  let maxFeeDrops;
  try {
    maxFeeDrops = parseDrops(effective.maxFeeDrops, "policy.maxFeeDrops");
  } catch (err) {
    reasons.push(`Invalid policy.maxFeeDrops: ${err.message}`);
  }

  if (txJson.Fee !== undefined) {
    try {
      const feeDrops = parseDrops(txJson.Fee, "txJson.Fee");
      checks.feeDrops = feeDrops.toString();
      if (maxFeeDrops !== undefined && feeDrops > maxFeeDrops) {
        checks.feeWithinLimit = false;
        reasons.push(`Transaction Fee ${feeDrops} drops exceeds policy.maxFeeDrops ${maxFeeDrops} drops`);
      } else {
        checks.feeWithinLimit = true;
      }
    } catch (err) {
      checks.feeWithinLimit = false;
      reasons.push(`Unparseable transaction Fee: ${err.message}`);
    }
  }

  // 3. LastLedgerSequence check
  if (effective.requireLastLedgerSequence) {
    const lls = txJson.LastLedgerSequence;
    const ok = Number.isSafeInteger(lls) && lls > 0;
    checks.hasLastLedgerSequence = ok;
    if (!ok) {
      reasons.push("Transaction missing required positive integer LastLedgerSequence");
    }
  }

  // 4. Destination allowlist / blocklist
  const destination = typeof txJson.Destination === "string" ? txJson.Destination : undefined;
  const blockedDestinations = parsePolicySet(
    effective.blockedDestinations,
    "policy.blockedDestinations",
    reasons
  );
  if (blockedDestinations === INVALID_POLICY_SET) {
    checks.destinationAllowed = false;
  } else if (destination && blockedDestinations && blockedDestinations.has(destination)) {
    checks.destinationAllowed = false;
    reasons.push(`Destination ${destination} is in policy.blockedDestinations`);
  }

  const allowedDestinations = parsePolicySet(
    effective.allowedDestinations,
    "policy.allowedDestinations",
    reasons
  );
  if (allowedDestinations === INVALID_POLICY_SET) {
    checks.destinationAllowed = false;
  } else if (allowedDestinations !== null) {
    if (!destination) {
      if (
        txType === "Payment" ||
        txType === "EscrowCreate" ||
        txType === "PaymentChannelCreate" ||
        txType === "CheckCreate" ||
        txType === "AccountDelete"
      ) {
        checks.destinationAllowed = false;
        reasons.push(`${txType} missing Destination while policy.allowedDestinations is enforced`);
      } else if (
        txType === "PaymentChannelFund" &&
        effective.allowChannelFundWithoutDestination !== true
      ) {
        checks.destinationAllowed = false;
        reasons.push(
          "PaymentChannelFund denied while policy.allowedDestinations is enforced unless allowChannelFundWithoutDestination is true"
        );
      }
    } else if (!allowedDestinations.has(destination)) {
      checks.destinationAllowed = false;
      reasons.push(`Destination ${destination} is not in policy.allowedDestinations`);
    } else if (checks.destinationAllowed !== false) {
      checks.destinationAllowed = true;
    }
  }

  // 5. Partial payment flag check (reject non-integer Flags fail-closed)
  if (txJson.Flags !== undefined && (!Number.isSafeInteger(txJson.Flags) || txJson.Flags < 0)) {
    checks.partialPaymentDenied = false;
    reasons.push("Transaction Flags must be a non-negative safe integer");
  } else if (txType === "Payment" && effective.denyPartialPayment !== false) {
    const flags = typeof txJson.Flags === "number" ? txJson.Flags : 0;
    const isPartial = (flags & TF_PARTIAL_PAYMENT) !== 0;
    checks.partialPaymentDenied = !isPartial;
    if (isPartial) {
      reasons.push("Payment sets tfPartialPayment flag which is denied by policy");
    }
  }

  // 6. Spend ceiling & currency check (fail-closed for XRP & IOU/MPT across value-transferring txs)
  const allowedCurrencies = parsePolicySet(
    effective.allowedCurrencies,
    "policy.allowedCurrencies",
    reasons
  );

  const checkXrpSpend = (rawVal, fieldName) => {
    try {
      const spendDrops = parseDrops(rawVal, fieldName);
      checks.spendDrops = spendDrops.toString();
      if (effective.maxSpendDrops === undefined || effective.maxSpendDrops === null) {
        if (effective.allowUnlimitedSpend !== true) {
          checks.spendWithinLimit = false;
          reasons.push(`policy.maxSpendDrops must be configured for ${fieldName} (fail-closed)`);
        }
      } else {
        const maxSpend = parseDrops(effective.maxSpendDrops, "policy.maxSpendDrops");
        if (spendDrops > maxSpend) {
          checks.spendWithinLimit = false;
          reasons.push(`${fieldName} ${spendDrops} drops exceeds policy.maxSpendDrops ${maxSpend} drops`);
        } else if (checks.spendWithinLimit !== false) {
          checks.spendWithinLimit = true;
        }
      }
    } catch (err) {
      checks.spendWithinLimit = false;
      reasons.push(`Invalid ${fieldName}: ${err.message}`);
    }
  };

  const checkIssuedOrMptAmount = (obj, fieldName) => {
    if (allowedCurrencies === INVALID_POLICY_SET) {
      checks.currencyAllowed = false;
      return;
    }
    if (typeof obj.currency === "string" && obj.currency.trim().length > 0) {
      if (obj.currency.trim().toUpperCase() === "XRP") {
        checks.currencyAllowed = false;
        reasons.push(`${fieldName} IOU object cannot use currency "XRP"; use drops instead`);
        return;
      }
      if (allowedCurrencies !== null) {
        if (!allowedCurrencies.has(obj.currency)) {
          checks.currencyAllowed = false;
          reasons.push(`Issued currency "${obj.currency}" in ${fieldName} is not in policy.allowedCurrencies`);
        } else if (checks.currencyAllowed !== false) {
          checks.currencyAllowed = true;
        }
      } else if (effective.allowIouPayments !== true) {
        checks.currencyAllowed = false;
        reasons.push(
          `Issued currency in ${fieldName} denied by policy unless allowIouPayments or allowedCurrencies is set`
        );
      } else if (checks.currencyAllowed !== false) {
        checks.currencyAllowed = true;
      }
    } else if (typeof obj.mpt_issuance_id === "string" && obj.mpt_issuance_id.trim().length > 0) {
      if (allowedCurrencies !== null) {
        if (!allowedCurrencies.has(obj.mpt_issuance_id)) {
          checks.currencyAllowed = false;
          reasons.push(`MPT "${obj.mpt_issuance_id}" in ${fieldName} is not in policy.allowedCurrencies`);
        } else if (checks.currencyAllowed !== false) {
          checks.currencyAllowed = true;
        }
      } else if (effective.allowMptPayments !== true && effective.allowIouPayments !== true) {
        checks.currencyAllowed = false;
        reasons.push(
          `MPT amount in ${fieldName} denied by policy unless allowMptPayments, allowIouPayments, or allowedCurrencies is set`
        );
      } else if (checks.currencyAllowed !== false) {
        checks.currencyAllowed = true;
      }
    } else {
      checks.currencyAllowed = false;
      reasons.push(`Invalid non-XRP amount object in ${fieldName}`);
    }
  };

  const checkSpendAmount = (val, fieldName) => {
    if (isXrpDropScalar(val)) {
      checkXrpSpend(val, fieldName);
    } else if (val && typeof val === "object" && !Array.isArray(val)) {
      checkIssuedOrMptAmount(val, fieldName);
    } else {
      checks.spendWithinLimit = false;
      reasons.push(`Missing or invalid ${fieldName}`);
    }
  };

  if (txType === "Payment") {
    if (
      txJson.Amount !== undefined &&
      txJson.DeliverMax !== undefined &&
      !deepEqualBigIntSafe(txJson.Amount, txJson.DeliverMax)
    ) {
      checks.spendWithinLimit = false;
      reasons.push("Payment specifies conflicting Amount and DeliverMax");
    }
    const amountField = txJson.Amount !== undefined ? txJson.Amount : txJson.DeliverMax;
    checkSpendAmount(amountField, "txJson.Amount");

    // Independently enforce SendMax (both XRP drops and IOU/MPT objects)
    if (txJson.SendMax !== undefined) {
      checkSpendAmount(txJson.SendMax, "txJson.SendMax");
    }
  } else if (
    txType === "EscrowCreate" ||
    txType === "PaymentChannelCreate" ||
    txType === "PaymentChannelFund"
  ) {
    if (txJson.Amount === undefined) {
      checks.spendWithinLimit = false;
      reasons.push(`${txType} missing required Amount`);
    } else {
      checkXrpSpend(txJson.Amount, `txJson.Amount (${txType})`);
    }
  } else if (txType === "PaymentChannelClaim") {
    if (txJson.Amount !== undefined) {
      checkXrpSpend(txJson.Amount, "txJson.Amount (PaymentChannelClaim)");
    }
    if (txJson.Balance !== undefined) {
      checkXrpSpend(txJson.Balance, "txJson.Balance (PaymentChannelClaim)");
    }
  } else if (txType === "CheckCreate") {
    checkSpendAmount(txJson.SendMax, "txJson.SendMax (CheckCreate)");
  } else if (txType === "OfferCreate") {
    checkSpendAmount(txJson.TakerGets, "txJson.TakerGets (OfferCreate)");
    if (txJson.TakerPays !== undefined && isXrpDropScalar(txJson.TakerPays)) {
      checkXrpSpend(txJson.TakerPays, "txJson.TakerPays (OfferCreate)");
    }
  } else if (txType === "NFTokenCreateOffer") {
    checkSpendAmount(txJson.Amount, "txJson.Amount (NFTokenCreateOffer)");
  } else if (txType === "AMMDeposit") {
    if (txJson.Amount === undefined && txJson.Amount2 === undefined) {
      checks.spendWithinLimit = false;
      reasons.push("AMMDeposit missing Amount and Amount2");
    }
    if (txJson.Amount !== undefined) {
      checkSpendAmount(txJson.Amount, "txJson.Amount (AMMDeposit)");
    }
    if (txJson.Amount2 !== undefined) {
      checkSpendAmount(txJson.Amount2, "txJson.Amount2 (AMMDeposit)");
    }
  } else {
    if (txJson.Amount !== undefined) {
      checkSpendAmount(txJson.Amount, `txJson.Amount (${String(txType)})`);
    }
    if (txJson.SendMax !== undefined) {
      checkSpendAmount(txJson.SendMax, `txJson.SendMax (${String(txType)})`);
    }
  }

  return {
    allowed: reasons.length === 0,
    reasons,
    checks,
  };
}

function rankEngineResult(engineResult) {
  if (engineResult === "tesSUCCESS") return 0;
  if (engineResult === "terQUEUED") return 1;
  if (typeof engineResult === "string" && engineResult.startsWith("tes")) return 2;
  if (typeof engineResult === "string" && engineResult.startsWith("ter")) return 3;
  if (typeof engineResult === "string" && engineResult.length > 0) return 4;
  return 5;
}

/**
 * Creates a zero-trust Challenger agent client.
 *
 * @param {object} [options]
 * @param {string} [options.meshUrl] - Primary Challenger Light Mesh / XRPL JSON-RPC URL.
 * @param {string[]} [options.meshUrls] - Additional mesh URLs for anti-censorship fan-out & failover.
 * @param {string} [options.mcpUrl] - Optional Challenger MCP Streamable HTTP endpoint (e.g. `https://challenger.lukejudges.com/mcp`).
 * @param {Record<string, unknown>} [options.policy] - Default fail-closed transaction policy.
 * @param {object} [options.lightClient] - Optional peer `challenger-light-xrpl` client/transport.
 * @param {boolean} [options.requireProof=true] - Require SHAMap/quorum proof on verified reads.
 * @param {boolean} [options.requireQuorum=true] - Require UNL quorum validation on proofs.
 * @param {number} [options.timeoutMs=15000] - Per-request HTTP timeout in milliseconds.
 * @param {string} [options.authToken] - Optional Bearer token for authenticated MCP/RPC endpoints.
 * @param {Record<string, string>} [options.headers] - Optional extra HTTP headers.
 * @param {typeof fetch} [options.fetch] - Optional custom `fetch` implementation.
 */
export function createAgentClient(options = {}) {
  const endpoints = [];
  if (typeof options.meshUrl === "string" && options.meshUrl.trim().length > 0) {
    endpoints.push(options.meshUrl.trim());
  }
  if (Array.isArray(options.meshUrls)) {
    for (const u of options.meshUrls) {
      if (typeof u === "string" && u.trim().length > 0 && !endpoints.includes(u.trim())) {
        endpoints.push(u.trim());
      }
    }
  }

  const mcpUrl =
    typeof options.mcpUrl === "string" && options.mcpUrl.trim().length > 0
      ? options.mcpUrl.trim()
      : null;
  const defaultPolicy = options.policy ? { ...options.policy } : {};
  const lightClient = options.lightClient || null;
  const requireProof = options.requireProof !== false;
  const requireQuorum = options.requireQuorum !== false;
  const timeoutMs =
    Number.isFinite(Number(options.timeoutMs)) && Number(options.timeoutMs) > 0
      ? Number(options.timeoutMs)
      : 15_000;
  const authToken = typeof options.authToken === "string" && options.authToken.trim() ? options.authToken.trim() : null;
  const extraHeaders = options.headers && typeof options.headers === "object" ? { ...options.headers } : {};
  const customFetch = options.fetch || null;

  let mcpReqId = 1;

  function getFetch() {
    const impl = customFetch || globalThis.fetch;
    if (typeof impl !== "function") {
      throw new AgentVerificationError("NO_FETCH", "Global fetch is unavailable; pass options.fetch");
    }
    return impl;
  }

  const primaryOrigin = (() => {
    try {
      return endpoints[0] ? new URL(endpoints[0]).origin : null;
    } catch {
      return null;
    }
  })();

  const mcpOrigin = (() => {
    try {
      return mcpUrl ? new URL(mcpUrl).origin : null;
    } catch {
      return null;
    }
  })();

  function buildHeaders(targetUrl, allowedOrigin = primaryOrigin) {
    const headers = {
      "content-type": "application/json",
      accept: "application/json",
      ...extraHeaders,
    };
    if (authToken) {
      let sameOrigin = false;
      try {
        sameOrigin = allowedOrigin !== null && new URL(targetUrl).origin === allowedOrigin;
      } catch {
        sameOrigin = false;
      }
      if (sameOrigin) {
        headers.authorization = `Bearer ${authToken}`;
      }
    }
    return headers;
  }

  async function readBoundedJson(resp, url, method) {
    const MAX_RESP_BYTES = 8 * 1024 * 1024;
    if (resp.body && typeof resp.body.getReader === "function") {
      const reader = resp.body.getReader();
      const chunks = [];
      let total = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.byteLength;
          if (total > MAX_RESP_BYTES) {
            await reader.cancel();
            throw new AgentVerificationError("RESPONSE_TOO_LARGE", `RPC ${method} response exceeded 8 MiB limit`, { url });
          }
          chunks.push(value);
        }
      } finally {
        reader.releaseLock();
      }
      const merged = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        merged.set(c, off);
        off += c.byteLength;
      }
      return JSON.parse(new TextDecoder("utf-8").decode(merged));
    }
    return resp.json();
  }

  async function rpcCallUrl(url, method, paramsObj) {
    const fetchImpl = getFetch();
    const signal = createTimeoutSignal(timeoutMs);
    const resp = await fetchImpl(url, {
      method: "POST",
      credentials: "omit",
      redirect: "error",
      headers: buildHeaders(url),
      body: JSON.stringify({
        method,
        params: [paramsObj],
      }),
      ...(signal ? { signal } : {}),
    });

    if (!resp.ok) {
      throw new AgentVerificationError("HTTP_ERROR", `RPC ${method} failed with HTTP ${resp.status}`, {
        url,
        status: resp.status,
      });
    }
    const payload = await readBoundedJson(resp, url, method);
    const result = payload?.result ?? payload;
    if (!result || typeof result !== "object") {
      throw new AgentVerificationError("INVALID_RPC_RESPONSE", `RPC ${method} returned non-object payload`, { url });
    }
    if (result.error || result.status === "error") {
      throw new AgentVerificationError(
        "RPC_ERROR",
        `RPC ${method} error: ${result.error_message || result.error || "unknown"}`,
        {
          url,
          error: result.error,
          error_code: result.error_code,
          error_message: result.error_message,
          result,
        }
      );
    }
    return result;
  }

  async function rpcCall(method, paramsObj) {
    if (lightClient && typeof lightClient.request === "function") {
      const resp = await lightClient.request({ command: method, ...paramsObj });
      const result = resp?.result ?? resp;
      if (!result || typeof result !== "object" || result.error || result.status === "error") {
        throw new AgentVerificationError(
          "RPC_ERROR",
          `Light client ${method} error: ${result?.error_message || result?.error || "unknown"}`,
          { result }
        );
      }
      return result;
    }

    if (endpoints.length === 0) {
      throw new AgentVerificationError("NO_ENDPOINT", "No meshUrl, meshUrls, or lightClient configured");
    }

    let lastErr = null;
    for (const url of endpoints) {
      try {
        return await rpcCallUrl(url, method, paramsObj);
      } catch (err) {
        lastErr = err;
        // If the server explicitly returned a semantic XRPL RPC error (e.g. actNotFound, txnNotFound),
        // propagate unless it looks like a transport/HTTP failure.
        if (err instanceof AgentVerificationError && err.code === "RPC_ERROR") {
          throw err;
        }
      }
    }
    throw lastErr || new AgentVerificationError("RPC_UNAVAILABLE", `All mesh endpoints failed for ${method}`);
  }

  async function mcpCallTool(toolName, args) {
    if (!mcpUrl) {
      throw new AgentVerificationError("NO_MCP_URL", "mcpUrl is not configured");
    }
    const fetchImpl = getFetch();
    const signal = createTimeoutSignal(timeoutMs);
    const resp = await fetchImpl(mcpUrl, {
      method: "POST",
      credentials: "omit",
      redirect: "error",
      headers: buildHeaders(mcpUrl, mcpOrigin),
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: mcpReqId++,
        method: "tools/call",
        params: {
          name: toolName,
          arguments: args,
        },
      }),
      ...(signal ? { signal } : {}),
    });

    if (!resp.ok) {
      throw new AgentVerificationError("HTTP_ERROR", `MCP tools/call ${toolName} failed with HTTP ${resp.status}`, {
        mcpUrl,
        status: resp.status,
      });
    }

    const payload = await readBoundedJson(resp, mcpUrl, toolName);
    if (payload?.error) {
      throw new AgentVerificationError(
        "MCP_ERROR",
        `MCP error ${payload.error.code ?? ""}: ${payload.error.message || "unknown"}`,
        { error: payload.error }
      );
    }

    const toolResult = payload?.result;
    if (!toolResult || typeof toolResult !== "object") {
      throw new AgentVerificationError("INVALID_MCP_RESPONSE", "MCP response missing result");
    }
    if (toolResult.isError === true) {
      const msg = toolResult.content?.[0]?.text || "MCP tool returned isError: true";
      throw new AgentVerificationError("MCP_TOOL_ERROR", msg, { toolResult });
    }
    if (toolResult.structuredContent && typeof toolResult.structuredContent === "object") {
      return toolResult.structuredContent;
    }
    const text = toolResult.content?.[0]?.text;
    if (typeof text === "string") {
      try {
        return JSON.parse(text);
      } catch {
        return { text };
      }
    }
    return toolResult;
  }

  /**
   * Fetches account state + SHAMap proof via Light Mesh / RPC and verifies
   * structural integrity and validated ledger finality. Never silently trusts unvalidated state.
   *
   * @param {string} account
   * @param {{ requireProof?: boolean, requireQuorum?: boolean }} [opts]
   */
  async function verifyAccount(account, opts = {}) {
    if (typeof account !== "string" || account.trim().length < 25) {
      throw new AgentVerificationError("INVALID_ACCOUNT", "Invalid XRPL classic account address", { account });
    }

    const result = await rpcCall("account_info", {
      account: account.trim(),
      ledger_index: "validated",
      strict: true,
      proof: true,
    });

    if (result.validated !== true) {
      throw new AgentVerificationError(
        "UNVALIDATED_STATE",
        "Account state is not from a validated ledger; refusing unvalidated state",
        { account, validated: result.validated, ledger_index: result.ledger_index }
      );
    }

    const ledgerIndex = result.ledger_index ?? result.ledger_current_index;
    if (!Number.isSafeInteger(ledgerIndex) || ledgerIndex <= 0) {
      throw new AgentVerificationError("INVALID_LEDGER_INDEX", "Account response missing valid ledger_index", {
        ledgerIndex,
      });
    }

    const mustVerifyProof = opts.requireProof !== undefined ? opts.requireProof : requireProof;
    const mustVerifyQuorum = opts.requireQuorum !== undefined ? opts.requireQuorum : requireQuorum;
    let proof = null;
    if (mustVerifyProof || result.challenger_proof || result.shamap_proof || result.proof) {
      proof = verifyShamapProofStructure(result, { requireQuorum: mustVerifyQuorum });
    }

    const accountData = result.account_data;
    if (!accountData || typeof accountData !== "object") {
      throw new AgentVerificationError("MALFORMED_ACCOUNT_DATA", "Account response missing account_data");
    }
    if (accountData.Account !== account.trim()) {
      throw new AgentVerificationError(
        "ACCOUNT_MISMATCH",
        `Returned account_data.Account (${accountData.Account}) does not match requested account (${account})`,
        { expected: account.trim(), actual: accountData.Account }
      );
    }

    const balanceDrops = parseDrops(accountData.Balance, "account_data.Balance");
    if (!Number.isSafeInteger(accountData.Sequence) || accountData.Sequence < 0) {
      throw new AgentVerificationError("MALFORMED_ACCOUNT_DATA", "Invalid account_data.Sequence", {
        sequence: accountData.Sequence,
      });
    }

    const ledgerHash =
      typeof result.ledger_hash === "string" && HEX_64_RE.test(result.ledger_hash)
        ? result.ledger_hash.toUpperCase()
        : proof?.ledgerHash;

    return {
      verified: true,
      account: accountData.Account,
      balanceDrops,
      balanceXrp: dropsToXrp(balanceDrops),
      sequence: accountData.Sequence,
      ownerCount: Number.isSafeInteger(accountData.OwnerCount) ? accountData.OwnerCount : 0,
      flags: Number.isSafeInteger(accountData.Flags) ? accountData.Flags : 0,
      ledgerIndex,
      ledgerHash,
      proof,
      accountData,
      raw: result,
    };
  }

  /**
   * Verifies validated transaction inclusion, `tesSUCCESS` outcome, exact destination,
   * and delivered XRP amount >= `minDrops` (immune to partial-payment spoofing).
   *
   * @param {string} txHash
   * @param {{
   *   expectedDestination: string,
   *   minDrops: bigint | number | string,
   *   expectedAccount?: string,
   *   expectedDestinationTag?: number,
   *   requireProof?: boolean,
   *   requireQuorum?: boolean
   * }} expectations
   */
  async function verifyPaymentFinality(txHash, expectations = {}) {
    if (typeof txHash !== "string" || !HEX_64_RE.test(txHash)) {
      throw new AgentVerificationError("INVALID_TX_HASH", "txHash must be a 64-character hex string", { txHash });
    }
    if (typeof expectations.expectedDestination !== "string" || expectations.expectedDestination.trim().length < 25) {
      throw new AgentVerificationError("INVALID_EXPECTATION", "expectedDestination must be a valid XRPL address");
    }
    const minDrops = parseDrops(expectations.minDrops, "minDrops");

    const result = await rpcCall("tx", {
      transaction: txHash.toUpperCase(),
      binary: false,
      proof: true,
    });

    if (result.validated !== true) {
      throw new AgentVerificationError(
        "UNVALIDATED_TX",
        `Transaction ${txHash} is not yet validated; refusing unvalidated finality`,
        { txHash, validated: result.validated }
      );
    }

    const mustVerifyProof = expectations.requireProof !== undefined ? expectations.requireProof : requireProof;
    const mustVerifyQuorum = expectations.requireQuorum !== undefined ? expectations.requireQuorum : requireQuorum;
    let proof = null;
    if (mustVerifyProof || result.challenger_proof || result.shamap_proof || result.proof) {
      proof = verifyShamapProofStructure(result, { requireQuorum: mustVerifyQuorum });
    }

    // Support both flat `tx` response (rippled v1) and nested `tx_json` (rippled v2 / Clio)
    const txObj = result.tx_json && typeof result.tx_json === "object" ? result.tx_json : result;
    const meta = result.meta && typeof result.meta === "object" ? result.meta : null;

    const returnedHash = result.hash ?? txObj.hash;
    if (typeof returnedHash !== "string" || returnedHash.toUpperCase() !== txHash.toUpperCase()) {
      throw new AgentVerificationError(
        "TX_HASH_MISMATCH",
        `Returned transaction hash ${String(returnedHash)} does not match requested ${txHash}`,
        {
          expected: txHash.toUpperCase(),
          actual: typeof returnedHash === "string" ? returnedHash.toUpperCase() : returnedHash,
        }
      );
    }

    const engineResult = meta?.TransactionResult;
    if (engineResult !== "tesSUCCESS") {
      throw new AgentVerificationError(
        "TX_NOT_SUCCESS",
        `Transaction ${txHash} did not succeed (TransactionResult: ${String(engineResult)})`,
        { txHash, engineResult }
      );
    }

    if (txObj.TransactionType !== "Payment") {
      throw new AgentVerificationError(
        "NOT_A_PAYMENT",
        `Transaction ${txHash} is ${String(txObj.TransactionType)}, expected Payment`,
        { txHash, transactionType: txObj.TransactionType }
      );
    }

    const expectedDest = expectations.expectedDestination.trim();
    if (txObj.Destination !== expectedDest) {
      throw new AgentVerificationError(
        "DESTINATION_MISMATCH",
        `Payment destination ${String(txObj.Destination)} does not match expected ${expectedDest}`,
        { expected: expectedDest, actual: txObj.Destination }
      );
    }

    if (expectations.expectedAccount !== undefined && txObj.Account !== expectations.expectedAccount) {
      throw new AgentVerificationError(
        "ACCOUNT_MISMATCH",
        `Payment sender ${String(txObj.Account)} does not match expected ${expectations.expectedAccount}`,
        { expected: expectations.expectedAccount, actual: txObj.Account }
      );
    }

    if (
      expectations.expectedDestinationTag !== undefined &&
      txObj.DestinationTag !== expectations.expectedDestinationTag
    ) {
      throw new AgentVerificationError(
        "DESTINATION_TAG_MISMATCH",
        `Payment DestinationTag ${String(txObj.DestinationTag)} does not match expected ${expectations.expectedDestinationTag}`,
        { expected: expectations.expectedDestinationTag, actual: txObj.DestinationTag }
      );
    }

    // Security: Always prefer meta.delivered_amount to prevent partial-payment spoofing.
    const rawDelivered = meta?.delivered_amount ?? meta?.DeliveredAmount;
    let effectiveAmount;
    if (rawDelivered === "unavailable") {
      throw new AgentVerificationError(
        "DELIVERED_AMOUNT_UNAVAILABLE",
        "Transaction metadata reports delivered_amount as 'unavailable'; failing closed"
      );
    } else if (rawDelivered !== undefined) {
      effectiveAmount = rawDelivered;
    } else {
      const flags = typeof txObj.Flags === "number" ? txObj.Flags : 0;
      if ((flags & TF_PARTIAL_PAYMENT) !== 0) {
        throw new AgentVerificationError(
          "DELIVERED_AMOUNT_MISSING",
          "Partial payment missing meta.delivered_amount; failing closed"
        );
      }
      effectiveAmount = txObj.Amount ?? txObj.DeliverMax;
    }

    if (typeof effectiveAmount !== "string" || !DROPS_RE.test(effectiveAmount)) {
      throw new AgentVerificationError(
        "AMOUNT_TYPE_MISMATCH",
        "Delivered amount is not native XRP drops",
        { delivered: effectiveAmount }
      );
    }

    const deliveredDrops = parseDrops(effectiveAmount, "delivered_amount");
    if (deliveredDrops < minDrops) {
      throw new AgentVerificationError(
        "UNDERPAID",
        `Delivered amount ${deliveredDrops} drops is less than required minimum ${minDrops} drops`,
        { deliveredDrops: deliveredDrops.toString(), minDrops: minDrops.toString() }
      );
    }

    const ledgerIndex = result.ledger_index ?? result.inLedger;
    if (!Number.isSafeInteger(ledgerIndex) || ledgerIndex <= 0) {
      throw new AgentVerificationError("INVALID_LEDGER_INDEX", "Validated transaction missing valid ledger_index");
    }

    return {
      verified: true,
      txHash: txHash.toUpperCase(),
      engineResult: "tesSUCCESS",
      validated: true,
      ledgerIndex,
      ledgerHash:
        typeof result.ledger_hash === "string" && HEX_64_RE.test(result.ledger_hash)
          ? result.ledger_hash.toUpperCase()
          : proof?.ledgerHash,
      account: txObj.Account,
      destination: txObj.Destination,
      destinationTag: txObj.DestinationTag,
      deliveredDrops,
      deliveredXrp: dropsToXrp(deliveredDrops),
      feeDrops: typeof txObj.Fee === "string" && DROPS_RE.test(txObj.Fee) ? BigInt(txObj.Fee) : undefined,
      proof,
      raw: result,
    };
  }

  /**
   * Simulates a transaction via `simulate` (RPC or MCP `xrpl_simulate_tx`) and evaluates
   * the local fail-closed spend/fee/allowlist policy before returning `{ safeToSign, verdict, simulation }`.
   *
   * @param {Record<string, unknown>} txJson
   * @param {Record<string, unknown>} [policyOverride]
   */
  async function simulateAndCheckPolicy(txJson, policyOverride = {}) {
    const mergedPolicy = { ...DEFAULT_POLICY, ...defaultPolicy, ...(policyOverride || {}) };
    const preCheck = evaluateTxPolicy(txJson, mergedPolicy);

    // Fail closed immediately on local policy violation before hitting the network.
    if (!preCheck.allowed) {
      return {
        safeToSign: false,
        verdict: "DENY",
        reasons: preCheck.reasons,
        policyChecks: preCheck.checks,
        simulation: null,
      };
    }

    let simulation = null;
    try {
      if (mcpUrl) {
        simulation = await mcpCallTool("xrpl_simulate_tx", { tx_json: txJson });
      } else {
        simulation = await rpcCall("simulate", { tx_json: txJson });
      }
    } catch (err) {
      return {
        safeToSign: false,
        verdict: "DENY",
        reasons: [`Simulation failed (fail-closed): ${err.message}`],
        policyChecks: preCheck.checks,
        simulation: {
          error: err.message,
          code: err.code || "SIMULATION_ERROR",
        },
      };
    }

    const reasons = [];
    const engineResult =
      simulation?.engine_result ??
      simulation?.meta?.TransactionResult ??
      simulation?.result?.meta?.TransactionResult ??
      simulation?.ter;

    if (engineResult !== "tesSUCCESS") {
      reasons.push(`Simulation did not succeed (engine_result: ${String(engineResult ?? "unknown")})`);
    }

    // Re-check simulated fee if the simulator autofilled or adjusted Fee
    const simFee =
      simulation?.tx_json?.Fee ??
      simulation?.result?.tx_json?.Fee ??
      simulation?.normalized_tx?.Fee ??
      simulation?.fee_drops;
    if (simFee !== undefined) {
      try {
        const feeDrops = parseDrops(simFee, "simulated Fee");
        const maxFeeDrops = parseDrops(mergedPolicy.maxFeeDrops, "policy.maxFeeDrops");
        if (feeDrops > maxFeeDrops) {
          reasons.push(`Simulated Fee ${feeDrops} drops exceeds policy.maxFeeDrops ${maxFeeDrops} drops`);
        }
      } catch (err) {
        reasons.push(`Simulated Fee invalid: ${err.message}`);
      }
    }

    const safeToSign = reasons.length === 0;
    return {
      safeToSign,
      verdict: safeToSign ? "ALLOW" : "DENY",
      reasons,
      policyChecks: preCheck.checks,
      simulation: {
        engineResult: engineResult ?? null,
        applied: engineResult === "tesSUCCESS",
        raw: simulation,
      },
    };
  }

  /**
   * Submits a signed `tx_blob` with anti-censorship mesh fan-out across all configured
   * mesh endpoints and returns the best tx hash + `engine_result` + fan-out telemetry.
   *
   * @param {string} txBlob
   * @param {{ extraRelayUrls?: string[] }} [opts]
   */
  async function broadcastMesh(txBlob, opts = {}) {
    if (typeof txBlob !== "string" || txBlob.trim().length === 0 || !HEX_EVEN_RE.test(txBlob.trim())) {
      throw new AgentVerificationError("INVALID_TX_BLOB", "txBlob must be a non-empty even-length hex string");
    }
    const cleanBlob = txBlob.trim().toUpperCase();

    const targets = [...endpoints];
    if (Array.isArray(opts.extraRelayUrls)) {
      for (const u of opts.extraRelayUrls) {
        if (typeof u === "string" && u.trim().length > 0 && !targets.includes(u.trim())) {
          targets.push(u.trim());
        }
      }
    }

    if (targets.length === 0 && lightClient && typeof lightClient.request === "function") {
      const result = await rpcCall("submit", { tx_blob: cleanBlob });
      const engineResult = result.engine_result ?? "unknown";
      const txHash = result.tx_json?.hash ?? result.hash ?? null;
      return {
        txHash: typeof txHash === "string" ? txHash.toUpperCase() : null,
        engineResult,
        engineResultCode: result.engine_result_code,
        engineResultMessage: result.engine_result_message,
        accepted: engineResult === "tesSUCCESS" || engineResult === "terQUEUED" || result.accepted === true,
        fanout: {
          attempted: 1,
          succeeded: 1,
          failed: 0,
          endpoints: [{ url: "lightClient", ok: true, engineResult }],
        },
        raw: result,
      };
    }

    if (targets.length === 0) {
      throw new AgentVerificationError("NO_ENDPOINT", "No meshUrl or meshUrls configured for broadcastMesh");
    }

    const settled = await Promise.all(
      targets.map(async (url) => {
        try {
          const result = await rpcCallUrl(url, "submit", { tx_blob: cleanBlob });
          return {
            url,
            ok: true,
            result,
            engineResult: result.engine_result ?? null,
            txHash: result.tx_json?.hash ?? result.hash ?? null,
          };
        } catch (err) {
          return {
            url,
            ok: false,
            error: err.message,
            code: err.code || "SUBMIT_FAILED",
          };
        }
      })
    );

    const successes = settled.filter((s) => s.ok);
    if (successes.length === 0) {
      throw new AgentVerificationError(
        "BROADCAST_FAILED",
        `All ${targets.length} mesh relay(s) failed to accept broadcast`,
        {
          endpoints: settled.map(({ url, error, code }) => ({ url, error, code })),
        }
      );
    }

    successes.sort((a, b) => rankEngineResult(a.engineResult) - rankEngineResult(b.engineResult));
    const best = successes[0];
    const engineResult = best.engineResult ?? "unknown";
    const txHash = typeof best.txHash === "string" ? best.txHash.toUpperCase() : null;

    return {
      txHash,
      engineResult,
      engineResultCode: best.result.engine_result_code,
      engineResultMessage: best.result.engine_result_message,
      accepted:
        engineResult === "tesSUCCESS" ||
        engineResult === "terQUEUED" ||
        best.result.accepted === true,
      fanout: {
        attempted: targets.length,
        succeeded: successes.length,
        failed: targets.length - successes.length,
        endpoints: settled.map((s) =>
          s.ok
            ? { url: s.url, ok: true, engineResult: s.engineResult }
            : { url: s.url, ok: false, error: s.error }
        ),
      },
      raw: best.result,
    };
  }

  return {
    verifyAccount,
    verifyPaymentFinality,
    simulateAndCheckPolicy,
    broadcastMesh,
  };
}
