/**
 * challenger-light-xrpl — Drop-in zero-trust adapter for `xrpl.js`.
 *
 * Routes verified methods (`server_info`, `ledger`, `account_info`, `ledger_entry`, `tx`, `submit`)
 * through Challenger Light (either a local zero-relay `challenger-light` JSON-RPC daemon or a
 * browser multi-relay WASM `ChallengerLightClient`), while optionally falling back to a standard
 * `xrpl.js` `Client` for unverified convenience methods (`account_tx`, `book_offers`, `fee`, etc.).
 */

export const VERIFIED_COMMANDS = new Set([
  "server_info",
  "ledger",
  "account_info",
  "ledger_entry",
  "tx",
  "submit",
]);

const VALIDATED_READ_COMMANDS = new Set(["ledger", "account_info", "ledger_entry", "tx"]);
const RPC_TIMEOUT_MS = 15_000;

function isVerifiedResult(cmd, result) {
  if (!result || typeof result !== "object" || result.status !== "success") return false;
  if (VALIDATED_READ_COMMANDS.has(cmd)) return result.validated === true;
  return true;
}

function timeoutSignal() {
  return typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
    ? AbortSignal.timeout(RPC_TIMEOUT_MS)
    : undefined;
}

/**
 * Local JSON-RPC transport talking to a desktop/server `challenger-light` daemon
 * (`http://127.0.0.1:5005` by default). Zero relay, direct XRPL/2.3 P2P verification.
 */
export class LocalLightRpcTransport {
  constructor(url = "http://127.0.0.1:5005", fetchImpl = globalThis.fetch) {
    this.url = url.replace(/\/+$/, "");
    this._fetch = fetchImpl;
    this._connected = false;
  }

  async connect() {
    const res = await this._fetch(`${this.url}/health`, { signal: timeoutSignal() });
    if (!res.ok) {
      throw new Error(`challenger-light health check failed: HTTP ${res.status}`);
    }
    this._connected = true;
    return res.json();
  }

  disconnect() {
    this._connected = false;
  }

  isConnected() {
    return this._connected;
  }

  async request(req) {
    const command = req.command || req.method;
    if (!command) throw new Error("XRPL request missing 'command'");
    const params = { ...req };
    delete params.command;
    delete params.method;
    delete params.id;

    const res = await this._fetch(this.url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ method: command, params: [params] }),
      signal: timeoutSignal(),
    });
    if (!res.ok) {
      throw new Error(`challenger-light RPC HTTP ${res.status}`);
    }
    const json = await res.json();
    if (json && json.result && typeof json.result === "object") {
      json.result._challenger_verified = isVerifiedResult(command, json.result);
    }
    return json;
  }
}

/**
 * Creates a standalone `xrpl.js`-compatible verified client.
 *
 * Options:
 *   - `lightClient`: an already-constructed browser `ChallengerLightClient` instance
 *   - `localRpc`: URL of a local `challenger-light` binary (default: `"http://127.0.0.1:5005"`)
 *   - `fallbackClient`: optional `xrpl.js` `Client` for non-verified convenience RPCs
 *   - `strict`: if `true`, throw instead of falling back on unverified methods (default: `false`)
 *   - `fetch`: optional custom `fetch` implementation (for tests or older runtimes)
 */
export function createVerifiedClient(options = {}) {
  const transport =
    options.lightClient || new LocalLightRpcTransport(options.localRpc || "http://127.0.0.1:5005", options.fetch);
  const fallback = options.fallbackClient || null;
  const strict = Boolean(options.strict);

  return {
    async connect() {
      const tasks = [transport.connect()];
      if (fallback && typeof fallback.connect === "function" && !fallback.isConnected?.()) {
        tasks.push(fallback.connect());
      }
      await Promise.all(tasks);
    },

    async disconnect() {
      if (typeof transport.disconnect === "function") await transport.disconnect();
      if (fallback && typeof fallback.disconnect === "function") await fallback.disconnect();
    },

    isConnected() {
      return Boolean(transport.isConnected?.());
    },

    relaysStatus() {
      return typeof transport.relaysStatus === "function" ? transport.relaysStatus() : [];
    },

    async request(req) {
      const cmd = req.command || req.method;
      if (VERIFIED_COMMANDS.has(cmd)) {
        const res = await transport.request(req);
        if (res && res.result && typeof res.result === "object") {
          res.result._challenger_verified = isVerifiedResult(cmd, res.result);
        }
        return res;
      }
      if (strict || !fallback) {
        throw new Error(
          `Method '${cmd}' is not cryptographically verified by Challenger Light` +
            (strict ? " (strict mode enabled)" : " (no fallbackClient configured)")
        );
      }
      const res = await fallback.request(req);
      if (res && res.result && typeof res.result === "object") {
        res.result._challenger_verified = false;
      }
      return res;
    },

    async getXrpBalance(address) {
      const res = await this.request({ command: "account_info", account: address });
      if (res.result?.error) {
        throw new Error(res.result.error_message || res.result.error);
      }
      const drops = BigInt(res.result.account_data.Balance || "0");
      const whole = drops / 1_000_000n;
      const frac = String(drops % 1_000_000n).padStart(6, "0").replace(/0+$/, "");
      return frac ? `${whole}.${frac}` : `${whole}`;
    },

    async submit(txBlob) {
      return this.request({ command: "submit", tx_blob: txBlob });
    },
  };
}

/**
 * Drop-in wrapper around an existing `xrpl.js` `Client`.
 *
 * Returns a Proxy that transparently intercepts `request()`, `connect()`, `disconnect()`,
 * `getXrpBalance()`, and `submit()` so verified methods execute locally through Challenger Light
 * while all other `xrpl.js` methods (`autofill`, `book_offers`, `account_tx`, events) continue
 * to work seamlessly.
 */
export function wrapXrplClient(xrplClient, options = {}) {
  const verified = createVerifiedClient({
    ...options,
    fallbackClient: xrplClient,
  });

  return new Proxy(xrplClient, {
    get(target, prop, receiver) {
      if (prop === "request") return verified.request.bind(verified);
      if (prop === "connect") return verified.connect.bind(verified);
      if (prop === "disconnect") return verified.disconnect.bind(verified);
      if (prop === "isConnected") return verified.isConnected.bind(verified);
      if (prop === "getXrpBalance") return verified.getXrpBalance.bind(verified);
      if (prop === "submit") return verified.submit.bind(verified);
      if (prop === "relaysStatus") return verified.relaysStatus.bind(verified);
      const val = Reflect.get(target, prop, receiver);
      return typeof val === "function" ? val.bind(target) : val;
    },
  });
}
