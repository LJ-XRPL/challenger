/**
 * challenger-light-xrpl — Drop-in zero-trust adapter for `xrpl.js`.
 *
 * Routes verified methods through Challenger Light (either a local zero-relay `challenger-light`
 * `--wallet-ws` / JSON-RPC daemon or a browser multi-relay WASM `ChallengerLightClient`),
 * while optionally falling back to a standard `xrpl.js` `Client` for unverified convenience
 * methods (`account_tx`, `book_offers`, etc.).
 */

export const CORE_VERIFIED_COMMANDS = new Set([
  "server_info",
  "ledger",
  "account_info",
  "ledger_entry",
  "tx",
  "submit",
]);

export const WALLET_WS_VERIFIED_COMMANDS = new Set([
  ...CORE_VERIFIED_COMMANDS,
  "ping",
  "fee",
  "server_state",
  "ledger_closed",
  "ledger_current",
  "account_objects",
  "account_lines",
]);

export const VERIFIED_COMMANDS = new Set([
  ...WALLET_WS_VERIFIED_COMMANDS,
  "subscribe",
  "unsubscribe",
]);

function transportSupportsCommand(transport, cmd) {
  if (typeof transport?.supportsCommand === "function") {
    return Boolean(transport.supportsCommand(cmd));
  }
  return CORE_VERIFIED_COMMANDS.has(cmd);
}

function isLedgerOnlyStreamSubscription(req) {
  if (!req || typeof req !== "object") return false;
  const activeKeys = Object.keys(req).filter(
    (k) => k !== "command" && k !== "method" && k !== "id" && req[k] !== undefined
  );
  if (activeKeys.length !== 1 || activeKeys[0] !== "streams") return false;
  return Array.isArray(req.streams) && req.streams.length === 1 && req.streams[0] === "ledger";
}

const VALIDATED_READ_COMMANDS = new Set([
  "ledger",
  "account_info",
  "account_objects",
  "account_lines",
  "ledger_entry",
  "tx",
]);
const RPC_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_FEE_DROPS = 2_000_000n; // 2 XRP ceiling matching xrpl.js default maxFeeXRP
const DEFAULT_LEDGER_OFFSET = 20;
const ALPHANET_NETWORK_ID = 21339;
const ALPHANET_DEFAULT_LEDGER_OFFSET = 172; // ~60s nominal lifetime at 350ms block cadence
const FEE_SETTINGS_INDEX = "4BC50C9B0D8515D3EAAE1E74B29A95804346C491EE1A95BF25E4AAB854A6A651";
const FEE_DROP_FIELDS = ["base_fee", "minimum_fee", "median_fee", "open_ledger_fee"];

const TARGET_BOUND_PROPS = new Set([
  "on",
  "once",
  "off",
  "addListener",
  "removeListener",
  "removeAllListeners",
  "prependListener",
  "prependOnceListener",
  "emit",
  "listeners",
  "rawListeners",
  "listenerCount",
  "eventNames",
  "setMaxListeners",
  "getMaxListeners",
  "connection",
]);

const RECEIVER_BOUND_RPC_HELPERS = new Set([
  "autofill",
  "submitAndWait",
  "getBalances",
  "getOrderbook",
  "getLedgerIndex",
  "prepareTransaction",
  "fundWallet",
]);

function isVerifiedResult(cmd, result) {
  if (!result || typeof result !== "object" || result.status !== "success") return false;
  if (cmd === "fee") {
    return result.challenger_proof?.verified_locally === true;
  }
  if (cmd === "ledger_closed") {
    return (
      result.challenger_proof?.verified_locally === true &&
      result.challenger_proof?.quorum_validated === true
    );
  }
  if (!VALIDATED_READ_COMMANDS.has(cmd)) return false;
  return (
    result.validated === true &&
    result.challenger_proof?.verified_locally === true &&
    result.challenger_proof?.quorum_validated === true
  );
}

function annotateVerification(cmd, result) {
  if (!result || typeof result !== "object") return;
  result._challenger_verified = isVerifiedResult(cmd, result);
  if (cmd === "tx") {
    result._challenger_tx_succeeded = result.meta?.TransactionResult === "tesSUCCESS";
  }
}

function resolveMaxFeeDrops(override, defaultMax) {
  if (override === undefined) return defaultMax;
  const val = typeof override === "bigint" ? override : BigInt(override);
  if (val < 0n) {
    throw new Error(`Invalid maxFeeDrops: expected non-negative drops (got ${override})`);
  }
  return val;
}

function validateAutofilledFee(originalTxOrHadFee, preparedTx, maxFeeDrops) {
  const hadExplicitFee =
    typeof originalTxOrHadFee === "boolean"
      ? originalTxOrHadFee
      : originalTxOrHadFee && typeof originalTxOrHadFee === "object"
        ? originalTxOrHadFee.Fee != null
        : true;
  if (!hadExplicitFee && preparedTx && preparedTx.Fee !== undefined) {
    const feeRaw = String(preparedTx.Fee).trim();
    if (!/^\d+$/.test(feeRaw) || BigInt(feeRaw) > maxFeeDrops) {
      throw new Error(
        `Autofilled Fee (${preparedTx.Fee} drops) exceeds maxFeeDrops (${maxFeeDrops})`
      );
    }
  }
}

function parseAutofillArgs(signersCountOrOpts, maybeOpts) {
  if (signersCountOrOpts && typeof signersCountOrOpts === "object") {
    return {
      signersCount: signersCountOrOpts.signersCount,
      opts: signersCountOrOpts,
    };
  }
  return {
    signersCount: signersCountOrOpts,
    opts: maybeOpts && typeof maybeOpts === "object" ? maybeOpts : {},
  };
}

function clampFallbackFeeResult(result, maxFeeDrops) {
  if (!result || typeof result !== "object" || !result.drops || typeof result.drops !== "object") {
    return;
  }
  for (const field of FEE_DROP_FIELDS) {
    if (result.drops[field] === undefined) continue;
    const raw = String(result.drops[field]).trim();
    if (!/^\d+$/.test(raw)) {
      throw new Error(`Invalid fallback fee.${field}: expected non-negative integer drops`);
    }
    const drops = BigInt(raw);
    if (drops > maxFeeDrops) {
      result.drops[field] = String(maxFeeDrops);
      result._challenger_fee_clamped = true;
    }
  }
}

function clampFallbackServerInfoResult(result, maxFeeDrops) {
  if (!result || typeof result !== "object" || !result.info || typeof result.info !== "object") {
    return;
  }
  const info = result.info;
  const maxDropsNum = Number(maxFeeDrops);
  const maxFeeXrp = maxDropsNum / 1_000_000;
  let baseDrops = 10;

  if (info.validated_ledger && typeof info.validated_ledger === "object") {
    const vl = info.validated_ledger;
    if (vl.base_fee_xrp !== undefined) {
      const baseFeeXrp = Number(vl.base_fee_xrp);
      if (!Number.isFinite(baseFeeXrp) || baseFeeXrp < 0) {
        throw new Error(
          `Invalid fallback server_info.validated_ledger.base_fee_xrp: ${vl.base_fee_xrp}`
        );
      }
      const baseFeeDrops = Math.ceil(baseFeeXrp * 1_000_000);
      if (baseFeeXrp > maxFeeXrp || BigInt(baseFeeDrops) > maxFeeDrops) {
        vl.base_fee_xrp = maxFeeXrp;
        baseDrops = maxDropsNum;
        result._challenger_fee_clamped = true;
      } else {
        baseDrops = baseFeeXrp * 1_000_000;
      }
    }
  }

  if (info.load_factor !== undefined) {
    const loadFactor = Number(info.load_factor);
    if (!Number.isFinite(loadFactor) || loadFactor < 0) {
      throw new Error(`Invalid fallback server_info.load_factor: ${info.load_factor}`);
    }
    const effectiveBase = baseDrops > 0 ? baseDrops : 1;
    if (effectiveBase * loadFactor > maxDropsNum) {
      const clampedFactor = maxDropsNum / effectiveBase;
      info.load_factor = clampedFactor >= 1 ? Math.floor(clampedFactor) : clampedFactor;
      result._challenger_fee_clamped = true;
    }
  }
}

function clampFallbackServerStateResult(result, maxFeeDrops) {
  if (!result || typeof result !== "object" || !result.state || typeof result.state !== "object") {
    return;
  }
  const state = result.state;
  const maxDropsNum = Number(maxFeeDrops);
  let baseDrops = 10;

  if (state.validated_ledger && typeof state.validated_ledger === "object") {
    const vl = state.validated_ledger;
    for (const field of ["base_fee", "reserve_inc"]) {
      if (vl[field] === undefined) continue;
      const orig = vl[field];
      const raw = String(orig).trim();
      if (!/^\d+$/.test(raw)) {
        throw new Error(
          `Invalid fallback server_state.validated_ledger.${field}: expected non-negative integer drops`
        );
      }
      const drops = BigInt(raw);
      if (drops > maxFeeDrops) {
        vl[field] = typeof orig === "number" ? maxDropsNum : String(maxFeeDrops);
        result._challenger_fee_clamped = true;
      }
    }
    if (vl.base_fee !== undefined) {
      baseDrops = Number(vl.base_fee);
    }
  }

  if (state.load_factor !== undefined) {
    const loadFactor = Number(state.load_factor);
    const loadBase = state.load_base !== undefined ? Number(state.load_base) : 256;
    if (!Number.isFinite(loadFactor) || loadFactor < 0 || !Number.isFinite(loadBase) || loadBase <= 0) {
      throw new Error("Invalid fallback server_state load_factor/load_base");
    }
    const effectiveBase = baseDrops > 0 ? baseDrops : 1;
    if (effectiveBase * (loadFactor / loadBase) > maxDropsNum) {
      state.load_factor = Math.floor((maxDropsNum * loadBase) / effectiveBase);
      result._challenger_fee_clamped = true;
    }
  }
}

function clampFeeResponses(cmd, result, maxFeeDrops) {
  if (!result || typeof result !== "object") return;
  if (cmd === "fee") {
    clampFallbackFeeResult(result, maxFeeDrops);
  } else if (cmd === "server_info") {
    clampFallbackServerInfoResult(result, maxFeeDrops);
  } else if (cmd === "server_state") {
    clampFallbackServerStateResult(result, maxFeeDrops);
  }
}

function parseFeeSettingsDrops(node, dropsField, legacyField, legacyIsHex = false) {
  if (node[dropsField] != null) {
    const raw = String(node[dropsField]).trim();
    if (!/^\d+$/.test(raw)) {
      throw new Error(`Invalid FeeSettings.${dropsField}: ${node[dropsField]}`);
    }
    return BigInt(raw);
  }
  if (node[legacyField] != null) {
    if (typeof node[legacyField] === "number") {
      if (!Number.isInteger(node[legacyField]) || node[legacyField] < 0) {
        throw new Error(`Invalid FeeSettings.${legacyField}: ${node[legacyField]}`);
      }
      return BigInt(node[legacyField]);
    }
    const raw = String(node[legacyField]).trim();
    if (legacyIsHex) {
      if (/^0x[0-9a-f]+$/i.test(raw)) {
        return BigInt(raw);
      }
      if (/^[0-9a-f]{16}$/i.test(raw) || (/^[0-9a-f]+$/i.test(raw) && /[a-f]/i.test(raw))) {
        return BigInt(`0x${raw}`);
      }
    }
    if (/^\d+$/.test(raw)) {
      return BigInt(raw);
    }
    throw new Error(`Invalid FeeSettings.${legacyField}: ${node[legacyField]}`);
  }
  return null;
}

async function strictAutofill(client, tx, signersCount) {
  const prepared = { ...tx };
  const needFee = prepared.Fee == null;
  const needSequence = prepared.Sequence == null && prepared.TicketSequence == null;
  const needLastLedger = prepared.LastLedgerSequence === undefined;

  if (needSequence && !prepared.Account) {
    throw new Error("Cannot autofill Sequence without tx.Account");
  }

  const [feeRes, acctRes, ledgerRes] = await Promise.all([
    needFee
      ? client.request({
          command: "ledger_entry",
          index: FEE_SETTINGS_INDEX,
          ledger_index: "validated",
        })
      : null,
    needSequence
      ? client.request({
          command: "account_info",
          account: prepared.Account,
          ledger_index: "validated",
        })
      : null,
    needLastLedger
      ? client.request({
          command: "ledger",
          ledger_index: "validated",
        })
      : null,
  ]);

  if (needFee) {
    if (feeRes?.result?.error) {
      throw new Error(feeRes.result.error_message || feeRes.result.error);
    }
    if (feeRes?.result?._challenger_verified !== true || !feeRes?.result?.node) {
      throw new Error("Refusing unverified FeeSettings ledger_entry in strict autofill");
    }
    const node = feeRes.result.node;
    const baseFeeDrops = parseFeeSettingsDrops(node, "BaseFeeDrops", "BaseFee", true);
    if (baseFeeDrops === null) {
      throw new Error("Verified FeeSettings ledger_entry missing BaseFeeDrops/BaseFee");
    }
    const reserveIncDrops = parseFeeSettingsDrops(
      node,
      "ReserveIncrementDrops",
      "ReserveIncrement",
      false
    );
    const signers = Number.isInteger(signersCount) && signersCount > 0 ? BigInt(signersCount) : 0n;
    const isHighFeeTx =
      prepared.TransactionType === "AccountDelete" || prepared.TransactionType === "AMMCreate";
    const feeDrops =
      isHighFeeTx && reserveIncDrops !== null
        ? reserveIncDrops + baseFeeDrops * signers
        : baseFeeDrops * (1n + signers);
    prepared.Fee = String(feeDrops);
  }

  if (needSequence) {
    if (acctRes?.result?.error) {
      throw new Error(acctRes.result.error_message || acctRes.result.error);
    }
    if (acctRes?.result?._challenger_verified !== true || !acctRes?.result?.account_data) {
      throw new Error("Refusing unverified account_info response in strict autofill");
    }
    if (acctRes.result.account_data.Sequence === undefined) {
      throw new Error("Verified account_info response missing account_data.Sequence");
    }
    prepared.Sequence = Number(acctRes.result.account_data.Sequence);
  }

  if (needLastLedger) {
    if (ledgerRes?.result?.error) {
      throw new Error(ledgerRes.result.error_message || ledgerRes.result.error);
    }
    if (ledgerRes?.result?._challenger_verified !== true) {
      throw new Error("Refusing unverified ledger response in strict autofill");
    }
    const ledgerSeq = Number(ledgerRes.result.ledger_index);
    if (!Number.isInteger(ledgerSeq) || ledgerSeq <= 0) {
      throw new Error("Verified ledger response missing valid ledger_index");
    }
    const ledgerOffset =
      Number(prepared.NetworkID) === ALPHANET_NETWORK_ID
        ? ALPHANET_DEFAULT_LEDGER_OFFSET
        : DEFAULT_LEDGER_OFFSET;
    prepared.LastLedgerSequence = ledgerSeq + ledgerOffset;
  }

  return prepared;
}

function timeoutSignal() {
  return typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
    ? AbortSignal.timeout(RPC_TIMEOUT_MS)
    : undefined;
}

/**
 * Rippled-compatible WebSocket transport talking to `challenger-light --wallet-ws`
 * (`ws://127.0.0.1:6006` locally or `wss://<node>.ts.net` over Tailscale Serve).
 * Supports live `ledgerClosed` stream subscriptions (`on("ledgerClosed", fn)`).
 */
export class LocalWalletWsTransport {
  constructor(url = "ws://127.0.0.1:6006", opts = {}) {
    this.url = url;
    this._WebSocket = opts.WebSocket || globalThis.WebSocket;
    this._timeoutMs = opts.timeoutMs || RPC_TIMEOUT_MS;
    this._autoReconnect = opts.autoReconnect !== false;
    this._keepaliveMs = opts.keepaliveMs ?? 25_000;
    this._reconnectBaseMs = opts.reconnectBaseMs ?? 500;
    this._reconnectMaxMs = opts.reconnectMaxMs ?? 10_000;
    this._reconnectAttempts = 0;
    this._reconnectTimer = null;
    this._keepaliveTimer = null;
    this._manualDisconnect = false;
    this._subscribedLedger = false;
    this._ws = null;
    this._connected = false;
    this._connectPromise = null;
    this._nextId = 1;
    this._pending = new Map();
    this._listeners = new Map();
  }

  transportKind() {
    return "wallet-ws";
  }

  supportsCommand(cmd) {
    return (
      WALLET_WS_VERIFIED_COMMANDS.has(cmd) ||
      cmd === "subscribe" ||
      cmd === "unsubscribe"
    );
  }

  on(event, fn) {
    if (!this._listeners.has(event)) this._listeners.set(event, new Set());
    this._listeners.get(event).add(fn);
    return this;
  }

  off(event, fn) {
    this._listeners.get(event)?.delete(fn);
    return this;
  }

  _emit(event, payload) {
    const set = this._listeners.get(event);
    if (!set) return;
    for (const fn of set) {
      try {
        fn(payload);
      } catch {
        // isolate listener errors
      }
    }
  }

  _clearKeepalive() {
    if (this._keepaliveTimer) {
      clearInterval(this._keepaliveTimer);
      this._keepaliveTimer = null;
    }
  }

  _startKeepalive() {
    this._clearKeepalive();
    if (!this._keepaliveMs || this._keepaliveMs <= 0) return;
    this._keepaliveTimer = setInterval(() => {
      if (!this.isConnected()) return;
      this.request({ command: "ping" }).catch(() => {
        // Keepalive failures will trigger close/reconnect if the socket drops
      });
    }, this._keepaliveMs);
    this._keepaliveTimer?.unref?.();
  }

  _clearReconnectTimer() {
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
  }

  _scheduleReconnect() {
    if (!this._autoReconnect || this._manualDisconnect || this._reconnectTimer) return;
    const delay = Math.min(
      this._reconnectBaseMs * 2 ** this._reconnectAttempts,
      this._reconnectMaxMs
    );
    this._reconnectAttempts += 1;
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      if (this._manualDisconnect || this.isConnected()) return;
      this.connect()
        .then(() => {
          this._emit("reconnected", { url: this.url });
          if (this._subscribedLedger) {
            this.request({ command: "subscribe", streams: ["ledger"] }).catch(() => {});
          }
        })
        .catch(() => {
          this._scheduleReconnect();
        });
    }, delay);
    this._reconnectTimer?.unref?.();
  }

  async connect(connectTimeoutMs = 5_000) {
    this._manualDisconnect = false;
    this._clearReconnectTimer();
    if (this.isConnected()) return { status: "ok", url: this.url };
    if (this._connectPromise) return this._connectPromise;
    if (typeof this._WebSocket !== "function") {
      throw new Error("Global WebSocket is unavailable; pass opts.WebSocket");
    }
    this._connectPromise = new Promise((resolve, reject) => {
      let settled = false;
      const ws = new this._WebSocket(this.url);
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          try { ws.close(); } catch {}
          reject(new Error(`Wallet WebSocket connect timed out (${this.url})`));
        }
      }, connectTimeoutMs);

      ws.addEventListener("open", () => {
        if (settled) {
          try { ws.close(); } catch {}
          return;
        }
        settled = true;
        clearTimeout(timer);
        this._ws = ws;
        this._connected = true;
        this._reconnectAttempts = 0;
        this._startKeepalive();
        resolve({ status: "ok", url: this.url });
      });
      ws.addEventListener("error", () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error(`Wallet WebSocket failed to connect (${this.url})`));
        }
      });
      ws.addEventListener("close", () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error(`Wallet WebSocket closed before open (${this.url})`));
          return;
        }
        if (this._ws !== ws) return;
        this._connected = false;
        this._ws = null;
        this._clearKeepalive();
        for (const [, entry] of this._pending) {
          clearTimeout(entry.timer);
          entry.reject(new Error("Wallet WebSocket closed before response"));
        }
        this._pending.clear();
        this._emit("disconnected", { url: this.url });
        this._scheduleReconnect();
      });
      ws.addEventListener("message", (ev) => {
        if (this._ws !== ws) return;
        let msg;
        try {
          msg = JSON.parse(typeof ev.data === "string" ? ev.data : String(ev.data));
        } catch {
          return;
        }
        if (msg.type === "ledgerClosed") {
          this._emit("ledgerClosed", msg);
          return;
        }
        if (msg.id != null && this._pending.has(msg.id)) {
          const entry = this._pending.get(msg.id);
          this._pending.delete(msg.id);
          clearTimeout(entry.timer);
          if (msg.status === "error") {
            entry.resolve({
              result: {
                status: "error",
                error: msg.error || "unknownError",
                error_message: msg.error_message || "request failed",
                ...(msg.exists !== undefined ? { exists: msg.exists } : {}),
                ...(msg.challenger_proof ? { challenger_proof: msg.challenger_proof } : {}),
              },
            });
          } else {
            entry.resolve({
              result: {
                status: "success",
                ...(msg.result && typeof msg.result === "object" ? msg.result : {}),
              },
            });
          }
        }
      });
    }).finally(() => {
      this._connectPromise = null;
    });
    return this._connectPromise;
  }

  disconnect() {
    this._manualDisconnect = true;
    this._connected = false;
    this._clearKeepalive();
    this._clearReconnectTimer();
    const ws = this._ws;
    this._ws = null;
    for (const [, entry] of this._pending) {
      clearTimeout(entry.timer);
      entry.reject(new Error("Wallet WebSocket disconnected"));
    }
    this._pending.clear();
    if (ws) {
      try { ws.close(); } catch {}
    }
  }

  isConnected() {
    return this._connected && this._ws !== null && this._ws.readyState === 1;
  }

  async request(req) {
    if (!this.isConnected()) {
      await this.connect();
    }
    const { command, method, id: _ignored, ...rest } = req;
    const cmd = command || method;
    if (!cmd) throw new Error("Missing request.command");
    if (cmd === "subscribe" && isLedgerOnlyStreamSubscription(req)) {
      this._subscribedLedger = true;
    } else if (cmd === "unsubscribe" && isLedgerOnlyStreamSubscription(req)) {
      this._subscribedLedger = false;
    }
    const ws = this._ws;
    if (!ws || ws.readyState !== 1) {
      throw new Error(`Wallet WebSocket is not open (readyState=${ws?.readyState ?? "none"})`);
    }
    const id = this._nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this._pending.has(id)) {
          this._pending.delete(id);
          reject(new Error(`Wallet WebSocket request '${cmd}' timed out`));
        }
      }, this._timeoutMs);
      this._pending.set(id, { resolve, reject, timer });
      try {
        ws.send(JSON.stringify({ id, command: cmd, ...rest }));
      } catch (err) {
        clearTimeout(timer);
        this._pending.delete(id);
        reject(err);
      }
    });
  }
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

  transportKind() {
    return "local-rpc";
  }

  supportsCommand(cmd) {
    return WALLET_WS_VERIFIED_COMMANDS.has(cmd);
  }

  async connect() {
    const res = await this._fetch(`${this.url}/health`, { signal: timeoutSignal() });
    if (!res.ok) {
      throw new Error(`challenger-light health check failed: HTTP ${res.status}`);
    }
    const health = await res.json();
    const isChallengerDaemon =
      Boolean(health) &&
      typeof health === "object" &&
      health.status === "ok" &&
      (health.trust_model === "zero-trust-local" ||
        "unl_validators" in health ||
        "quorum_required" in health ||
        "verified_tip_seq" in health ||
        health.service === "challenger-light");
    if (!isChallengerDaemon) {
      this._connected = false;
      throw new Error(
        "challenger-light health check failed: endpoint is not a Challenger Light daemon"
      );
    }
    this._connected = true;
    return health;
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
      annotateVerification(command, json.result);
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
    options.lightClient ||
    (options.walletWs
      ? new LocalWalletWsTransport(options.walletWs, {
          WebSocket: options.WebSocket,
          timeoutMs: options.timeoutMs,
          autoReconnect: options.autoReconnect,
          keepaliveMs: options.keepaliveMs,
          reconnectBaseMs: options.reconnectBaseMs,
          reconnectMaxMs: options.reconnectMaxMs,
        })
      : new LocalLightRpcTransport(options.localRpc || "http://127.0.0.1:5005", options.fetch));
  const fallback = options.fallbackClient || null;
  const strict = Boolean(options.strict);
  const maxFeeDrops = resolveMaxFeeDrops(options.maxFeeDrops, DEFAULT_MAX_FEE_DROPS);
  const transportUnsubscribers = new Map();

  return {
    feeCushion:
      typeof options.feeCushion === "number"
        ? options.feeCushion
        : typeof fallback?.feeCushion === "number"
          ? fallback.feeCushion
          : 1.2,
    maxFeeXRP:
      options.maxFeeXRP ??
      fallback?.maxFeeXRP ??
      String(Number(maxFeeDrops) / 1_000_000),

    transportKind() {
      if (typeof transport.transportKind === "function") return transport.transportKind();
      return options.lightClient ? "wasm" : "local-rpc";
    },

    on(event, fn) {
      if (typeof transport.on === "function") {
        const ret = transport.on(event, fn);
        if (typeof ret === "function") {
          let byFn = transportUnsubscribers.get(event);
          if (!byFn) {
            byFn = new Map();
            transportUnsubscribers.set(event, byFn);
          }
          byFn.set(fn, ret);
        }
      } else if (!strict && typeof fallback?.on === "function") {
        fallback.on(event, fn);
      }
      return this;
    },

    off(event, fn) {
      const byFn = transportUnsubscribers.get(event);
      const unsub = byFn?.get(fn);
      if (typeof unsub === "function") {
        unsub();
        byFn.delete(fn);
        if (byFn.size === 0) transportUnsubscribers.delete(event);
        return this;
      }
      if (typeof transport.off === "function") {
        transport.off(event, fn);
      } else if (!strict && typeof fallback?.off === "function") {
        fallback.off(event, fn);
      }
      return this;
    },

    async connect() {
      const tasks = [transport.connect()];
      if (
        !strict &&
        fallback &&
        typeof fallback.connect === "function" &&
        !fallback.isConnected?.()
      ) {
        tasks.push(fallback.connect());
      }
      await Promise.all(tasks);
    },

    async disconnect() {
      if (typeof transport.disconnect === "function") await transport.disconnect();
      if (!strict && fallback && typeof fallback.disconnect === "function") {
        await fallback.disconnect();
      }
    },

    isConnected() {
      return Boolean(transport.isConnected?.());
    },

    relaysStatus() {
      return typeof transport.relaysStatus === "function" ? transport.relaysStatus() : [];
    },

    async request(req) {
      const cmd = req.command || req.method;
      const isSubCmd = cmd === "subscribe" || cmd === "unsubscribe";
      const canUseTransport = isSubCmd
        ? isLedgerOnlyStreamSubscription(req) && transportSupportsCommand(transport, cmd)
        : transportSupportsCommand(transport, cmd);

      if (canUseTransport) {
        const res = await transport.request(req);
        if (res && res.result && typeof res.result === "object") {
          annotateVerification(cmd, res.result);
          clampFeeResponses(cmd, res.result, maxFeeDrops);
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
        clampFeeResponses(cmd, res.result, maxFeeDrops);
      }
      return res;
    },

    async getLedgerIndex() {
      const res = await this.request({ command: "ledger", ledger_index: "validated" });
      if (res?.result?.error) {
        throw new Error(res.result.error_message || res.result.error);
      }
      return Number(res.result.ledger_index);
    },

    async getXrpBalance(address, opts = {}) {
      const req = { command: "account_info", account: address };
      if (opts?.ledger_index !== undefined) req.ledger_index = opts.ledger_index;
      if (opts?.ledger_hash !== undefined) req.ledger_hash = opts.ledger_hash;
      const res = await this.request(req);
      if (res?.result?.error) {
        throw new Error(res.result.error_message || res.result.error);
      }
      if (res?.result?._challenger_verified !== true) {
        throw new Error("Refusing unverified account_info response in getXrpBalance()");
      }
      const drops = BigInt(res.result.account_data.Balance || "0");
      const whole = drops / 1_000_000n;
      const frac = String(drops % 1_000_000n).padStart(6, "0").replace(/0+$/, "");
      return frac ? `${whole}.${frac}` : `${whole}`;
    },

    async getAccountLines(address, opts = {}) {
      const req = { command: "account_lines", account: address, ...opts };
      const res = await this.request(req);
      if (res?.result?.error) {
        throw new Error(res.result.error_message || res.result.error);
      }
      if (res?.result?._challenger_verified !== true) {
        throw new Error("Refusing unverified account_lines response");
      }
      return res.result.lines || [];
    },

    async getAccountObjects(address, opts = {}) {
      const req = { command: "account_objects", account: address, ...opts };
      const res = await this.request(req);
      if (res?.result?.error) {
        throw new Error(res.result.error_message || res.result.error);
      }
      if (res?.result?._challenger_verified !== true) {
        throw new Error("Refusing unverified account_objects response");
      }
      return res.result.account_objects || [];
    },

    async autofill(tx, signersCountOrOpts, maybeOpts, ...restArgs) {
      const { signersCount, opts } = parseAutofillArgs(signersCountOrOpts, maybeOpts);
      const effectiveMaxFeeDrops = resolveMaxFeeDrops(opts.maxFeeDrops, maxFeeDrops);
      const hadExplicitFee = tx != null && typeof tx === "object" && tx.Fee != null;
      const sponsorSignersCount =
        typeof maybeOpts === "number" ? maybeOpts : opts.sponsorSignersCount;
      let prepared;
      if (strict || !fallback || typeof fallback.autofill !== "function") {
        prepared = await strictAutofill(this, tx, signersCount);
      } else if (sponsorSignersCount !== undefined) {
        prepared = await fallback.autofill.call(
          this,
          tx,
          signersCount,
          sponsorSignersCount,
          ...restArgs
        );
      } else {
        prepared = await fallback.autofill.call(this, tx, signersCount);
      }
      validateAutofilledFee(hadExplicitFee, prepared, effectiveMaxFeeDrops);
      return prepared;
    },

    async prepareTransaction(tx, signersCountOrOpts, maybeOpts, ...restArgs) {
      const { signersCount, opts } = parseAutofillArgs(signersCountOrOpts, maybeOpts);
      const effectiveMaxFeeDrops = resolveMaxFeeDrops(opts.maxFeeDrops, maxFeeDrops);
      const hadExplicitFee = tx != null && typeof tx === "object" && tx.Fee != null;
      const sponsorSignersCount =
        typeof maybeOpts === "number" ? maybeOpts : opts.sponsorSignersCount;
      if (!strict && fallback && typeof fallback.prepareTransaction === "function") {
        const prepared =
          sponsorSignersCount !== undefined
            ? await fallback.prepareTransaction.call(
                this,
                tx,
                signersCount,
                sponsorSignersCount,
                ...restArgs
              )
            : await fallback.prepareTransaction.call(this, tx, signersCount);
        validateAutofilledFee(hadExplicitFee, prepared, effectiveMaxFeeDrops);
        return prepared;
      }
      return this.autofill(tx, signersCount, opts, ...restArgs);
    },

    async submit(txOrBlob, opts = {}) {
      if (typeof txOrBlob === "string") {
        return this.request({ command: "submit", tx_blob: txOrBlob });
      }
      if (txOrBlob && typeof txOrBlob === "object") {
        if (!opts?.wallet || typeof opts.wallet.sign !== "function") {
          throw new Error(
            "Submitting a transaction object requires opts.wallet with local .sign() (Challenger Light never transmits private keys)"
          );
        }
        const effectiveMaxFeeDrops = resolveMaxFeeDrops(opts.maxFeeDrops, maxFeeDrops);
        let prepared = { ...txOrBlob };
        if (!prepared.Account && (opts.wallet.classicAddress || opts.wallet.address)) {
          prepared.Account = opts.wallet.classicAddress || opts.wallet.address;
        }
        if (opts.autofill !== false) {
          prepared = await this.autofill(prepared, opts.signersCount, {
            maxFeeDrops: effectiveMaxFeeDrops,
          });
        }
        validateAutofilledFee(txOrBlob, prepared, effectiveMaxFeeDrops);
        const signed = opts.wallet.sign(prepared, opts.multisign);
        const txBlob = typeof signed === "string" ? signed : signed?.tx_blob;
        if (!txBlob || typeof txBlob !== "string") {
          throw new Error("opts.wallet.sign() did not return a signed tx_blob");
        }
        return this.request({ command: "submit", tx_blob: txBlob });
      }
      throw new Error("submit() requires a signed tx_blob hex string or transaction object");
    },

    async submitAndWait(txOrBlob, opts = {}) {
      const effectiveMaxFeeDrops = resolveMaxFeeDrops(opts?.maxFeeDrops, maxFeeDrops);
      let txInput = txOrBlob;
      let submitOpts = opts;
      if (txOrBlob && typeof txOrBlob === "object" && opts?.autofill !== false) {
        let prepared = { ...txOrBlob };
        if (!prepared.Account && (opts?.wallet?.classicAddress || opts?.wallet?.address)) {
          prepared.Account = opts.wallet.classicAddress || opts.wallet.address;
        }
        prepared = await this.autofill(prepared, opts?.signersCount, {
          maxFeeDrops: effectiveMaxFeeDrops,
        });
        validateAutofilledFee(txOrBlob, prepared, effectiveMaxFeeDrops);
        txInput = prepared;
        submitOpts = { ...opts, autofill: false };
      }
      if (!strict && fallback && typeof fallback.submitAndWait === "function") {
        const startLedger = await this.getLedgerIndex().catch(() => null);
        try {
          return await fallback.submitAndWait.call(this, txInput, submitOpts);
        } catch (err) {
          const msg = String(err?.message || "");
          if (!/LastLedgerSequence/i.test(msg)) {
            throw err;
          }
          // Under wrapXrplClient, never allow xrpl.js's LastLedgerSequence timeout to report
          // a definite failure unless verified account_info proves Sequence was not consumed
          // at a validated ledger > LastLedgerSequence.
          const lastLedger =
            txInput && typeof txInput === "object" ? Number(txInput.LastLedgerSequence) : NaN;
          const txSeq = txInput && typeof txInput === "object" ? Number(txInput.Sequence) : NaN;
          const isTicketTx =
            txInput &&
            typeof txInput === "object" &&
            txInput.TicketSequence != null &&
            Number(txInput.TicketSequence) > 0;
          const account = txInput && typeof txInput === "object" ? txInput.Account : null;
          if (
            !isTicketTx &&
            account &&
            Number.isInteger(lastLedger) &&
            lastLedger > 0 &&
            Number.isInteger(txSeq) &&
            txSeq > 0
          ) {
            try {
              const acctRes = await this.request({
                command: "account_info",
                account,
                ledger_index: "validated",
              });
              const acctVerified = acctRes?.result?._challenger_verified === true;
              const acctLedgerSeq = Number(acctRes?.result?.ledger_index);
              const currentSeq = Number(acctRes?.result?.account_data?.Sequence);
              if (
                acctVerified &&
                Number.isInteger(acctLedgerSeq) &&
                acctLedgerSeq > lastLedger &&
                Number.isInteger(currentSeq) &&
                currentSeq <= txSeq
              ) {
                throw err;
              }
            } catch (verifyErr) {
              if (verifyErr === err) {
                throw err;
              }
            }
          }
          const unknownErr = new Error(
            `OutcomeUnknown: Transaction was not confirmed before LastLedgerSequence${Number.isInteger(lastLedger) && lastLedger > 0 ? ` ${lastLedger}` : ""} (startLedger=${startLedger ?? "unknown"}); do not blindly retry with a new Sequence without verifying account state`
          );
          unknownErr.code = "OutcomeUnknown";
          unknownErr.cause = err;
          throw unknownErr;
        }
      }

      let txBlob;
      let txHash;
      if (typeof txInput === "string") {
        txBlob = txInput;
        txHash = submitOpts?.txHash || submitOpts?.hash;
      } else if (txInput && typeof txInput === "object") {
        if (!submitOpts?.wallet || typeof submitOpts.wallet.sign !== "function") {
          throw new Error(
            "submitAndWait() with a transaction object requires opts.wallet with local .sign()"
          );
        }
        const signed = submitOpts.wallet.sign(txInput, submitOpts.multisign);
        txBlob = typeof signed === "string" ? signed : signed?.tx_blob;
        txHash = typeof signed === "object" ? signed?.hash : undefined;
        if (!txBlob || typeof txBlob !== "string") {
          throw new Error("opts.wallet.sign() did not return a signed tx_blob");
        }
      } else {
        throw new Error("submitAndWait() requires a signed tx_blob hex string or transaction object");
      }

      const submitRes = await this.request({ command: "submit", tx_blob: txBlob });
      const hash =
        txHash ||
        submitRes?.result?.tx_json?.hash ||
        submitRes?.result?.tx_hash ||
        submitRes?.result?.hash;
      if (!hash) {
        return submitRes;
      }
      const txMetaObj =
        txInput && typeof txInput === "object"
          ? txInput
          : submitRes?.result?.tx_json && typeof submitRes.result.tx_json === "object"
            ? submitRes.result.tx_json
            : null;
      const lastLedger = Number(
        txMetaObj?.LastLedgerSequence ?? submitOpts?.lastLedgerSequence
      );
      const startLedger = await this.getLedgerIndex().catch(() => null);
      const pollIntervalMs =
        Number.isFinite(Number(submitOpts?.pollIntervalMs)) && Number(submitOpts?.pollIntervalMs) >= 0
          ? Number(submitOpts.pollIntervalMs)
          : 1000;
      const maxWaitMs =
        Number.isFinite(Number(submitOpts?.timeoutMs)) && Number(submitOpts?.timeoutMs) > 0
          ? Number(submitOpts.timeoutMs)
          : 20_000;
      const startedAt = Date.now();

      while (true) {
        let txRes = null;
        try {
          txRes = await this.request({ command: "tx", transaction: hash });
        } catch {
          txRes = null;
        }
        if (txRes?.result?.validated === true && txRes?.result?._challenger_verified === true) {
          return txRes;
        }
        if (Number.isInteger(lastLedger) && lastLedger > 0) {
          let currentLedger = null;
          try {
            currentLedger = await this.getLedgerIndex();
          } catch {
            currentLedger = null;
          }
          if (Number.isInteger(currentLedger) && currentLedger > lastLedger) {
            // Before declaring definite failure, check explicit ledgers in [startLedger..=lastLedger]
            // and/or verified account_info Sequence so a limited search window or withheld proof
            // can never mislead callers into double-paying.
            if (Number.isInteger(startLedger) && startLedger > 0 && lastLedger - startLedger <= 32) {
              for (let seq = startLedger; seq <= lastLedger; seq++) {
                try {
                  const explicitRes = await this.request({
                    command: "tx",
                    transaction: hash,
                    ledger_index: seq,
                  });
                  if (
                    explicitRes?.result?.validated === true &&
                    explicitRes?.result?._challenger_verified === true
                  ) {
                    return explicitRes;
                  }
                } catch {
                  // Ledger not cached or proof unavailable; fall through to Sequence check.
                }
              }
            }
            const txSeq = Number(txMetaObj?.Sequence);
            const isTicketTx =
              txMetaObj?.TicketSequence != null && Number(txMetaObj.TicketSequence) > 0;
            const account = txMetaObj?.Account;
            if (!isTicketTx && account && Number.isInteger(txSeq) && txSeq > 0) {
              try {
                const acctRes = await this.request({
                  command: "account_info",
                  account,
                  ledger_index: "validated",
                });
                const acctVerified = acctRes?.result?._challenger_verified === true;
                const acctLedgerSeq = Number(acctRes?.result?.ledger_index);
                const currentSeq = Number(acctRes?.result?.account_data?.Sequence);
                if (
                  acctVerified &&
                  Number.isInteger(acctLedgerSeq) &&
                  acctLedgerSeq > lastLedger &&
                  Number.isInteger(currentSeq) &&
                  currentSeq <= txSeq
                ) {
                  throw new Error(
                    `Transaction ${hash} was not validated before LastLedgerSequence ${lastLedger} (verified Sequence ${currentSeq} <= ${txSeq} at ledger ${acctLedgerSeq})`
                  );
                }
              } catch (err) {
                if (err?.message?.includes("was not validated before LastLedgerSequence")) {
                  throw err;
                }
              }
            }
            const unknownErr = new Error(
              `OutcomeUnknown: Transaction ${hash} was not confirmed in the searched window before LastLedgerSequence ${lastLedger}; do not blindly retry with a new Sequence without verifying account state`
            );
            unknownErr.code = "OutcomeUnknown";
            throw unknownErr;
          }
        } else if (Date.now() - startedAt >= maxWaitMs) {
          const unknownErr = new Error(
            `OutcomeUnknown: Transaction ${hash} was not verified within ${maxWaitMs}ms; do not blindly retry with a new Sequence without verifying account state`
          );
          unknownErr.code = "OutcomeUnknown";
          throw unknownErr;
        }
        await new Promise((r) => setTimeout(r, pollIntervalMs));
      }
    },
  };
}

/**
 * Drop-in wrapper around an existing `xrpl.js` `Client`.
 *
 * Returns a Proxy that transparently intercepts `request()`, `connect()`, `disconnect()`,
 * `getXrpBalance()`, `autofill()`, `prepareTransaction()`, `submit()`, `submitAndWait()`,
 * `feeCushion`, `maxFeeXRP`, and `xrpl.Client` RPC helpers so verified reads execute locally
 * through Challenger Light while EventEmitter/socket internals remain bound to the underlying
 * `xrpl.js` `Client`.
 */
export function wrapXrplClient(xrplClient, options = {}) {
  const strict = Boolean(options.strict);
  const verified = createVerifiedClient({
    ...options,
    fallbackClient: xrplClient,
  });

  return new Proxy(xrplClient, {
    get(target, prop, receiver) {
      if (prop === "feeCushion") return verified.feeCushion;
      if (prop === "maxFeeXRP") return verified.maxFeeXRP;
      if (prop === "connection" && strict) {
        throw new Error(
          "Direct access to client.connection is blocked in strict mode (use verified request() instead)"
        );
      }
      if (prop === "request") return verified.request.bind(verified);
      if (prop === "connect") return verified.connect.bind(verified);
      if (prop === "disconnect") return verified.disconnect.bind(verified);
      if (prop === "isConnected") return verified.isConnected.bind(verified);
      if (prop === "relaysStatus") return verified.relaysStatus.bind(verified);
      if (prop === "getLedgerIndex") return (...args) => verified.getLedgerIndex.apply(receiver, args);
      if (prop === "getXrpBalance") return (...args) => verified.getXrpBalance.apply(receiver, args);
      if (prop === "getAccountLines") return (...args) => verified.getAccountLines.apply(receiver, args);
      if (prop === "getAccountObjects") return (...args) => verified.getAccountObjects.apply(receiver, args);
      if (prop === "transportKind") return verified.transportKind.bind(verified);
      if (prop === "autofill") return (...args) => verified.autofill.apply(receiver, args);
      if (prop === "prepareTransaction") {
        return (...args) => verified.prepareTransaction.apply(receiver, args);
      }
      if (prop === "submit") return (...args) => verified.submit.apply(receiver, args);
      if (prop === "submitAndWait") return (...args) => verified.submitAndWait.apply(receiver, args);
      if (prop === "on" || prop === "off") {
        return (event, fn, ...rest) => {
          if (event === "ledgerClosed" && verified.transportKind() === "wallet-ws") {
            verified[prop](event, fn);
            return receiver;
          }
          if (strict) {
            verified[prop](event, fn);
            return receiver;
          }
          const targetMethod = Reflect.get(target, prop, target);
          if (typeof targetMethod === "function") {
            targetMethod.call(target, event, fn, ...rest);
          }
          return receiver;
        };
      }
      if (TARGET_BOUND_PROPS.has(prop)) {
        const val = Reflect.get(target, prop, target);
        return typeof val === "function" ? val.bind(target) : val;
      }
      const val = Reflect.get(target, prop, target);
      if (typeof val === "function") {
        return RECEIVER_BOUND_RPC_HELPERS.has(prop) ? val.bind(receiver) : val.bind(target);
      }
      return val;
    },
    set(target, prop, value) {
      if (prop === "feeCushion" || prop === "maxFeeXRP") {
        verified[prop] = value;
        return true;
      }
      return Reflect.set(target, prop, value, target);
    },
  });
}

/**
 * One-line embeddable factory for wallets & dApps.
 *
 * Probes a local `challenger-light --wallet-ws` node first (`ws://127.0.0.1:6006`,
 * 600ms timeout) when `autoLocal !== false` — even if `options.lightClient` is provided.
 * If running, connects directly with zero relays (and connects `fallbackClient` unless
 * `strict: true`); otherwise falls back seamlessly to `options.lightClient` (in-browser WASM)
 * or `options.localRpc`.
 */
export async function createEmbeddedClient(options = {}) {
  const walletWsUrl = options.walletWs || "ws://127.0.0.1:6006";
  if (options.autoLocal !== false) {
    const wsTransport = new LocalWalletWsTransport(walletWsUrl, {
      WebSocket: options.WebSocket,
      timeoutMs: options.timeoutMs,
      autoReconnect: options.autoReconnect,
      keepaliveMs: options.keepaliveMs,
      reconnectBaseMs: options.reconnectBaseMs,
      reconnectMaxMs: options.reconnectMaxMs,
    });
    try {
      await wsTransport.connect(options.probeTimeoutMs || 600);
      const client = createVerifiedClient({
        ...options,
        lightClient: wsTransport,
      });
      if (
        !options.strict &&
        options.fallbackClient &&
        typeof options.fallbackClient.connect === "function" &&
        !options.fallbackClient.isConnected?.()
      ) {
        await options.fallbackClient.connect();
      }
      return client;
    } catch {
      wsTransport.disconnect();
    }
  }
  const fallbackOptions =
    options.autoLocal !== false && (options.lightClient || options.localRpc)
      ? { ...options, walletWs: undefined }
      : options;
  const client = createVerifiedClient(fallbackOptions);
  await client.connect();
  return client;
}

/**
 * Default public bootstrap manifest URL. Pass `options.networkUrl` or `options.networkUrls`
 * to override or migrate seamlessly across domains.
 */
export const DEFAULT_NETWORK_URL = "https://challenger.lukejudges.com/network.json";

const DEFAULT_FALLBACK_RELAYS = [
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

/**
 * Fetches the public Challenger network manifest (`/network.json`) and races the top
 * candidate nodes directly from the user's device, returning them sorted fastest-first.
 *
 * Options:
 *   - `networkUrl`: primary manifest URL (default: `DEFAULT_NETWORK_URL`)
 *   - `networkUrls`: ordered fallback list of manifest URLs (ideal for domain migrations)
 *   - `maxRace`: number of top candidates to race in parallel (default: 3)
 *   - `probeTimeoutMs`: per-node readiness probe timeout in ms (default: 2500)
 *   - `tier`: optional filter (`"free"` | `"x402"`)
 *   - `fetch`: optional custom `fetch` implementation
 */
export async function discoverBestNodes(options = {}) {
  const fetchImpl = options.fetch || globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new Error("Global fetch is unavailable; pass options.fetch");
  }
  const urls = Array.isArray(options.networkUrls) && options.networkUrls.length > 0
    ? options.networkUrls
    : [options.networkUrl || DEFAULT_NETWORK_URL];
  const probeTimeoutMs = options.probeTimeoutMs || 2500;
  const maxRace = Math.max(1, Math.min(8, Number(options.maxRace) || 3));

  let manifest = null;
  for (const url of urls) {
    try {
      const sig =
        typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
          ? AbortSignal.timeout(5000)
          : undefined;
      const resp = await fetchImpl(url, { signal: sig });
      if (!resp.ok) continue;
      const data = await resp.json();
      if (data && Array.isArray(data.nodes) && data.nodes.length > 0) {
        manifest = data;
        break;
      }
    } catch {
      // Try next bootstrap URL
    }
  }

  let candidates = (manifest?.nodes || DEFAULT_FALLBACK_RELAYS).filter(
    (n) => n && typeof n.url === "string" && n.healthy !== false
  );
  if (options.tier) {
    candidates = candidates.filter((n) => n.tier === options.tier);
  }
  if (candidates.length === 0) {
    candidates = [...DEFAULT_FALLBACK_RELAYS];
  }

  const toRace = candidates.slice(0, maxRace);
  const rest = candidates.slice(maxRace).map((node) => ({
    ...node,
    reachable: null,
    rttMs: Infinity,
  }));

  const probed = await Promise.all(
    toRace.map(async (node) => {
      const readyUrl = node.ready_url || `${node.url.replace(/\/+$/, "")}/ready`;
      const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
      try {
        const sig =
          typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
            ? AbortSignal.timeout(probeTimeoutMs)
            : undefined;
        const resp = await fetchImpl(readyUrl, { signal: sig });
        const rttMs = Math.round(
          (typeof performance !== "undefined" ? performance.now() : Date.now()) - t0
        );
        return {
          ...node,
          reachable: resp.ok,
          rttMs: resp.ok ? rttMs : Infinity,
        };
      } catch {
        return {
          ...node,
          reachable: false,
          rttMs: Infinity,
        };
      }
    })
  );

  probed.sort((a, b) => {
    if (a.reachable !== b.reachable) return a.reachable ? -1 : 1;
    return a.rttMs - b.rttMs;
  });

  const ranked = [...probed, ...rest];
  return {
    manifestUrl: manifest ? urls[0] : null,
    network: manifest?.network || "mainnet",
    localWsDefault: manifest?.local_ws_default || "ws://127.0.0.1:6006",
    rankedNodes: ranked,
    bestNode: ranked[0] || null,
    relayUrls: ranked.filter((n) => n.kind === "relay").map((n) => n.url),
  };
}

/**
 * Zero-config auto-routing client for wallets, dApps, and AI agents.
 *
 * 1. Probes the user's local `challenger-light --wallet-ws` (`ws://127.0.0.1:6006`) first.
 * 2. Otherwise fetches `/network.json`, races the top healthy nodes on-device, and
 *    connects directly to the fastest node (passing sorted failover URLs to
 *    `options.relayFactory(relayUrls)` for browser WASM or connecting via WebSocket).
 */
export async function createAutoClient(options = {}) {
  const walletWsUrl = options.walletWs || "ws://127.0.0.1:6006";
  if (options.autoLocal !== false) {
    const wsTransport = new LocalWalletWsTransport(walletWsUrl, {
      WebSocket: options.WebSocket,
      timeoutMs: options.timeoutMs,
      autoReconnect: options.autoReconnect,
      keepaliveMs: options.keepaliveMs,
      reconnectBaseMs: options.reconnectBaseMs,
      reconnectMaxMs: options.reconnectMaxMs,
    });
    try {
      await wsTransport.connect(options.localProbeTimeoutMs || 500);
      const client = createVerifiedClient({
        ...options,
        lightClient: wsTransport,
      });
      if (
        !options.strict &&
        options.fallbackClient &&
        typeof options.fallbackClient.connect === "function" &&
        !options.fallbackClient.isConnected?.()
      ) {
        await options.fallbackClient.connect();
      }
      client.selectedNode = () => ({
        id: "local-wallet-ws",
        url: walletWsUrl,
        kind: "wallet-ws",
        region: "local",
        tier: "local",
        rttMs: 0,
      });
      client.rankedNodes = () => [client.selectedNode()];
      return client;
    } catch {
      wsTransport.disconnect();
    }
  }

  const discovery = await discoverBestNodes(options);
  let lightTransport = options.lightClient || null;

  if (!lightTransport && typeof options.relayFactory === "function" && discovery.relayUrls.length > 0) {
    lightTransport = await options.relayFactory(discovery.relayUrls, discovery);
  } else if (!lightTransport && discovery.bestNode?.kind === "wallet-ws" && discovery.bestNode.ws_url) {
    lightTransport = new LocalWalletWsTransport(discovery.bestNode.ws_url, {
      WebSocket: options.WebSocket,
      timeoutMs: options.timeoutMs,
    });
  }

  const client = createVerifiedClient({
    ...options,
    walletWs: undefined,
    lightClient: lightTransport || undefined,
  });
  await client.connect();
  client.selectedNode = () => discovery.bestNode;
  client.rankedNodes = () => discovery.rankedNodes;
  return client;
}
