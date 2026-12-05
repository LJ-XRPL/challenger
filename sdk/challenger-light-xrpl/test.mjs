import assert from "node:assert/strict";
import {
  CORE_VERIFIED_COMMANDS,
  WALLET_WS_VERIFIED_COMMANDS,
  VERIFIED_COMMANDS,
  LocalWalletWsTransport,
  LocalLightRpcTransport,
  createVerifiedClient,
  createEmbeddedClient,
  wrapXrplClient,
} from "./index.js";

// ============================================================================
// Mock helpers
// ============================================================================

const mockFetch = async (url, init) => {
  if (String(url).endsWith("/health")) {
    return {
      ok: true,
      status: 200,
      json: async () => ({ status: "ok", trust_model: "zero-trust-local", peers: 4 }),
    };
  }
  const body = JSON.parse(init.body);
  if (body.method === "account_info") {
    return {
      ok: true,
      status: 200,
      json: async () => ({
        result: {
          status: "success",
          validated: true,
          ledger_index: 95000010,
          account_data: { Account: body.params[0].account, Balance: "56786636999", Sequence: 42 },
          challenger_proof: { verified_locally: true, quorum_validated: true, shamap_depth: 8 },
        },
      }),
    };
  }
  if (body.method === "fee") {
    return {
      ok: true,
      status: 200,
      json: async () => ({
        result: {
          status: "success",
          drops: {
            base_fee: "10",
            minimum_fee: "10",
            median_fee: "99999999",
            open_ledger_fee: "88888888",
          },
          challenger_proof: { verified_locally: true },
        },
      }),
    };
  }
  if (body.method === "server_state") {
    return {
      ok: true,
      status: 200,
      json: async () => ({
        result: {
          status: "success",
          state: {
            validated_ledger: { base_fee: 5_000_000, reserve_inc: 200_000 },
            load_base: 256,
            load_factor: 25600,
          },
        },
      }),
    };
  }
  if (body.method === "submit") {
    return {
      ok: true,
      status: 200,
      json: async () => ({
        result: {
          status: "success",
          accepted: true,
          peers_sent: 4,
          tx_blob: body.params[0].tx_blob,
          tx_hash: "ABCDEF1234567890",
        },
      }),
    };
  }
  if (body.method === "tx") {
    return {
      ok: true,
      status: 200,
      json: async () => ({
        result: {
          status: "success",
          validated: true,
          hash: body.params[0].transaction,
          meta: { TransactionResult: "tesSUCCESS" },
          challenger_proof: { verified_locally: true, quorum_validated: true, shamap_depth: 6 },
        },
      }),
    };
  }
  if (body.method === "ledger") {
    return {
      ok: true,
      status: 200,
      json: async () => ({
        result: {
          status: "success",
          validated: true,
          ledger_index: 95000010,
          challenger_proof: { verified_locally: true, quorum_validated: true },
        },
      }),
    };
  }
  throw new Error(`Unexpected mock method: ${body.method}`);
};

function makeMockWebSocketClass(opts = {}) {
  const instances = [];
  class MockWebSocket {
    constructor(url) {
      this.url = url;
      this.readyState = 0; // CONNECTING
      this.sent = [];
      this._listeners = new Map();
      instances.push(this);

      if (opts.failImmediate) {
        queueMicrotask(() => {
          this.readyState = 3;
          this._dispatch("error", {});
          this._dispatch("close", {});
        });
      } else if (opts.closeBeforeOpen) {
        queueMicrotask(() => {
          this.readyState = 3;
          this._dispatch("close", {});
        });
      } else {
        setTimeout(() => {
          if (this.readyState === 3) return;
          this.readyState = 1; // OPEN
          this._dispatch("open", {});
        }, opts.openDelayMs ?? 15);
      }
    }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, new Set());
      this._listeners.get(type).add(fn);
    }
    _dispatch(type, ev) {
      for (const fn of this._listeners.get(type) || []) fn(ev);
    }
    send(data) {
      if (opts.throwOnSend) {
        throw new Error("Socket send failure");
      }
      const msg = JSON.parse(data);
      this.sent.push(msg);
      if (opts.onSend) {
        opts.onSend(this, msg);
        return;
      }
      queueMicrotask(() => {
        if (this.readyState !== 1) return;
        if (msg.command === "ping") {
          this._dispatch("message", { data: JSON.stringify({ id: msg.id, status: "success", result: {} }) });
        } else if (msg.command === "subscribe" || msg.command === "unsubscribe") {
          this._dispatch("message", { data: JSON.stringify({ id: msg.id, status: "success", result: {} }) });
        } else if (msg.command === "account_info") {
          this._dispatch("message", {
            data: JSON.stringify({
              id: msg.id,
              status: "success",
              result: {
                validated: true,
                account_data: { Account: msg.account, Balance: "10000000" },
                challenger_proof: { verified_locally: true, quorum_validated: true },
              },
            }),
          });
        } else if (msg.command === "account_lines") {
          this._dispatch("message", {
            data: JSON.stringify({
              id: msg.id,
              status: "success",
              result: {
                validated: true,
                lines: [{ currency: "USD", balance: "50" }],
                challenger_proof: { verified_locally: true, quorum_validated: true },
              },
            }),
          });
        } else {
          this._dispatch("message", { data: JSON.stringify({ id: msg.id, status: "success", result: {} }) });
        }
      });
    }
    close() {
      if (this.readyState === 3) return;
      this.readyState = 3;
      this._dispatch("close", {});
    }
  }
  return { MockWebSocket, instances };
}

// ============================================================================
// 1. Basic wrapXrplClient & LocalLightRpcTransport routing + fee clamping
// ============================================================================
{
  let fallbackCalls = 0;
  const mockXrplClient = {
    connected: false,
    feeCushion: 1.5,
    maxFeeXRP: "5",
    connection: { wsUrl: "wss://mock" },
    async connect() {
      this.connected = true;
    },
    async disconnect() {
      this.connected = false;
    },
    isConnected() {
      return this.connected;
    },
    async request(req) {
      fallbackCalls += 1;
      return { result: { status: "success", command: req.command, offers: [] } };
    },
  };

  const wrapped = wrapXrplClient(mockXrplClient, {
    localRpc: "http://127.0.0.1:5005",
    fetch: mockFetch,
    maxFeeDrops: 2_000_000n,
    feeCushion: 1.3,
    maxFeeXRP: "2",
  });
  await wrapped.connect();
  assert.equal(mockXrplClient.connected, true);
  // Intercepted feeCushion and maxFeeXRP
  assert.equal(wrapped.feeCushion, 1.3);
  assert.equal(wrapped.maxFeeXRP, "2");
  assert.equal(wrapped.connection.wsUrl, "wss://mock");

  const acct = await wrapped.request({
    command: "account_info",
    account: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
  });
  assert.equal(acct.result._challenger_verified, true);
  assert.equal(acct.result.challenger_proof.verified_locally, true);
  assert.equal(fallbackCalls, 0);

  // Verified fee & server_state are also clamped against maxFeeDrops
  const feeRes = await wrapped.request({ command: "fee" });
  assert.equal(feeRes.result._challenger_verified, true);
  assert.equal(feeRes.result._challenger_fee_clamped, true);
  assert.equal(feeRes.result.drops.median_fee, "2000000");
  assert.equal(feeRes.result.drops.open_ledger_fee, "2000000");

  const stateRes = await wrapped.request({ command: "server_state" });
  assert.equal(stateRes.result._challenger_fee_clamped, true);
  assert.equal(stateRes.result.state.validated_ledger.base_fee, 2_000_000);

  const bal = await wrapped.getXrpBalance("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh");
  assert.equal(bal, "56786.636999");

  const sub = await wrapped.submit("1200002280000000");
  assert.equal(sub.result._challenger_verified, false);
  assert.equal(sub.result.peers_sent, 4);

  const book = await wrapped.request({ command: "book_offers" });
  assert.equal(book.result._challenger_verified, false);
  assert.equal(fallbackCalls, 1);

  // LocalLightRpcTransport does NOT support subscribe -> falls back to fallbackClient
  const subLedger = await wrapped.request({ command: "subscribe", streams: ["ledger"] });
  assert.equal(subLedger.result._challenger_verified, false);
  assert.equal(fallbackCalls, 2);

  await wrapped.disconnect();
}

// ============================================================================
// 2. Capability-aware routing: Browser WASM lightClient fallback
// ============================================================================
{
  const wasmCalls = [];
  const wasmListeners = new Map();
  const mockWasmClient = {
    connected: false,
    async connect() {
      this.connected = true;
    },
    disconnect() {
      this.connected = false;
    },
    isConnected() {
      return this.connected;
    },
    // Note: intentionally NO supportsCommand() and NO off() (matches ChallengerLightClient)
    on(event, fn) {
      if (!wasmListeners.has(event)) wasmListeners.set(event, new Set());
      wasmListeners.get(event).add(fn);
      return () => wasmListeners.get(event).delete(fn);
    },
    emit(event, payload) {
      for (const fn of wasmListeners.get(event) || []) fn(payload);
    },
    async request(req) {
      wasmCalls.push(req.command);
      if (req.command === "account_info") {
        return {
          result: {
            status: "success",
            validated: true,
            account_data: { Account: req.account, Balance: "12345000" },
            challenger_proof: { verified_locally: true, quorum_validated: true },
          },
        };
      }
      throw new Error(`WASM does not implement ${req.command}`);
    },
  };

  const fallbackCalls = [];
  const mockFallback = {
    connected: false,
    async connect() {
      this.connected = true;
    },
    async disconnect() {
      this.connected = false;
    },
    isConnected() {
      return this.connected;
    },
    async request(req) {
      fallbackCalls.push(req.command);
      if (req.command === "account_lines") {
        return { result: { status: "success", lines: [{ currency: "EUR", balance: "10" }] } };
      }
      if (req.command === "fee") {
        return {
          result: {
            status: "success",
            drops: { base_fee: "10", open_ledger_fee: "99999999" },
          },
        };
      }
      return { result: { status: "success" } };
    },
  };

  const wasmVerified = createVerifiedClient({
    lightClient: mockWasmClient,
    fallbackClient: mockFallback,
    maxFeeDrops: 1_000_000n,
  });
  await wasmVerified.connect();
  assert.equal(wasmVerified.transportKind(), "wasm");

  // Core command routes to WASM
  const ai = await wasmVerified.request({ command: "account_info", account: "rTest" });
  assert.equal(ai.result._challenger_verified, true);
  assert.deepEqual(wasmCalls, ["account_info"]);

  // account_lines is NOT in CORE_VERIFIED_COMMANDS -> falls back to fallbackClient
  const al = await wasmVerified.request({ command: "account_lines", account: "rTest" });
  assert.equal(al.result._challenger_verified, false);
  assert.equal(al.result.lines[0].currency, "EUR");
  assert.deepEqual(fallbackCalls, ["account_lines"]);

  // fee is NOT in CORE_VERIFIED_COMMANDS -> falls back to fallbackClient AND is clamped
  const f = await wasmVerified.request({ command: "fee" });
  assert.equal(f.result._challenger_verified, false);
  assert.equal(f.result._challenger_fee_clamped, true);
  assert.equal(f.result.drops.open_ledger_fee, "1000000");

  // off() works when wrapping ChallengerLightClient (tracks unsubscribe fn from on())
  let received = 0;
  const handler = () => {
    received += 1;
  };
  wasmVerified.on("header", handler);
  mockWasmClient.emit("header", { seq: 1 });
  assert.equal(received, 1);
  wasmVerified.off("header", handler);
  mockWasmClient.emit("header", { seq: 2 });
  assert.equal(received, 1);
}

// ============================================================================
// 3. strict: true blocks fallback.connect(), fallback.submitAndWait(), client.connection
//    and supports pre-signed hex tx_blob in standalone submitAndWait()
// ============================================================================
{
  let fallbackConnectCalls = 0;
  let fallbackSubmitAndWaitCalls = 0;
  const mockFallback = {
    connection: { url: "wss://untrusted" },
    async connect() {
      fallbackConnectCalls += 1;
    },
    async disconnect() {},
    isConnected() {
      return false;
    },
    async request() {
      throw new Error("Fallback request must never be called in strict mode");
    },
    async submitAndWait() {
      fallbackSubmitAndWaitCalls += 1;
      return { result: { status: "success", validated: true } };
    },
  };

  const strictWrapped = wrapXrplClient(mockFallback, {
    localRpc: "http://127.0.0.1:5005",
    strict: true,
    fetch: mockFetch,
  });

  await strictWrapped.connect();
  assert.equal(fallbackConnectCalls, 0, "strict mode must not connect fallbackClient");
  assert.throws(() => strictWrapped.connection, /blocked in strict mode/);
  await assert.rejects(() => strictWrapped.request({ command: "book_offers" }), /strict mode/);

  // Standalone submitAndWait with pre-signed hex tx_blob string in strict mode
  const res = await strictWrapped.submitAndWait("1200002280000000", { pollIntervalMs: 5 });
  assert.equal(fallbackSubmitAndWaitCalls, 0, "strict mode must never call fallback.submitAndWait");
  assert.equal(res.result.validated, true);
  assert.equal(res.result._challenger_verified, true);
  assert.equal(res.result._challenger_tx_succeeded, true);
  assert.equal(res.result.hash, "ABCDEF1234567890");

  // Standalone submitAndWait handles getLedgerIndex() errors safely and checks _challenger_verified
  let txPollCount = 0;
  let ledgerPollCount = 0;
  const flakyFetch = async (url, init) => {
    if (String(url).endsWith("/health")) return mockFetch(url, init);
    const body = JSON.parse(init.body);
    if (body.method === "submit") return mockFetch(url, init);
    if (body.method === "ledger") {
      ledgerPollCount += 1;
      if (ledgerPollCount <= 2) throw new Error("transient ledger error");
      return mockFetch(url, init);
    }
    if (body.method === "tx") {
      txPollCount += 1;
      if (txPollCount === 1) {
        // Unverified validated response must NOT be accepted!
        return {
          ok: true,
          status: 200,
          json: async () => ({
            result: { status: "success", validated: true, hash: "ABCDEF1234567890" },
          }),
        };
      }
      return mockFetch(url, init);
    }
    return mockFetch(url, init);
  };

  const flakyStrict = createVerifiedClient({
    localRpc: "http://127.0.0.1:5005",
    strict: true,
    fetch: flakyFetch,
  });
  await flakyStrict.connect();
  const txRes = await flakyStrict.submitAndWait("1200002280000000", {
    lastLedgerSequence: 95000020,
    pollIntervalMs: 5,
  });
  assert.equal(txPollCount, 2, "must ignore unverified tx response and retry");
  assert.equal(txRes.result._challenger_verified, true);
}

// ============================================================================
// 4. LocalWalletWsTransport: singleflight connect, subscribe routing, ledgerClosed,
//    send error cleanup, close-before-open, autoReconnect + ledger re-subscription
// ============================================================================
{
  const { MockWebSocket, instances } = makeMockWebSocketClass({ openDelayMs: 25 });
  const wsTransport = new LocalWalletWsTransport("ws://127.0.0.1:6006", {
    WebSocket: MockWebSocket,
    autoReconnect: true,
    reconnectBaseMs: 20,
    reconnectMaxMs: 80,
    keepaliveMs: 0,
  });

  // Singleflight: 3 concurrent requests while disconnected open only 1 socket
  const [r1, r2, r3] = await Promise.all([
    wsTransport.request({ command: "account_info", account: "rA" }),
    wsTransport.request({ command: "account_info", account: "rB" }),
    wsTransport.request({ command: "account_lines", account: "rC" }),
  ]);
  assert.equal(instances.length, 1, "concurrent requests must share singleflight connect()");
  assert.equal(r1.result.account_data.Account, "rA");
  assert.equal(r2.result.account_data.Account, "rB");
  assert.equal(r3.result.lines[0].currency, "USD");

  // Subscribe routing & ledgerClosed event forwarding through wrapXrplClient
  let fallbackSubCalls = 0;
  const mockXrpl = {
    async connect() {},
    async disconnect() {},
    isConnected() {
      return true;
    },
    on() {},
    off() {},
    async request(req) {
      fallbackSubCalls += 1;
      return { result: { status: "success", fromFallback: true, command: req.command } };
    },
  };

  const wrappedWs = wrapXrplClient(mockXrpl, { lightClient: wsTransport });
  const ledgerEvents = [];
  const onLedger = (ev) => ledgerEvents.push(ev.ledger_index);
  wrappedWs.on("ledgerClosed", onLedger);

  // streams: ["ledger"] routes to wsTransport
  await wrappedWs.request({ command: "subscribe", streams: ["ledger"] });
  assert.equal(fallbackSubCalls, 0);

  // accounts / mixed streams route to fallbackClient
  const acctSub = await wrappedWs.request({
    command: "subscribe",
    streams: ["ledger"],
    accounts: ["rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"],
  });
  assert.equal(acctSub.result.fromFallback, true);
  assert.equal(fallbackSubCalls, 1);

  // Deliver ledgerClosed event from wsTransport
  instances[0]._dispatch("message", {
    data: JSON.stringify({ type: "ledgerClosed", ledger_index: 99000001 }),
  });
  assert.deepEqual(ledgerEvents, [99000001]);

  // Simulate unexpected drop -> autoReconnect opens a 2nd socket and re-subscribes to ledger
  instances[0].close();
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(instances.length, 2, "autoReconnect should open a new WebSocket");
  assert.equal(
    instances[1].sent.some((m) => m.command === "subscribe" && m.streams?.[0] === "ledger"),
    true,
    "autoReconnect must re-subscribe to ledger stream"
  );

  // off("ledgerClosed") unsubscribes cleanly
  wrappedWs.off("ledgerClosed", onLedger);
  instances[1]._dispatch("message", {
    data: JSON.stringify({ type: "ledgerClosed", ledger_index: 99000002 }),
  });
  assert.deepEqual(ledgerEvents, [99000001]);

  wsTransport.disconnect();
}

// Close-before-open rejects immediately & send() throw cleans up _pending
{
  const { MockWebSocket: CloseWs } = makeMockWebSocketClass({ closeBeforeOpen: true });
  const t1 = new LocalWalletWsTransport("ws://127.0.0.1:6006", {
    WebSocket: CloseWs,
    autoReconnect: false,
    keepaliveMs: 0,
  });
  await assert.rejects(() => t1.connect(500), /closed before open/);

  const { MockWebSocket: ThrowWs } = makeMockWebSocketClass({ openDelayMs: 5, throwOnSend: true });
  const t2 = new LocalWalletWsTransport("ws://127.0.0.1:6006", {
    WebSocket: ThrowWs,
    autoReconnect: false,
    keepaliveMs: 0,
  });
  await t2.connect(500);
  await assert.rejects(() => t2.request({ command: "ping" }), /Socket send failure/);
  assert.equal(t2._pending.size, 0, "_pending must be cleaned up when send() throws");
  t2.disconnect();
}

// ============================================================================
// 5. createEmbeddedClient(): always probes local walletWs even with lightClient,
//    connects fallbackClient when !strict, falls back cleanly on probe failure
// ============================================================================
{
  // Case A: Local probe succeeds even though options.lightClient is provided
  const { MockWebSocket: LiveWs } = makeMockWebSocketClass({ openDelayMs: 5 });
  let wasmConnectCalled = false;
  let fallbackConnected = false;
  const embeddedLocal = await createEmbeddedClient({
    autoLocal: true,
    probeTimeoutMs: 200,
    WebSocket: LiveWs,
    keepaliveMs: 0,
    lightClient: {
      async connect() {
        wasmConnectCalled = true;
      },
      disconnect() {},
      isConnected() {
        return false;
      },
      async request() {
        return { result: {} };
      },
    },
    fallbackClient: {
      async connect() {
        fallbackConnected = true;
      },
      async disconnect() {},
      isConnected() {
        return fallbackConnected;
      },
      async request() {
        return { result: { status: "success" } };
      },
    },
  });
  assert.equal(embeddedLocal.transportKind(), "wallet-ws");
  assert.equal(wasmConnectCalled, false, "should use local wallet-ws when probe succeeds");
  assert.equal(fallbackConnected, true, "should connect fallbackClient when !strict");
  await embeddedLocal.disconnect();

  // Case B: Local probe fails -> falls back cleanly to options.lightClient (WASM)
  const { MockWebSocket: DeadWs } = makeMockWebSocketClass({ failImmediate: true });
  let wasmConnected = false;
  const embeddedWasm = await createEmbeddedClient({
    autoLocal: true,
    probeTimeoutMs: 200,
    WebSocket: DeadWs,
    lightClient: {
      async connect() {
        wasmConnected = true;
      },
      disconnect() {},
      isConnected() {
        return wasmConnected;
      },
      async request() {
        return { result: { status: "success" } };
      },
    },
  });
  assert.equal(embeddedWasm.transportKind(), "wasm");
  assert.equal(wasmConnected, true);

  // Case C: Local probe fails with walletWs + localRpc -> falls back cleanly to localRpc
  const embeddedRpc = await createEmbeddedClient({
    autoLocal: true,
    probeTimeoutMs: 200,
    walletWs: "ws://127.0.0.1:6006",
    localRpc: "http://127.0.0.1:5005",
    WebSocket: DeadWs,
    fetch: mockFetch,
  });
  assert.equal(embeddedRpc.transportKind(), "local-rpc");
  assert.equal(embeddedRpc.isConnected(), true);
}

// ============================================================================
// 6. Exported command sets & supportsCommand checks
// ============================================================================
assert.equal(CORE_VERIFIED_COMMANDS.size, 6);
assert.equal(WALLET_WS_VERIFIED_COMMANDS.size, 13);
assert.equal(CORE_VERIFIED_COMMANDS.has("account_info"), true);
assert.equal(CORE_VERIFIED_COMMANDS.has("account_lines"), false);
assert.equal(WALLET_WS_VERIFIED_COMMANDS.has("account_lines"), true);
assert.equal(WALLET_WS_VERIFIED_COMMANDS.has("fee"), true);
assert.equal(VERIFIED_COMMANDS.has("tx"), true);
assert.equal(VERIFIED_COMMANDS.has("submit"), true);
assert.equal(VERIFIED_COMMANDS.has("account_lines"), true);
assert.equal(VERIFIED_COMMANDS.has("account_objects"), true);
assert.equal(VERIFIED_COMMANDS.has("fee"), true);

const rpcCheck = new LocalLightRpcTransport();
assert.equal(rpcCheck.supportsCommand("account_lines"), true);
assert.equal(rpcCheck.supportsCommand("subscribe"), false);

const wsCheck = new LocalWalletWsTransport();
assert.equal(wsCheck.supportsCommand("account_lines"), true);
assert.equal(wsCheck.supportsCommand("subscribe"), true);

console.log("challenger-light-xrpl: all tests passed ✓");
