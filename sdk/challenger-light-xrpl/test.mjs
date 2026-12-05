import assert from "node:assert/strict";
import { createVerifiedClient, wrapXrplClient, VERIFIED_COMMANDS } from "./index.js";

// Mock local challenger-light HTTP server via custom fetch
const mockFetch = async (url, init) => {
  if (String(url).endsWith("/health")) {
    return { ok: true, status: 200, json: async () => ({ status: "ok", trust_model: "zero-trust-local", peers: 4 }) };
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
          account_data: { Account: body.params[0].account, Balance: "56786636999" },
          challenger_proof: { verified_locally: true, quorum_validated: true, shamap_depth: 8 },
        },
      }),
    };
  }
  if (body.method === "submit") {
    return {
      ok: true,
      status: 200,
      json: async () => ({
        result: { status: "success", accepted: true, peers_sent: 4, tx_blob: body.params[0].tx_blob },
      }),
    };
  }
  throw new Error(`Unexpected mock method: ${body.method}`);
};

// Mock xrpl.js Client for fallback convenience methods
let fallbackCalls = 0;
const mockXrplClient = {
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
    fallbackCalls += 1;
    return { result: { status: "success", command: req.command, offers: [] } };
  },
};

// 1. wrapXrplClient routes verified methods to Challenger Light & unverified to fallback
const wrapped = wrapXrplClient(mockXrplClient, {
  localRpc: "http://127.0.0.1:5005",
  fetch: mockFetch,
});
await wrapped.connect();
assert.equal(mockXrplClient.connected, true);

const acct = await wrapped.request({
  command: "account_info",
  account: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
});
assert.equal(acct.result._challenger_verified, true);
assert.equal(acct.result.challenger_proof.verified_locally, true);
assert.equal(fallbackCalls, 0);

const bal = await wrapped.getXrpBalance("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh");
assert.equal(bal, "56786.636999");

const sub = await wrapped.submit("1200002280000000");
assert.equal(sub.result._challenger_verified, false);
assert.equal(sub.result.peers_sent, 4);

const book = await wrapped.request({ command: "book_offers" });
assert.equal(book.result._challenger_verified, false);
assert.equal(fallbackCalls, 1);

// 2. Strict mode rejects unverified methods
const strictClient = createVerifiedClient({
  localRpc: "http://127.0.0.1:5005",
  fallbackClient: mockXrplClient,
  strict: true,
  fetch: mockFetch,
});
await strictClient.connect();
await assert.rejects(() => strictClient.request({ command: "book_offers" }), /strict mode/);

assert.equal(VERIFIED_COMMANDS.has("tx"), true);
assert.equal(VERIFIED_COMMANDS.has("submit"), true);
assert.equal(VERIFIED_COMMANDS.has("account_lines"), true);
assert.equal(VERIFIED_COMMANDS.has("account_objects"), true);
assert.equal(VERIFIED_COMMANDS.has("fee"), true);

await wrapped.disconnect();
console.log("challenger-light-xrpl: all tests passed ✓");
