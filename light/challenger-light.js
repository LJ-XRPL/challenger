/**
 * Challenger Light JS/WASM Trustless Multi-Relay RPC Provider.
 *
 * Drop-in browser client that implements `xrpl.js`-style `request({ command, ... })`
 * while verifying every UNL publisher signature, validator VAL\0 signature, 80% quorum,
 * LWR\0 ledger header, and 16-way SHAMap Merkle proof locally inside the browser's WASM
 * Web Worker. Zero trust in any relay.
 *
 * Supports multi-relay failover (proof queries fail over automatically across relays)
 * and anti-censorship broadcast fan-out (`submit` sends to all connected relays in parallel).
 *
 * Usage:
 *   import { ChallengerLightClient } from "./challenger-light.js";
 *   const client = new ChallengerLightClient({
 *     network: "mainnet",
 *     relays: ["https://relay-1.example.com", "https://relay-2.example.com"],
 *   });
 *   await client.connect();
 *   const res = await client.request({ command: "account_info", account: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh" });
 */

const PROOF_TIMEOUT_MS = 3500;
const WORKER_TIMEOUT_MS = 8000;
const SUBMIT_TIMEOUT_MS = 6000;
const UNL_TIMEOUT_MS = 5000;
const HELLO_TIMEOUT_MS = 5000;
const UNL_MAX_BYTES = 256 * 1024;
const UNL_REFRESH_MS = 30 * 60 * 1000;
const MAX_HEADERS = 256;
const MAX_PROOF_NODES = 64;
const MAX_PROOF_NODE_HEX = 131072;

export const MAX_RELAYS = 5;
export const RIPPLE_EPOCH_OFFSET = 946684800;
export const DEFAULT_MAX_LEDGER_AGE_SEC = 180;

export const MAINNET_PUBLISHER_KEY =
  "ED2677ABFFD1B33AC6FBC3062B71F1E8397C1505E1C42C64D11AD1B28FF73F4734";
export const TESTNET_PUBLISHER_KEY =
  "ED264807102805220DA0F312E71FC2C69E1552C9C5790F6C25E3729DEB573D5860";
export const DEVNET_PUBLISHER_KEY =
  "EDBB54B0D9AEE071BB37784AF5A9E7CC49AC7A0EFCE868C54532BCB966B9CFC13B";

const PINNED_PUBLISHER_KEYS = {
  mainnet: MAINNET_PUBLISHER_KEY,
  testnet: TESTNET_PUBLISHER_KEY,
  devnet: DEVNET_PUBLISHER_KEY,
};

export class ChallengerLightClient {
  constructor(options = {}) {
    const rawRelays =
      Array.isArray(options.relays) && options.relays.length > 0
        ? options.relays
        : options.relay
          ? [options.relay]
          : [typeof location !== "undefined" ? location.origin : "http://127.0.0.1:8080"];
    this.relays = rawRelays
      .slice(0, MAX_RELAYS)
      .map((r) => (r && typeof r === "object" && r.httpBase && r.wsBase ? r : normalizeRelay(r)));
    if (!this.relays.length) {
      throw new Error("At least one valid relay URL is required");
    }

    this.workerUrl = options.workerUrl || new URL("./worker.js", import.meta.url);
    this.configuredNetwork = String(options.network || "mainnet").trim().toLowerCase();
    this.pinnedPublisherKey = options.publisherKey
      ? String(options.publisherKey).trim().toUpperCase()
      : null;

    // Lock activeNetwork and expectedPublisherKey upfront before any relay connection.
    this.activeNetwork = this.configuredNetwork;
    this.expectedPublisherKey =
      this.pinnedPublisherKey || PINNED_PUBLISHER_KEYS[this.configuredNetwork] || null;
    if (!this.expectedPublisherKey) {
      throw new Error(
        `Unknown network '${this.configuredNetwork}' without explicit options.publisherKey`
      );
    }

    this.maxLedgerAgeSec =
      options.maxLedgerAgeSec !== undefined &&
      Number.isFinite(Number(options.maxLedgerAgeSec)) &&
      Number(options.maxLedgerAgeSec) > 0
        ? Number(options.maxLedgerAgeSec)
        : DEFAULT_MAX_LEDGER_AGE_SEC;

    this.compactMode = Boolean(options.compact);
    this.worker = null;
    this.connections = [];
    this.network = this.activeNetwork;
    this.unl = null;
    this.latestQuorumHash = null;
    this.latestQuorumSeq = 0;
    this.headers = new Map();
    this.verifiedSigs = 0;
    this.verifiedProposals = 0;
    this.latestProposalRound = null;
    this.pending = new Map();
    this._workerCalls = new Map();
    this.pendingSubmits = new Map();
    this._closed = false;
    this._initialized = false;
    this._unlRefreshTimer = 0;
    this._seqCounter = 0;
    this._listeners = new Map();
    this._resetReadyPromise();
  }

  /** Subscribe to client events (`relay_status`, `hello`, `peers`, `clients`, `verifier_ready`, `unl`, `unl_error`, `validation`, `proposal`, `header`, `relay_error`, `worker_error`). */
  on(event, fn) {
    let set = this._listeners.get(event);
    if (!set) {
      set = new Set();
      this._listeners.set(event, set);
    }
    set.add(fn);
    return () => set.delete(fn);
  }

  _emit(event, payload) {
    const set = this._listeners.get(event);
    if (!set) return;
    for (const fn of set) {
      try {
        fn(payload);
      } catch (err) {
        console.error(`[challenger-light] listener error (${event}):`, err);
      }
    }
  }

  _nextId(prefix) {
    this._seqCounter = (this._seqCounter + 1) >>> 0;
    return `${prefix}-${Date.now()}-${this._seqCounter.toString(16)}`;
  }

  _randomId(prefix) {
    if (globalThis.crypto?.getRandomValues) {
      const bytes = new Uint8Array(16);
      globalThis.crypto.getRandomValues(bytes);
      const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
      return `${prefix}-${hex}`;
    }
    return this._nextId(prefix);
  }

  _resetReadyPromise() {
    this._readyResolve = null;
    this._readyReject = null;
    this._readyPromise = new Promise((resolve, reject) => {
      this._readyResolve = resolve;
      this._readyReject = reject;
    });
  }

  _failReady(err) {
    if (this._readyReject) {
      const reject = this._readyReject;
      this._readyResolve = null;
      this._readyReject = null;
      reject(err);
    }
  }

  /** Returns true if at least one verified relay WebSocket is open and the UNL is verified. */
  isConnected() {
    return Boolean(this.unl) && this._openConns().length > 0;
  }

  /** Returns live per-relay status for diagnostics and UI indicators. */
  relaysStatus() {
    return this.connections.map((c) => ({
      url: c.relay.httpBase,
      connected: Boolean(c.ws && c.ws.readyState === WebSocket.OPEN && c.helloVerified && !c.rejected),
      peers: c.peers || 0,
      lastError: c.lastError || null,
    }));
  }

  /** Updates compact quorum mode and notifies all open relay WebSockets. */
  setCompactMode(compact, force = false) {
    const next = Boolean(compact);
    if (!force && this.compactMode === next) return;
    this.compactMode = next;
    const frame = JSON.stringify({ type: "set_mode", compact: this.compactMode });
    for (const conn of this._openConns(false)) {
      try {
        conn.ws.send(frame);
      } catch {}
    }
  }

  /** Connects to all configured relays and waits until the UNL is cryptographically verified. */
  async connect() {
    this._closed = false;
    this.activeNetwork = this.configuredNetwork;
    this.network = this.activeNetwork;

    if (!this.worker) {
      this.worker = new Worker(this.workerUrl, { type: "module" });
      this.worker.onmessage = (e) => this._onWorkerMessage(e.data);
    }

    this.connections = this.relays.map((relay) => ({
      relay,
      ws: null,
      helloVerified: false,
      rejected: false,
      peers: 0,
      reconnectTimer: 0,
      helloTimer: 0,
      lastError: null,
    }));

    if (!this._initialized) {
      this._initialized = true;
      this.worker.postMessage({
        type: "init_verifier",
        publisherKey: this.expectedPublisherKey,
      });
    }

    for (const conn of this.connections) {
      this._openRelaySocket(conn);
    }
    return this._readyPromise;
  }

  _openRelaySocket(conn) {
    if (this._closed || conn.rejected) return;
    if (conn.reconnectTimer) {
      clearTimeout(conn.reconnectTimer);
      conn.reconnectTimer = 0;
    }
    if (conn.helloTimer) {
      clearTimeout(conn.helloTimer);
      conn.helloTimer = 0;
    }
    conn.helloVerified = false;

    let ws;
    try {
      ws = new WebSocket(conn.relay.wsBase);
    } catch (err) {
      conn.lastError = String(err);
      conn.reconnectTimer = setTimeout(() => this._openRelaySocket(conn), 3000);
      return;
    }
    conn.ws = ws;
    ws.binaryType = "arraybuffer";

    ws.onopen = () => {
      if (this.compactMode) {
        try {
          ws.send(JSON.stringify({ type: "set_mode", compact: true }));
        } catch {}
      }
      if (conn.helloTimer) clearTimeout(conn.helloTimer);
      conn.helloTimer = setTimeout(() => {
        conn.helloTimer = 0;
        if (this._closed || conn.helloVerified || conn.rejected || conn.ws !== ws) return;
        conn.rejected = true;
        conn.lastError = "Relay did not send compact_ws hello handshake";
        console.warn(`[challenger-light] ${conn.lastError} (${conn.relay.httpBase})`);
        try {
          ws.close(1008, "missing hello handshake");
        } catch {
          try { ws.close(); } catch {}
        }
        this._emit("relay_status", {
          relay: conn.relay,
          state: "rejected",
          error: conn.lastError,
          openCount: this._openConns().length,
        });
        if (this.connections.every((c) => c.rejected) && !this.unl) {
          this._failReady(new Error(conn.lastError));
        }
      }, HELLO_TIMEOUT_MS);
      this._emit("relay_status", {
        relay: conn.relay,
        state: "open",
        error: null,
        openCount: this._openConns(false).length,
      });
    };

    ws.onmessage = (event) => {
      if (conn.rejected) return;
      if (event.data instanceof ArrayBuffer) {
        if (!conn.helloVerified) return;
        if (this.worker) this.worker.postMessage({ type: "bin", buf: event.data }, [event.data]);
        return;
      }
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }
      if (!msg || typeof msg !== "object") return;

      if (msg.type === "hello") {
        if (conn.helloTimer) {
          clearTimeout(conn.helloTimer);
          conn.helloTimer = 0;
        }
        const relayNet = typeof msg.network === "string" ? msg.network.trim().toLowerCase() : "";
        if (relayNet !== this.configuredNetwork) {
          conn.rejected = true;
          conn.helloVerified = false;
          conn.lastError = `Relay network mismatch: expected '${this.configuredNetwork}', got '${relayNet || "unknown"}'`;
          console.warn(`[challenger-light] ${conn.lastError} (${conn.relay.httpBase})`);
          try {
            ws.close(1008, "network mismatch");
          } catch {
            ws.close();
          }
          this._emit("relay_status", {
            relay: conn.relay,
            state: "rejected",
            error: conn.lastError,
            openCount: this._openConns().length,
          });
          if (this.connections.every((c) => c.rejected) && !this.unl) {
            this._failReady(new Error(conn.lastError));
          }
          return;
        }

        if (msg.publisher_key !== undefined && msg.publisher_key !== null) {
          const relayPubKey =
            typeof msg.publisher_key === "string" ? msg.publisher_key.trim().toUpperCase() : "";
          if (relayPubKey !== this.expectedPublisherKey) {
            conn.rejected = true;
            conn.helloVerified = false;
            conn.lastError = `Relay publisher_key mismatch for ${this.configuredNetwork}`;
            console.warn(`[challenger-light] ${conn.lastError} (${conn.relay.httpBase})`);
            try {
              ws.close(1008, "network mismatch");
            } catch {
              ws.close();
            }
            this._emit("relay_status", {
              relay: conn.relay,
              state: "rejected",
              error: conn.lastError,
              openCount: this._openConns().length,
            });
            if (this.connections.every((c) => c.rejected) && !this.unl) {
              this._failReady(new Error(conn.lastError));
            }
            return;
          }
        }

        conn.helloVerified = true;
        conn.peers =
          typeof msg.peers === "number" && Number.isFinite(msg.peers) ? Math.max(0, msg.peers) : 0;
        conn.lastError = null;
        this._emit("hello", {
          network: this.activeNetwork,
          peers: conn.peers,
          activeClients:
            typeof msg.active_clients === "number" && Number.isFinite(msg.active_clients)
              ? msg.active_clients
              : 0,
          relay: conn.relay,
        });
      } else if (!conn.helloVerified) {
        return;
      } else if (msg.type === "peers") {
        const rawPeers = msg.peers !== undefined ? msg.peers : msg.count;
        conn.peers =
          typeof rawPeers === "number" && Number.isFinite(rawPeers) ? Math.max(0, rawPeers) : 0;
        this._emit("peers", { count: conn.peers, relay: conn.relay });
      } else if (msg.type === "clients") {
        this._emit("clients", {
          active: typeof msg.active === "number" && Number.isFinite(msg.active) ? msg.active : 0,
          relay: conn.relay,
        });
      } else if (msg.type === "proof_res") {
        try {
          this._handleProofRes(conn, msg);
        } catch (err) {
          console.warn("[challenger-light] malformed proof_res:", err?.message || err);
        }
      } else if (msg.type === "submit_res") {
        try {
          this._handleSubmitRes(conn, msg);
        } catch (err) {
          console.warn("[challenger-light] malformed submit_res:", err?.message || err);
        }
      } else if (msg.type === "error") {
        this._emit("relay_error", {
          message: typeof msg.message === "string" ? msg.message : "Relay error",
          relay: conn.relay,
        });
      }
    };

    ws.onerror = () => {
      if (!conn.rejected) {
        conn.lastError = "WebSocket error";
      }
      this._emit("relay_status", {
        relay: conn.relay,
        state: conn.rejected ? "rejected" : "error",
        error: conn.lastError,
        openCount: this._openConns().length,
      });
    };

    ws.onclose = () => {
      if (conn.helloTimer) {
        clearTimeout(conn.helloTimer);
        conn.helloTimer = 0;
      }
      conn.helloVerified = false;
      this._emit("relay_status", {
        relay: conn.relay,
        state: conn.rejected ? "rejected" : "closed",
        error: conn.lastError,
        openCount: this._openConns().length,
      });
      if (!this._closed && !conn.rejected) {
        conn.reconnectTimer = setTimeout(() => this._openRelaySocket(conn), 3000);
      }
    };
  }

  /** Closes all relay connections and terminates the WASM worker. */
  disconnect() {
    this._closed = true;
    if (this._unlRefreshTimer) {
      clearInterval(this._unlRefreshTimer);
      this._unlRefreshTimer = 0;
    }
    for (const conn of this.connections) {
      if (conn.reconnectTimer) clearTimeout(conn.reconnectTimer);
      if (conn.helloTimer) clearTimeout(conn.helloTimer);
      if (conn.ws) conn.ws.close();
    }
    this.connections = [];
    for (const item of this.pending.values()) {
      if (item.timer) clearTimeout(item.timer);
      item.reject(new Error("Client disconnected"));
    }
    this.pending.clear();
    for (const call of this._workerCalls.values()) {
      if (call.timer) clearTimeout(call.timer);
      call.reject(new Error("Client disconnected"));
    }
    this._workerCalls.clear();
    const seenGroups = new Set();
    for (const entry of this.pendingSubmits.values()) {
      const group = entry.group || entry;
      if (seenGroups.has(group)) continue;
      seenGroups.add(group);
      if (group.timer) clearTimeout(group.timer);
      if (!group.done) {
        group.done = true;
        group.reject(new Error("Client disconnected"));
      }
    }
    this.pendingSubmits.clear();
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
    this._initialized = false;
    this.unl = null;
    this._failReady(new Error("Client disconnected"));
    this._resetReadyPromise();
  }

  /** Convenience helper matching `xrpl.js` `client.getXrpBalance(address)`. */
  async getXrpBalance(address) {
    const res = await this.request({ command: "account_info", account: address });
    if (res.result.error) throw new Error(res.result.error_message || res.result.error);
    const drops = BigInt(res.result.account_data.Balance || "0");
    return `${drops / 1_000_000n}.${String(drops % 1_000_000n).padStart(6, "0")}`.replace(/\.?0+$/, "");
  }

  /** Convenience helper matching `xrpl.js` `client.submit(txBlob)`. */
  async submit(txBlob) {
    return this.request({ command: "submit", tx_blob: txBlob });
  }

  /**
   * Executes a locally-verified XRPL request (`server_info`, `ledger`, `account_info`, `ledger_entry`, `tx`, `submit`).
   * Rejects if cryptographic SHAMap proof verification or freshness validation fails.
   */
  async request(req) {
    const cmd = req.command || req.method;
    switch (cmd) {
      case "server_info": {
        const hdr = this.latestQuorumHash ? this.headers.get(this.latestQuorumHash) : null;
        return {
          result: {
            status: "success",
            info: {
              build_version: "challenger-light-wasm-0.1.0",
              network: this.activeNetwork,
              trust_model: "zero-trust-browser-wasm",
              relays: this.relaysStatus(),
              unl_validators: this.unl ? this.unl.validator_count : 0,
              quorum_required: this.unl ? this.unl.quorum_required : 0,
              verified_sigs: this.verifiedSigs,
              verified_proposals: this.verifiedProposals,
              consensus_round: this.latestProposalRound,
              validated_ledger: hdr
                ? { seq: hdr.ledger_seq, hash: hdr.hash.toUpperCase(), close_time: hdr.close_time }
                : null,
            },
          },
        };
      }
      case "ledger": {
        const requestedSeq = parseNumericLedgerIndex(req.ledger_index);
        if (Number.isNaN(requestedSeq)) {
          return {
            result: {
              status: "error",
              error: "invalidParams",
              error_message: "Invalid ledger_index parameter",
            },
          };
        }
        const requestedHash = req.ledger_hash ? String(req.ledger_hash).trim().toLowerCase() : null;
        let hdr = null;
        if (requestedHash) {
          const cand = this.headers.get(requestedHash);
          hdr = cand && cand.quorum_validated ? cand : null;
        } else if (requestedSeq !== null) {
          hdr = this._headerBySeq(requestedSeq);
          if (!hdr) {
            return {
              result: {
                status: "error",
                error: "lgrNotFound",
                error_message: `Requested ledger_index ${requestedSeq} is not cached in local quorum-validated headers`,
              },
            };
          }
        } else {
          hdr = this._bestQuorumHeader(true);
        }
        if (!hdr) {
          if (requestedHash) {
            return {
              result: {
                status: "error",
                error: "lgrNotFound",
                error_message: "Requested ledger_hash is not cached in local quorum-validated headers",
              },
            };
          }
          throw new Error("No fresh quorum-validated ledger header available");
        }
        return {
          result: {
            status: "success",
            validated: hdr.quorum_validated,
            ledger_index: hdr.ledger_seq,
            ledger_hash: hdr.hash.toUpperCase(),
            ledger: {
              ledger_index: String(hdr.ledger_seq),
              ledger_hash: hdr.hash.toUpperCase(),
              parent_hash: hdr.parent_hash.toUpperCase(),
              account_hash: hdr.account_hash.toUpperCase(),
              transaction_hash: hdr.tx_hash.toUpperCase(),
              total_coins: hdr.drops,
              close_time: hdr.close_time,
              closed: true,
            },
            challenger_proof: {
              verified: true,
              verified_locally: true,
              quorum_validated: hdr.quorum_validated,
              account_hash: hdr.account_hash.toUpperCase(),
              transaction_hash: hdr.tx_hash.toUpperCase(),
            },
          },
        };
      }
      case "account_info": {
        if (!req.account) throw new Error("account_info requires 'account'");
        const requestedSeq = parseNumericLedgerIndex(req.ledger_index);
        if (Number.isNaN(requestedSeq)) {
          return {
            result: {
              status: "error",
              error: "invalidParams",
              error_message: "Invalid ledger_index parameter",
            },
          };
        }
        const explicitHistorical = Boolean(req.ledger_hash || requestedSeq !== null);
        let targetHash = null;
        if (req.ledger_hash) {
          const lh = String(req.ledger_hash).trim();
          if (!/^[0-9a-fA-F]{64}$/.test(lh)) {
            throw new Error("Invalid ledger_hash: expected 64 hexadecimal characters");
          }
          targetHash = lh.toLowerCase();
        } else if (requestedSeq !== null) {
          const seqHdr = this._headerBySeq(requestedSeq);
          if (!seqHdr) {
            return {
              result: {
                status: "error",
                error: "lgrNotFound",
                error_message: `Requested ledger_index ${requestedSeq} is not cached in local quorum-validated headers`,
              },
            };
          }
          targetHash = seqHdr.hash;
        } else {
          targetHash = await this._waitForQuorumHeader(10000, true);
        }
        if (!targetHash) {
          throw new Error(
            "Waiting for a fresh quorum-validated ledger header — retry in a few seconds"
          );
        }
        const proof = await this._verifyAccountAcrossRelays(req.account, targetHash, {
          requireFresh: !explicitHistorical,
        });
        if (!proof.included) {
          return {
            result: {
              status: "error",
              error: "actNotFound",
              verified: true,
              exists: false,
              error_message: "Account not found (cryptographically proven absent)",
              ledger_index: proof.ledger_seq,
              ledger_hash: proof.ledger_hash.toUpperCase(),
              challenger_proof: {
                verified: true,
                exists: false,
                verified_locally: true,
                quorum_validated: proof.quorum_validated,
                account_hash: proof.account_hash.toUpperCase(),
                shamap_depth: proof.path_depth,
                verify_ms: proof.verify_ms,
              },
            },
          };
        }
        return {
          result: {
            status: "success",
            validated: proof.quorum_validated,
            ledger_index: proof.ledger_seq,
            ledger_hash: proof.ledger_hash.toUpperCase(),
            account_data: {
              LedgerEntryType: "AccountRoot",
              Account: proof.address,
              Balance: proof.balance_drops || "0",
              Sequence: proof.sequence || 0,
              OwnerCount: proof.owner_count || 0,
              Flags: proof.flags || 0,
              index: proof.keylet.toUpperCase(),
            },
            challenger_proof: {
              verified: true,
              exists: true,
              verified_locally: true,
              quorum_validated: proof.quorum_validated,
              account_hash: proof.account_hash.toUpperCase(),
              shamap_depth: proof.path_depth,
              balance_xrp: proof.balance_xrp,
              verify_ms: proof.verify_ms,
            },
          },
        };
      }
      case "ledger_entry": {
        const keyHex = String(req.index || "").trim();
        if (!/^[0-9a-fA-F]{64}$/.test(keyHex)) {
          throw new Error("ledger_entry requires a 64-char hex 'index' keylet");
        }
        const requestedSeq = parseNumericLedgerIndex(req.ledger_index);
        if (Number.isNaN(requestedSeq)) {
          return {
            result: {
              status: "error",
              error: "invalidParams",
              error_message: "Invalid ledger_index parameter",
            },
          };
        }
        const explicitHistorical = Boolean(req.ledger_hash || requestedSeq !== null);
        let targetHash = null;
        if (req.ledger_hash) {
          targetHash = String(req.ledger_hash).trim().toLowerCase();
        } else if (requestedSeq !== null) {
          const seqHdr = this._headerBySeq(requestedSeq);
          if (!seqHdr) {
            return {
              result: {
                status: "error",
                error: "lgrNotFound",
                error_message: `Requested ledger_index ${requestedSeq} is not cached in local quorum-validated headers`,
              },
            };
          }
          targetHash = seqHdr.hash;
        } else {
          targetHash = await this._waitForQuorumHeader(10000, true);
        }
        if (!targetHash || !/^[0-9a-fA-F]{64}$/.test(targetHash)) {
          throw new Error("Waiting for a fresh quorum-validated ledger header");
        }
        const proof = await this._verifyStateAcrossRelays(keyHex, targetHash, {
          requireFresh: !explicitHistorical,
        });
        return {
          result: {
            status: proof.exists ? "success" : "error",
            ...(proof.exists ? {} : { error: "entryNotFound" }),
            verified: true,
            exists: proof.exists,
            validated: proof.quorum_validated,
            ledger_index: proof.ledger_seq,
            ledger_hash: String(proof.ledger_hash || targetHash).toUpperCase(),
            node: proof.entry || null,
            challenger_proof: {
              verified: true,
              exists: proof.exists,
              verified_locally: true,
              quorum_validated: proof.quorum_validated,
              account_hash: String(proof.account_hash || "").toUpperCase(),
              shamap_depth: proof.path_depth,
              verify_ms: proof.verify_ms,
            },
          },
        };
      }
      case "tx": {
        if (!req.transaction) throw new Error("tx requires 'transaction' (64-char hex hash)");
        const txHash = String(req.transaction).trim().toUpperCase();
        if (!/^[0-9A-F]{64}$/.test(txHash)) {
          throw new Error("tx 'transaction' must be 64 hexadecimal characters");
        }
        const requestedSeq = parseNumericLedgerIndex(req.ledger_index);
        if (Number.isNaN(requestedSeq)) {
          return {
            result: {
              status: "error",
              error: "invalidParams",
              error_message: "Invalid ledger_index parameter",
            },
          };
        }
        let targets;
        let searchedMin = null;
        let searchedMax = null;
        if (req.ledger_hash) {
          const lh = String(req.ledger_hash).trim().toUpperCase();
          if (!/^[0-9A-F]{64}$/.test(lh)) {
            throw new Error("tx 'ledger_hash' must be 64 hexadecimal characters");
          }
          targets = [lh];
          const hdr = this.headers.get(lh.toLowerCase()) || this.headers.get(lh);
          if (hdr?.ledger_seq) {
            searchedMin = hdr.ledger_seq;
            searchedMax = hdr.ledger_seq;
          }
        } else if (requestedSeq !== null) {
          const seqHdr = this._headerBySeq(requestedSeq);
          if (!seqHdr) {
            return {
              result: {
                status: "error",
                error: "lgrNotFound",
                error_message: `Requested ledger_index ${requestedSeq} is not cached in local quorum-validated headers`,
              },
            };
          }
          targets = [seqHdr.hash.toUpperCase()];
          searchedMin = seqHdr.ledger_seq;
          searchedMax = seqHdr.ledger_seq;
        } else {
          const fresh = Array.from(this.headers.values())
            .filter((h) => h.quorum_validated && this._isHeaderFresh(h.close_time))
            .sort((a, b) => b.ledger_seq - a.ledger_seq);
          if (!fresh.length) {
            throw new Error("Waiting for first fresh quorum-validated ledger header");
          }
          const byHash = new Map(fresh.map((h) => [String(h.hash || "").toUpperCase(), h]));
          const contiguous = [fresh[0]];
          let gapDetected = false;
          while (contiguous.length < 6) {
            const cur = contiguous[contiguous.length - 1];
            const parentHash = String(cur.parent_hash || "").toUpperCase();
            const parent = parentHash ? byHash.get(parentHash) : null;
            if (parent && parent.ledger_seq === cur.ledger_seq - 1) {
              contiguous.push(parent);
            } else {
              if (fresh.some((h) => h.ledger_seq < cur.ledger_seq)) {
                gapDetected = true;
              }
              break;
            }
          }
          if (gapDetected) {
            throw new Error(
              `Transaction proof unavailable: non-contiguous quorum header chain below #${contiguous[contiguous.length - 1].ledger_seq} (gap detected; not proven absent)`
            );
          }
          targets = contiguous.map((h) => String(h.hash || "").toUpperCase());
          searchedMax = contiguous[0].ledger_seq;
          searchedMin = contiguous[contiguous.length - 1].ledger_seq;
        }
        if (!targets.length) {
          throw new Error("Waiting for first fresh quorum-validated ledger header");
        }

        let provenAbsentCount = 0;
        let latestAbsentProof = null;
        let lastErr = null;

        for (const lh of targets) {
          try {
            const summary = await this._verifyTxAcrossRelays(txHash, lh);
            const txExists =
              typeof summary.exists === "boolean"
                ? summary.exists
                : typeof summary.included === "boolean"
                  ? summary.included
                  : null;
            if (
              summary.verified === true &&
              summary.quorum_validated === true &&
              txExists === true
            ) {
              const txJson =
                summary.tx_json && typeof summary.tx_json === "object"
                  ? { ...summary.tx_json }
                  : {};
              const meta =
                summary.meta_json && typeof summary.meta_json === "object"
                  ? { ...summary.meta_json }
                  : {};
              const txResult = summary.tx_result || meta.TransactionResult || "UNKNOWN";
              if (!meta.TransactionResult && summary.tx_result) {
                meta.TransactionResult = summary.tx_result;
              }
              const txSucceeded = txResult === "tesSUCCESS";
              const deliveredAmount = computeDeliveredAmount(
                txJson,
                meta,
                txResult,
                summary.ledger_seq,
                summary.close_time
              );

              const out = {
                ...txJson,
                status: "success",
                verified: true,
                exists: true,
                hash: summary.tx_hash,
                ledger_index: summary.ledger_seq,
                date: summary.close_time,
                validated: summary.quorum_validated,
                meta,
              };
              if (deliveredAmount !== undefined) {
                meta.delivered_amount = deliveredAmount;
                out.delivered_amount = deliveredAmount;
              }
              out.challenger_proof = {
                verified: true,
                exists: true,
                verified_locally: true,
                quorum_validated: summary.quorum_validated,
                transaction_hash: summary.transaction_hash,
                shamap_depth: summary.path_depth,
                tx_type: summary.tx_type || txJson.TransactionType,
                tx_result: txResult,
                tx_succeeded: txSucceeded,
                delivered_amount: deliveredAmount ?? null,
                tx_json: txJson,
                verify_ms: summary.verify_ms,
              };
              return { result: out };
            }
            if (
              summary.verified === true &&
              summary.quorum_validated === true &&
              txExists === false
            ) {
              provenAbsentCount += 1;
              if (!latestAbsentProof) latestAbsentProof = summary;
            } else {
              lastErr = new Error("Proof did not verify against a quorum-validated ledger header");
            }
          } catch (err) {
            lastErr = err;
          }
        }

        if (provenAbsentCount === targets.length && provenAbsentCount > 0 && latestAbsentProof) {
          const minSeq = searchedMin ?? latestAbsentProof.ledger_seq;
          const maxSeq = searchedMax ?? latestAbsentProof.ledger_seq;
          return {
            result: {
              status: "error",
              error: "txnNotFound",
              verified: true,
              exists: false,
              searched_all: false,
              checked_ledgers: provenAbsentCount,
              ledger_index: latestAbsentProof.ledger_seq,
              ledger_index_min: minSeq,
              ledger_index_max: maxSeq,
              ledger_hash: String(latestAbsentProof.ledger_hash || "").toUpperCase(),
              error_message: `Transaction proven absent only in contiguous ledger window #${minSeq}..#${maxSeq} (${provenAbsentCount} ledger(s); searched_all: false)`,
              challenger_proof: {
                verified: true,
                exists: false,
                searched_all: false,
                verified_locally: true,
                quorum_validated: true,
                checked_ledgers: provenAbsentCount,
                ledger_index_min: minSeq,
                ledger_index_max: maxSeq,
                shamap_depth: latestAbsentProof.path_depth,
                verify_ms: latestAbsentProof.verify_ms,
              },
            },
          };
        }

        const detail = lastErr?.message ? `: ${lastErr.message}` : "";
        throw new Error(`Transaction proof unavailable from relay (not proven absent)${detail}`);
      }
      case "submit": {
        if (!req.tx_blob) throw new Error("submit requires signed 'tx_blob'");
        return this._broadcastSubmitFanout(String(req.tx_blob).trim());
      }
      default:
        throw new Error(
          `Unsupported command '${cmd}' (supported: server_info, ledger, account_info, ledger_entry, tx, submit)`
        );
    }
  }

  _openConns(requireHello = true) {
    return this.connections.filter(
      (c) =>
        c.ws &&
        c.ws.readyState === WebSocket.OPEN &&
        !c.rejected &&
        (!requireHello || c.helloVerified)
    );
  }

  _isHeaderFresh(closeTimeSec) {
    if (typeof closeTimeSec !== "number" || !Number.isFinite(closeTimeSec) || closeTimeSec <= 0) {
      return false;
    }
    const ageSec = Math.abs(Date.now() / 1000 - (closeTimeSec + RIPPLE_EPOCH_OFFSET));
    return ageSec <= this.maxLedgerAgeSec;
  }

  _resolveHeaderCloseTime(ledgerHash, ledgerHeaderHex, proofCloseTime) {
    if (typeof proofCloseTime === "number" && Number.isFinite(proofCloseTime) && proofCloseTime > 0) {
      return proofCloseTime;
    }
    const cached = ledgerHash ? this.headers.get(String(ledgerHash).toLowerCase()) : null;
    if (cached && typeof cached.close_time === "number" && cached.close_time > 0) {
      return cached.close_time;
    }
    return extractHeaderCloseTime(ledgerHeaderHex);
  }

  _headerBySeq(seq) {
    const n = Number(seq);
    if (!Number.isInteger(n) || n <= 0) return null;
    let best = null;
    for (const h of this.headers.values()) {
      if (h.ledger_seq === n && h.quorum_validated) {
        best = h;
      }
    }
    return best;
  }

  _bestQuorumHeader(requireFresh = true) {
    if (this.latestQuorumHash && this.headers.has(this.latestQuorumHash)) {
      const latest = this.headers.get(this.latestQuorumHash);
      if (latest && latest.quorum_validated && (!requireFresh || this._isHeaderFresh(latest.close_time))) {
        return latest;
      }
    }
    let best = null;
    for (const h of this.headers.values()) {
      if (!h.quorum_validated) continue;
      if (requireFresh && !this._isHeaderFresh(h.close_time)) continue;
      if (!best || h.ledger_seq > best.ledger_seq) best = h;
    }
    return best;
  }

  _bestQuorumLedgerHash(requireFresh = true) {
    const hdr = this._bestQuorumHeader(requireFresh);
    return hdr ? hdr.hash : null;
  }

  _waitForQuorumHeader(timeoutMs = 10000, requireFresh = true) {
    const existing = this._bestQuorumLedgerHash(requireFresh);
    if (existing) return Promise.resolve(existing);
    return new Promise((resolve) => {
      let done = false;
      const finish = (hash) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        offH();
        offV();
        resolve(hash);
      };
      const check = () => {
        const h = this._bestQuorumLedgerHash(requireFresh);
        if (h) finish(h);
      };
      const offH = this.on("header", check);
      const offV = this.on("validation", check);
      const timer = setTimeout(() => finish(this._bestQuorumLedgerHash(requireFresh)), timeoutMs);
    });
  }

  _callWorker(payload, timeoutMs = WORKER_TIMEOUT_MS) {
    if (!this.worker || this._closed) {
      return Promise.reject(new Error("WASM verifier worker is not running"));
    }
    const id = this._nextId("wk");
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._workerCalls.delete(id);
        reject(new Error(`WASM worker timed out (${payload.type})`));
      }, timeoutMs);
      this._workerCalls.set(id, { resolve, reject, timer });
      this.worker.postMessage({ ...payload, id });
    });
  }

  /** Requests a raw SHAMap Merkle path from a single relay connection with strict input & response bounds. */
  requestProof(conn, ledgerHash, pathHex, mapType) {
    if (typeof pathHex !== "string" || !/^[0-9a-fA-F]{1,64}$/.test(pathHex)) {
      return Promise.reject(new Error("Invalid proof key/pathHex: expected 1..64 hex characters"));
    }
    if (typeof ledgerHash !== "string" || !/^[0-9a-fA-F]{64}$/.test(ledgerHash)) {
      return Promise.reject(new Error("Invalid ledgerHash: expected 64 hex characters"));
    }
    if (mapType !== "state" && mapType !== "tx") {
      return Promise.reject(new Error(`Invalid proof map_type '${mapType}'`));
    }
    if (!conn || !conn.ws || conn.ws.readyState !== WebSocket.OPEN || conn.rejected) {
      return Promise.reject(new Error("Relay WebSocket is not open"));
    }

    const id = this._randomId("prf");
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Relay ${conn.relay.httpBase} proof timed out`));
      }, PROOF_TIMEOUT_MS);

      this.pending.set(id, {
        id,
        conn,
        ledgerHash,
        timer,
        resolve,
        reject,
      });

      try {
        conn.ws.send(
          JSON.stringify({
            type: "proof_req",
            id,
            ledger_hash: ledgerHash,
            key: pathHex,
            map_type: mapType,
          })
        );
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(new Error(`Relay ${conn.relay.httpBase} send failed: ${err}`));
      }
    });
  }

  _handleProofRes(conn, msg) {
    if (!msg || typeof msg.id !== "string") return;
    const item = this.pending.get(msg.id);
    if (!item) return;
    if (conn && item.conn && item.conn !== conn) return;
    this.pending.delete(msg.id);
    if (item.timer) {
      clearTimeout(item.timer);
      item.timer = 0;
    }

    if (msg.error !== undefined && msg.error !== null && msg.error !== false && msg.error !== "") {
      const errText = typeof msg.error === "string" ? msg.error : "unknown relay error";
      item.reject(new Error(`Relay proof error: ${errText}`));
      return;
    }
    if (msg.ledger_hash !== undefined && msg.ledger_hash !== null) {
      if (
        typeof msg.ledger_hash !== "string" ||
        typeof item.ledgerHash !== "string" ||
        msg.ledger_hash.toLowerCase() !== item.ledgerHash.toLowerCase()
      ) {
        item.reject(new Error("Relay returned mismatched ledger_hash"));
        return;
      }
    }
    if (
      !Array.isArray(msg.path_hex) ||
      msg.path_hex.length > MAX_PROOF_NODES ||
      !msg.path_hex.every(
        (n) =>
          typeof n === "string" &&
          n.length >= 2 &&
          n.length <= MAX_PROOF_NODE_HEX &&
          n.length % 2 === 0 &&
          /^[0-9a-fA-F]+$/.test(n)
      )
    ) {
      item.reject(new Error("Relay returned malformed or oversized path_hex"));
      return;
    }
    if (
      msg.ledger_header_hex !== undefined &&
      msg.ledger_header_hex !== null &&
      (typeof msg.ledger_header_hex !== "string" ||
        (msg.ledger_header_hex.length !== 236 && msg.ledger_header_hex.length !== 300) ||
        !/^[0-9a-fA-F]+$/.test(msg.ledger_header_hex))
    ) {
      item.reject(new Error("Relay returned malformed ledger_header_hex"));
      return;
    }

    item.resolve({
      ledger_hash: msg.ledger_hash || item.ledgerHash,
      ledger_header_hex: msg.ledger_header_hex || null,
      path_hex: msg.path_hex,
    });
  }

  async _verifyAccountAcrossRelays(address, ledgerHash, { requireFresh = true } = {}) {
    const keyletRes = await this._callWorker({ type: "account_to_keylet", address });
    const keylet = keyletRes.keylet;
    const conns = this._openConns();
    if (!conns.length) {
      throw new Error("No connected relays available to fetch account proof");
    }

    let lastErr = null;
    for (const conn of conns) {
      try {
        const raw = await this.requestProof(conn, ledgerHash, keylet, "state");
        const verified = await this._callWorker({
          type: "verify_account_proof",
          ledgerHash,
          ledgerHeaderHex: raw.ledger_header_hex,
          address,
          pathHex: raw.path_hex,
        });
        if (verified?.quorum_validated !== true || verified?.verified === false) {
          throw new Error("Proof header is not quorum-validated");
        }
        if (requireFresh) {
          const closeTime = this._resolveHeaderCloseTime(
            ledgerHash,
            raw.ledger_header_hex,
            verified.close_time
          );
          if (!this._isHeaderFresh(closeTime)) {
            throw new Error(
              `Stale replayed ledger rejected (close_time=${closeTime ?? "unknown"})`
            );
          }
        }
        return verified;
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error("All configured relays failed to return a valid account proof");
  }

  async _verifyStateAcrossRelays(keyHex, ledgerHash, { requireFresh = true } = {}) {
    const conns = this._openConns();
    if (!conns.length) {
      throw new Error("No connected relays available to fetch state proof");
    }

    let lastErr = null;
    for (const conn of conns) {
      try {
        const raw = await this.requestProof(conn, ledgerHash, keyHex, "state");
        const verified = await this._callWorker({
          type: "verify_state_proof",
          ledgerHash,
          ledgerHeaderHex: raw.ledger_header_hex,
          keyHex,
          pathHex: raw.path_hex,
        });
        if (verified?.quorum_validated !== true || verified?.verified === false) {
          throw new Error("State proof header is not quorum-validated");
        }
        if (requireFresh) {
          const closeTime = this._resolveHeaderCloseTime(
            ledgerHash,
            raw.ledger_header_hex,
            verified.close_time
          );
          if (!this._isHeaderFresh(closeTime)) {
            throw new Error(
              `Stale replayed ledger rejected (close_time=${closeTime ?? "unknown"})`
            );
          }
        }
        return verified;
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error("All configured relays failed to return a valid state proof");
  }

  async _verifyTxAcrossRelays(txHash, ledgerHash) {
    const conns = this._openConns();
    if (!conns.length) {
      throw new Error("No connected relays available to fetch transaction proof");
    }

    let lastErr = null;
    for (const conn of conns) {
      try {
        const raw = await this.requestProof(conn, ledgerHash, txHash, "tx");
        const verified = await this._callWorker({
          type: "verify_tx_proof",
          ledgerHash,
          ledgerHeaderHex: raw.ledger_header_hex,
          txHash,
          pathHex: raw.path_hex,
        });
        if (verified?.quorum_validated !== true || verified?.verified !== true) {
          throw new Error("Transaction proof header is not quorum-validated");
        }
        return verified;
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error("All configured relays failed to return a valid transaction proof");
  }

  /** Generates a fresh non-custodial Ed25519 XRPL wallet locally in WASM. */
  async payGenerateWallet() {
    return this._callWorker({ type: "pay_generate_wallet" });
  }

  /** Derives `{ pub_key_hex, address }` from a 32-byte Ed25519 hex seed locally in WASM. */
  async payWalletFromSeed(seedHex) {
    return this._callWorker({ type: "pay_wallet_from_seed", seedHex });
  }

  /** Signs a domain-separated `@handle -> rAddress` claim locally in WASM. */
  async paySignHandleClaim(seedHex, handle, timestamp = Math.floor(Date.now() / 1000)) {
    return this._callWorker({ type: "pay_sign_handle_claim", seedHex, handle, timestamp });
  }

  /** Cryptographically verifies a signed `@handle -> rAddress` claim locally in WASM. */
  async payVerifyHandleClaim(claim) {
    if (!claim || typeof claim !== "object") return false;
    const res = await this._callWorker({
      type: "pay_verify_handle_claim",
      pubKeyHex: claim.pub_key_hex,
      address: claim.address,
      handle: claim.handle,
      timestamp: claim.timestamp,
      sigHex: claim.sig_hex,
    });
    return res?.valid === true;
  }

  /** Hard-locked pure native XRP Payment builder and signer in WASM. */
  async payBuildAndSignXrpPayment({
    seedHex,
    destination,
    amountDrops,
    sequence,
    feeDrops,
    lastLedgerSeq,
    memo = null,
  }) {
    return this._callWorker({
      type: "pay_build_and_sign_xrp_payment",
      seedHex,
      destination,
      amountDrops: String(amountDrops),
      sequence: Number(sequence),
      feeDrops: String(feeDrops),
      lastLedgerSeq: Number(lastLedgerSeq),
      memo: memo ? String(memo) : null,
    });
  }

  /** Anti-censorship fan-out: locally computes SHA-512Half("TXN\0" || tx_blob) and broadcasts to ALL connected relays in parallel. */
  async _broadcastSubmitFanout(txBlob) {
    const localTxHash = await computeTxHashHex(txBlob);
    const open = this._openConns();
    if (!open.length) {
      throw new Error("No connected relays available to broadcast transaction");
    }
    return new Promise((resolve, reject) => {
      const group = {
        ids: [],
        expected: open.length,
        received: 0,
        relaysSent: 0,
        peersSent: 0,
        localTxHash,
        relayHashMismatch: false,
        txBlob,
        errors: [],
        done: false,
        resolve,
        reject,
        timer: setTimeout(() => {
          if (group.done) return;
          group.done = true;
          for (const id of group.ids) this.pendingSubmits.delete(id);
          if (group.relaysSent > 0) {
            group.resolve(formatSubmitOk(group));
          } else {
            group.reject(new Error(group.errors.join("; ") || "Submit timed out across all relays"));
          }
        }, SUBMIT_TIMEOUT_MS),
      };

      open.forEach((conn) => {
        const id = this._randomId("sdk-sub");
        group.ids.push(id);
        this.pendingSubmits.set(id, { conn, group });
        try {
          conn.ws.send(JSON.stringify({ type: "submit_tx", id, tx_blob: txBlob }));
        } catch (err) {
          this._handleSubmitRes(conn, { id, error: `WebSocket send failed: ${err}` });
        }
      });
    });
  }

  _handleSubmitRes(conn, msg) {
    if (!msg || typeof msg.id !== "string") return;
    const entry = this.pendingSubmits.get(msg.id);
    if (!entry) return;
    if (entry.conn !== conn) return;
    this.pendingSubmits.delete(msg.id);
    const { group } = entry;
    group.received += 1;
    if (msg.error) {
      group.errors.push(String(msg.error));
    } else {
      group.relaysSent += 1;
      group.peersSent += Math.max(0, Number(msg.peers_sent) || 0);
      if (
        msg.tx_hash &&
        String(msg.tx_hash).trim().toUpperCase() !== group.localTxHash
      ) {
        group.relayHashMismatch = true;
      }
    }
    if (!group.done && group.received >= group.expected) {
      group.done = true;
      clearTimeout(group.timer);
      if (group.relaysSent > 0) {
        group.resolve(formatSubmitOk(group));
      } else {
        group.reject(new Error(group.errors[0] || "Broadcast rejected by all relays"));
      }
    }
  }

  async _fetchAndIngestUnl(isInitial = false) {
    let lastErr = null;
    for (const conn of this.connections) {
      if (this._closed) return;
      if (conn.rejected) continue;
      try {
        const unlJson = await fetchBoundedUnl(`${conn.relay.httpBase}/unl`);
        if (this._closed || !this.worker) return;
        await this._callWorker({ type: "ingest_unl", unlJson });
        return;
      } catch (e) {
        lastErr = e;
      }
    }
    const err = new Error(`Failed to fetch or verify signed UNL from any relay: ${lastErr}`);
    this._emit("unl_error", { error: err.message });
    if (isInitial) {
      this._failReady(err);
    } else {
      console.warn("[challenger-light]", err.message);
    }
  }

  async _onWorkerMessage(msg) {
    switch (msg.type) {
      case "verifier_ready": {
        this._emit("verifier_ready", { ms: msg.ms });
        await this._fetchAndIngestUnl(true);
        break;
      }
      case "unl_verified": {
        this.unl = msg.summary;
        if (!this._unlRefreshTimer && !this._closed) {
          this._unlRefreshTimer = setInterval(() => this._fetchAndIngestUnl(false), UNL_REFRESH_MS);
        }
        const call = msg.id ? this._workerCalls.get(msg.id) : null;
        if (call) {
          this._workerCalls.delete(msg.id);
          clearTimeout(call.timer);
          call.resolve(msg.summary);
        }
        this._emit("unl", { summary: msg.summary, ms: msg.ms });
        if (this._readyResolve) {
          const resolve = this._readyResolve;
          this._readyResolve = null;
          this._readyReject = null;
          resolve(msg.summary);
        }
        break;
      }
      case "validation_verified":
        if (msg.res.valid_sig && msg.res.on_unl) {
          this.verifiedSigs += 1;
          if (msg.res.quorum_met) {
            const cachedHdr = this.headers.get(msg.res.ledger_hash);
            if (cachedHdr) cachedHdr.quorum_validated = true;
            if (
              msg.res.ledger_seq >= this.latestQuorumSeq &&
              (!cachedHdr || this._isHeaderFresh(cachedHdr.close_time))
            ) {
              this.latestQuorumSeq = msg.res.ledger_seq;
              this.latestQuorumHash = msg.res.ledger_hash;
            }
          }
        }
        this._emit("validation", { res: msg.res, us: msg.us });
        break;
      case "proposal_verified":
        if (msg.res.valid_sig && msg.res.in_unl) {
          this.verifiedProposals += 1;
          this.latestProposalRound = msg.res;
        }
        this._emit("proposal", { res: msg.res, us: msg.us });
        break;
      case "header_verified": {
        // Never allow an unvalidated relay header to evict quorum-validated history.
        const incomingVerified = Boolean(msg.res.quorum_validated);
        if (this.headers.size >= MAX_HEADERS && !this.headers.has(msg.res.hash)) {
          let victim = null;
          for (const [k, h] of this.headers) {
            if (!h.quorum_validated && k !== this.latestQuorumHash) {
              victim = k;
              break;
            }
          }
          if (victim !== null) {
            this.headers.delete(victim);
          } else if (incomingVerified) {
            for (const k of this.headers.keys()) {
              if (k !== this.latestQuorumHash) {
                this.headers.delete(k);
                break;
              }
            }
          } else {
            // Cache is full of quorum-validated headers; drop unvalidated header instead of evicting verified history.
            this._emit("header", { res: msg.res, us: msg.us });
            break;
          }
        }
        this.headers.set(msg.res.hash, msg.res);
        if (
          msg.res.quorum_validated &&
          this._isHeaderFresh(msg.res.close_time) &&
          msg.res.ledger_seq >= this.latestQuorumSeq
        ) {
          this.latestQuorumHash = msg.res.hash;
          this.latestQuorumSeq = msg.res.ledger_seq;
        }
        this._emit("header", { res: msg.res, us: msg.us });
        break;
      }
      case "keylet_result": {
        const call = msg.id ? this._workerCalls.get(msg.id) : null;
        if (!call) return;
        this._workerCalls.delete(msg.id);
        clearTimeout(call.timer);
        call.resolve({ address: msg.address, keylet: msg.keylet });
        break;
      }
      case "proof_verified":
      case "state_proof_verified":
      case "tx_proof_verified": {
        const call = msg.id ? this._workerCalls.get(msg.id) : null;
        if (!call) return;
        this._workerCalls.delete(msg.id);
        clearTimeout(call.timer);
        call.resolve({ ...msg.res, verify_ms: msg.ms });
        break;
      }
      case "pay_result": {
        const call = msg.id ? this._workerCalls.get(msg.id) : null;
        if (!call) return;
        this._workerCalls.delete(msg.id);
        clearTimeout(call.timer);
        call.resolve(msg.res);
        break;
      }
      case "worker_error": {
        this._emit("worker_error", { error: msg.error, id: msg.id });
        const call = msg.id ? this._workerCalls.get(msg.id) : null;
        if (call) {
          this._workerCalls.delete(msg.id);
          clearTimeout(call.timer);
          call.reject(new Error(msg.error));
        } else if (!this.unl) {
          this._failReady(new Error(msg.error));
        }
        break;
      }
    }
  }
}

function parseNumericLedgerIndex(val) {
  if (val === undefined || val === null || val === "") return null;
  if (typeof val === "number") {
    return Number.isSafeInteger(val) && val > 0 ? val : NaN;
  }
  if (typeof val === "string") {
    const trimmed = val.trim();
    if (!trimmed || trimmed === "validated" || trimmed === "closed" || trimmed === "current") {
      return null;
    }
    if (/^\d+$/.test(trimmed)) {
      const n = Number(trimmed);
      return Number.isSafeInteger(n) && n > 0 ? n : NaN;
    }
    return NaN;
  }
  return NaN;
}

function formatSubmitOk(group) {
  const result = {
    status: "success",
    broadcast: true,
    applied: false,
    accepted: false,
    engine_result: "terQUEUED",
    engine_result_code: -89,
    engine_result_message: "Broadcast to XRPL P2P relays; verify finality via tx proof.",
    relays_sent: group.relaysSent,
    peers_sent: group.peersSent,
    tx_hash: group.localTxHash,
    tx_blob: group.txBlob || undefined,
  };
  if (group.relayHashMismatch) {
    result.relay_hash_mismatch = true;
  }
  return { result };
}

/** Computes canonical XRPL transaction hash: SHA-512Half("TXN\0" || tx_blob_bytes) -> 64 uppercase hex chars. */
export async function computeTxHashHex(txBlobHex) {
  const clean = String(txBlobHex ?? "").trim();
  if (
    !clean ||
    clean.length < 20 ||
    clean.length > 2 * 1024 * 1024 ||
    clean.length % 2 !== 0 ||
    !/^[0-9a-fA-F]+$/.test(clean)
  ) {
    throw new Error("Invalid signed tx_blob: expected even-length hexadecimal string");
  }
  if (!globalThis.crypto?.subtle) {
    throw new Error("WebCrypto SHA-512 unavailable in this environment");
  }
  const txLen = clean.length / 2;
  const buf = new Uint8Array(4 + txLen);
  buf[0] = 0x54; // 'T'
  buf[1] = 0x58; // 'X'
  buf[2] = 0x4e; // 'N'
  buf[3] = 0x00; // '\0'
  for (let i = 0; i < txLen; i++) {
    buf[4 + i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  const digest = await globalThis.crypto.subtle.digest("SHA-512", buf);
  const half = new Uint8Array(digest, 0, 32);
  return Array.from(half, (b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
}

function extractHeaderCloseTime(ledgerHeaderHex) {
  if (
    typeof ledgerHeaderHex !== "string" ||
    (ledgerHeaderHex.length !== 236 && ledgerHeaderHex.length !== 300) ||
    !/^[0-9a-fA-F]+$/.test(ledgerHeaderHex)
  ) {
    return null;
  }
  const closeTime = parseInt(ledgerHeaderHex.slice(224, 232), 16) >>> 0;
  return Number.isFinite(closeTime) && closeTime > 0 ? closeTime : null;
}

async function fetchBoundedUnl(url) {
  const signal =
    typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
      ? AbortSignal.timeout(UNL_TIMEOUT_MS)
      : undefined;
  let fallbackCtrl = null;
  let fallbackTimer = 0;
  if (!signal && typeof AbortController !== "undefined") {
    fallbackCtrl = new AbortController();
    fallbackTimer = setTimeout(() => fallbackCtrl.abort(), UNL_TIMEOUT_MS);
  }
  try {
    const res = await fetch(url, {
      signal: signal || fallbackCtrl?.signal,
      redirect: "error",
      credentials: "omit",
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const cl = res.headers.get("content-length");
    if (cl && Number(cl) > UNL_MAX_BYTES) {
      throw new Error(`UNL response exceeds ${UNL_MAX_BYTES} bytes`);
    }
    if (!res.body || typeof res.body.getReader !== "function") {
      const txt = await res.text();
      if (txt.length > UNL_MAX_BYTES) {
        throw new Error(`UNL response exceeds ${UNL_MAX_BYTES} bytes`);
      }
      return txt;
    }
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > UNL_MAX_BYTES) {
        try {
          await reader.cancel();
        } catch {}
        throw new Error(`UNL response exceeds ${UNL_MAX_BYTES} bytes`);
      }
      chunks.push(value);
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(merged);
  } finally {
    if (fallbackTimer) clearTimeout(fallbackTimer);
  }
}

export function computeDeliveredAmount(txJson, meta, txResult, ledgerSeq, closeTime) {
  if (txResult !== "tesSUCCESS") return undefined;
  const txType = txJson?.TransactionType;
  if (txType !== "Payment" && txType !== "CheckCash" && txType !== "AccountDelete") {
    return undefined;
  }
  if (meta && meta.DeliveredAmount !== undefined) {
    return meta.DeliveredAmount;
  }
  if (txType === "Payment") {
    const seq = Number(ledgerSeq);
    const ct = Number(closeTime);
    if (Number.isFinite(seq) && Number.isFinite(ct) && seq < 4594095 && ct <= 446000000) {
      return "unavailable";
    }
    const amt = txJson.Amount ?? txJson.DeliverMax;
    return amt !== undefined ? amt : "unavailable";
  }
  if (txType === "CheckCash") {
    return txJson.Amount !== undefined ? txJson.Amount : "unavailable";
  }
  // AccountDelete without meta.DeliveredAmount
  return "unavailable";
}

export function isPrivateOrLoopbackHost(hostname) {
  const h = String(hostname ?? "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
  if (!h) return true;
  if (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h === "0.0.0.0" ||
    h === "::1" ||
    h === "::" ||
    h === "0:0:0:0:0:0:0:1" ||
    h === "0:0:0:0:0:0:0:0"
  ) {
    return true;
  }
  const v4Mapped = /^(?:::ffff:|(?:0{1,4}:){5}ffff:)(.+)$/i.exec(h);
  if (v4Mapped) {
    const rest = v4Mapped[1];
    const hexPair = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(rest);
    if (hexPair) {
      const hi = parseInt(hexPair[1], 16);
      const lo = parseInt(hexPair[2], 16);
      const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      return isPrivateOrLoopbackHost(ipv4);
    }
    return isPrivateOrLoopbackHost(rest);
  }
  if (/^fe80:/i.test(h) || /^f[cd][0-9a-f]{2}:/i.test(h)) {
    return true;
  }
  if (
    /^127\./.test(h) ||
    /^10\./.test(h) ||
    /^192\.168\./.test(h) ||
    /^169\.254\./.test(h) ||
    /^0\./.test(h)
  ) {
    return true;
  }
  const m172 = /^172\.(\d{1,3})\./.exec(h);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return true;
  }
  const m100 = /^100\.(\d{1,3})\./.exec(h);
  if (m100) {
    const second = Number(m100[1]);
    if (second >= 64 && second <= 127) return true;
  }
  return false;
}

export function normalizeRelay(input, opts = {}) {
  let u = String(input ?? "").trim();
  if (!u || u.length > 2048) {
    throw new Error("Invalid relay URL");
  }
  while (u.endsWith("/")) u = u.slice(0, -1);
  if (u.endsWith("/ws")) {
    u = u.slice(0, -3);
    while (u.endsWith("/")) u = u.slice(0, -1);
  }
  const isHttpsPage =
    typeof location !== "undefined" && location.protocol === "https:";
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(u)) {
    u = (isHttpsPage ? "https://" : "http://") + u;
  }
  let url;
  try {
    url = new URL(u);
  } catch {
    throw new Error("Malformed relay URL");
  }
  if (
    url.protocol !== "http:" &&
    url.protocol !== "https:" &&
    url.protocol !== "ws:" &&
    url.protocol !== "wss:"
  ) {
    throw new Error(`Unsupported relay protocol '${url.protocol}'`);
  }
  if (url.username || url.password) {
    throw new Error("Credentials are not allowed in relay URLs");
  }
  const isInsecureProto = url.protocol === "http:" || url.protocol === "ws:";
  if (isHttpsPage && isInsecureProto) {
    throw new Error("Insecure ws:/http: relay URLs are blocked on HTTPS origins");
  }
  if (opts.rejectPrivateHosts && isHttpsPage && isPrivateOrLoopbackHost(url.hostname)) {
    throw new Error(`Private or loopback relay host '${url.hostname}' is blocked`);
  }

  const httpProto = url.protocol === "wss:" || url.protocol === "https:" ? "https:" : "http:";
  const wsProto = httpProto === "https:" ? "wss:" : "ws:";
  let path = url.pathname || "";
  while (path.endsWith("/")) path = path.slice(0, -1);

  return {
    httpBase: `${httpProto}//${url.host}${path}`,
    wsBase: `${wsProto}//${url.host}${path}/ws`,
    origin: `${httpProto}//${url.host}`,
    display: url.host,
  };
}

export function parseRelayList(raw, opts = {}) {
  const parts = String(raw ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const out = [];
  const seen = new Set();
  for (const part of parts) {
    if (out.length >= MAX_RELAYS) break;
    const cfg = normalizeRelay(part, opts);
    if (!seen.has(cfg.httpBase)) {
      seen.add(cfg.httpBase);
      out.push(cfg);
    }
  }
  return out;
}
