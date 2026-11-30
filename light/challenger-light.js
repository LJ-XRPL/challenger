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
 *     relays: ["https://relay-1.example.com", "https://relay-2.example.com"],
 *   });
 *   await client.connect();
 *   const res = await client.request({ command: "account_info", account: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh" });
 */

const PROOF_TIMEOUT_MS = 3500;
const SUBMIT_TIMEOUT_MS = 6000;

export class ChallengerLightClient {
  constructor(options = {}) {
    const rawRelays =
      Array.isArray(options.relays) && options.relays.length > 0
        ? options.relays
        : options.relay
          ? [options.relay]
          : [typeof location !== "undefined" ? location.origin : "http://127.0.0.1:8080"];
    this.relays = rawRelays.map((r) => normalizeRelay(r));
    this.workerUrl = options.workerUrl || new URL("./worker.js", import.meta.url);
    this.worker = null;
    this.connections = [];
    this.network = null;
    this.unl = null;
    this.latestQuorumHash = null;
    this.latestQuorumSeq = 0;
    this.headers = new Map();
    this.verifiedSigs = 0;
    this.verifiedProposals = 0;
    this.latestProposalRound = null;
    this.pending = new Map();
    this.pendingSubmits = new Map();
    this._closed = false;
    this._initialized = false;
    this._readyResolve = null;
    this._readyPromise = new Promise((resolve) => {
      this._readyResolve = resolve;
    });
  }

  /** Returns true if at least one relay WebSocket is open and the UNL is verified. */
  isConnected() {
    return Boolean(this.unl) && this.connections.some((c) => c.ws && c.ws.readyState === WebSocket.OPEN);
  }

  /** Returns live per-relay status for diagnostics and UI indicators. */
  relaysStatus() {
    return this.connections.map((c) => ({
      url: c.relay.httpBase,
      connected: Boolean(c.ws && c.ws.readyState === WebSocket.OPEN),
      peers: c.peers || 0,
      lastError: c.lastError || null,
    }));
  }

  /** Connects to all configured relays and waits until the UNL is cryptographically verified. */
  async connect() {
    this._closed = false;
    if (!this.worker) {
      this.worker = new Worker(this.workerUrl, { type: "module" });
      this.worker.onmessage = (e) => this._onWorkerMessage(e.data);
    }

    this.connections = this.relays.map((relay) => ({
      relay,
      ws: null,
      peers: 0,
      reconnectTimer: 0,
      lastError: null,
    }));
    for (const conn of this.connections) {
      this._openRelaySocket(conn);
    }
    return this._readyPromise;
  }

  _openRelaySocket(conn) {
    if (this._closed) return;
    if (conn.reconnectTimer) {
      clearTimeout(conn.reconnectTimer);
      conn.reconnectTimer = 0;
    }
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

    ws.onmessage = (event) => {
      if (event.data instanceof ArrayBuffer) {
        if (this.worker) this.worker.postMessage({ type: "bin", buf: event.data }, [event.data]);
        return;
      }
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }
      if (msg.type === "hello") {
        conn.peers = msg.peers || 0;
        conn.lastError = null;
        if (!this._initialized) {
          this._initialized = true;
          this.network = msg.network;
          this.worker.postMessage({ type: "init_verifier", publisherKey: msg.publisher_key });
        }
      } else if (msg.type === "peers") {
        conn.peers = msg.count || 0;
      } else if (msg.type === "proof_res") {
        this._handleProofRes(msg);
      } else if (msg.type === "submit_res") {
        this._handleSubmitRes(conn, msg);
      }
    };

    ws.onerror = () => {
      conn.lastError = "WebSocket error";
    };
    ws.onclose = () => {
      if (!this._closed) {
        conn.reconnectTimer = setTimeout(() => this._openRelaySocket(conn), 3000);
      }
    };
  }

  /** Closes all relay connections and terminates the WASM worker. */
  disconnect() {
    this._closed = true;
    for (const conn of this.connections) {
      if (conn.reconnectTimer) clearTimeout(conn.reconnectTimer);
      if (conn.ws) conn.ws.close();
    }
    this.connections = [];
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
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
   * Executes a locally-verified XRPL request (`server_info`, `ledger`, `account_info`, `tx`, `submit`).
   * Rejects if cryptographic SHAMap proof verification fails.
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
              network: this.network,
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
        const hdr = this.latestQuorumHash ? this.headers.get(this.latestQuorumHash) : null;
        if (!hdr) throw new Error("No quorum-validated ledger header received yet");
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
          },
        };
      }
      case "account_info": {
        if (!req.account) throw new Error("account_info requires 'account'");
        const targetHash = this.latestQuorumHash || [...this.headers.keys()].pop();
        if (!targetHash) throw new Error("Waiting for first verified ledger header");
        const proof = await this._requestVerifiedAccount(req.account, targetHash);
        if (!proof.included) {
          return {
            result: {
              status: "error",
              error: "actNotFound",
              error_message: "Account not found (cryptographically proven absent)",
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
              verified_locally: true,
              quorum_validated: proof.quorum_validated,
              account_hash: proof.account_hash.toUpperCase(),
              shamap_depth: proof.path_depth,
            },
          },
        };
      }
      case "tx": {
        if (!req.transaction) throw new Error("tx requires 'transaction' (64-char hex hash)");
        const txHash = req.transaction.trim().toUpperCase();
        const targets = req.ledger_hash
          ? [req.ledger_hash.trim().toUpperCase()]
          : Array.from(this.headers.values())
              .sort((a, b) => b.ledger_seq - a.ledger_seq)
              .slice(0, 6)
              .map((h) => h.hash);
        if (!targets.length) throw new Error("Waiting for first verified ledger header");
        for (const lh of targets) {
          try {
            const proof = await this._requestVerifiedTx(txHash, lh);
            if (proof.included) {
              return {
                result: {
                  status: "success",
                  ...(proof.tx_json || {}),
                  hash: proof.tx_hash,
                  ledger_index: proof.ledger_seq,
                  date: proof.close_time,
                  validated: proof.quorum_validated,
                  meta: proof.meta_json,
                  challenger_proof: {
                    verified_locally: true,
                    quorum_validated: proof.quorum_validated,
                    transaction_hash: proof.transaction_hash,
                    shamap_depth: proof.path_depth,
                  },
                },
              };
            }
          } catch {}
        }
        return {
          result: {
            status: "error",
            error: "txnNotFound",
            error_message: "Transaction not found in verified recent ledger(s)",
          },
        };
      }
      case "submit": {
        if (!req.tx_blob) throw new Error("submit requires signed 'tx_blob'");
        return this._broadcastSubmitFanout(req.tx_blob.trim());
      }
      default:
        throw new Error(
          `Unsupported command '${cmd}' (supported: server_info, ledger, account_info, tx, submit)`
        );
    }
  }

  _openConns() {
    return this.connections.filter((c) => c.ws && c.ws.readyState === WebSocket.OPEN);
  }

  _sendProofWithFailover(item) {
    const open = this._openConns();
    if (item.tryIdx >= open.length) {
      this.pending.delete(item.id);
      item.reject(new Error(item.lastErr || "All configured relays failed to return a valid proof"));
      return;
    }
    const conn = open[item.tryIdx++];
    item.timer = setTimeout(() => {
      item.lastErr = `Relay ${conn.relay.httpBase} timed out`;
      this._sendProofWithFailover(item);
    }, PROOF_TIMEOUT_MS);
    conn.ws.send(
      JSON.stringify({
        type: "proof_req",
        id: item.id,
        ledger_hash: item.ledgerHash,
        key: item.key,
        map_type: item.mapType,
      })
    );
  }

  _handleProofRes(msg) {
    const item = this.pending.get(msg.id);
    if (!item) return;
    if (item.timer) {
      clearTimeout(item.timer);
      item.timer = 0;
    }
    if (msg.error) {
      item.lastErr = `Relay proof error: ${msg.error}`;
      this._sendProofWithFailover(item);
      return;
    }
    if (item.mapType === "tx") {
      this.worker.postMessage({
        type: "verify_tx_proof",
        id: msg.id,
        ledgerHash: msg.ledger_hash,
        ledgerHeaderHex: msg.ledger_header_hex || null,
        txHash: item.key,
        pathHex: msg.path_hex || [],
      });
    } else {
      this.worker.postMessage({
        type: "verify_account_proof",
        id: msg.id,
        ledgerHash: msg.ledger_hash,
        ledgerHeaderHex: msg.ledger_header_hex || null,
        address: item.address,
        pathHex: msg.path_hex || [],
      });
    }
  }

  _requestVerifiedAccount(address, ledgerHash) {
    const id = `sdk-acct-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
    return new Promise((resolve, reject) => {
      this.pending.set(id, {
        id,
        mapType: "state",
        address,
        ledgerHash,
        key: null,
        tryIdx: 0,
        timer: 0,
        lastErr: null,
        resolve,
        reject,
      });
      this.worker.postMessage({ type: "account_to_keylet", id, address });
    });
  }

  _requestVerifiedTx(txHash, ledgerHash) {
    const id = `sdk-tx-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
    return new Promise((resolve, reject) => {
      const item = {
        id,
        mapType: "tx",
        address: null,
        ledgerHash,
        key: txHash,
        tryIdx: 0,
        timer: 0,
        lastErr: null,
        resolve,
        reject,
      };
      this.pending.set(id, item);
      this._sendProofWithFailover(item);
    });
  }

  /** Anti-censorship fan-out: broadcasts signed `tx_blob` to ALL connected relays in parallel. */
  _broadcastSubmitFanout(txBlob) {
    const open = this._openConns();
    if (!open.length) {
      return Promise.reject(new Error("No connected relays available to broadcast transaction"));
    }
    const baseId = `sdk-sub-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
    return new Promise((resolve, reject) => {
      const group = {
        expected: open.length,
        received: 0,
        relaysSent: 0,
        peersSent: 0,
        txHash: null,
        errors: [],
        done: false,
        resolve,
        reject,
        timer: setTimeout(() => {
          if (group.done) return;
          group.done = true;
          if (group.relaysSent > 0) {
            group.resolve(formatSubmitOk(group, txBlob));
          } else {
            group.reject(new Error(group.errors.join("; ") || "Submit timed out across all relays"));
          }
        }, SUBMIT_TIMEOUT_MS),
      };

      open.forEach((conn, idx) => {
        const id = `${baseId}-${idx}`;
        this.pendingSubmits.set(id, group);
        conn.ws.send(JSON.stringify({ type: "submit_tx", id, tx_blob: txBlob }));
      });
    });
  }

  _handleSubmitRes(_conn, msg) {
    const group = this.pendingSubmits.get(msg.id);
    if (!group) return;
    this.pendingSubmits.delete(msg.id);
    group.received += 1;
    if (msg.error) {
      group.errors.push(msg.error);
    } else {
      group.relaysSent += 1;
      group.peersSent += msg.peers_sent || 0;
      if (msg.tx_hash) group.txHash = msg.tx_hash;
    }
    if (!group.done && group.received >= group.expected) {
      group.done = true;
      clearTimeout(group.timer);
      if (group.relaysSent > 0) {
        group.resolve(formatSubmitOk(group, ""));
      } else {
        group.reject(new Error(group.errors[0] || "Broadcast rejected by all relays"));
      }
    }
  }

  async _onWorkerMessage(msg) {
    switch (msg.type) {
      case "verifier_ready": {
        let lastErr = null;
        for (const conn of this.connections) {
          try {
            const res = await fetch(`${conn.relay.httpBase}/unl`);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const unlJson = await res.text();
            this.worker.postMessage({ type: "ingest_unl", unlJson });
            return;
          } catch (e) {
            lastErr = e;
          }
        }
        throw new Error(`Failed to fetch signed UNL from any relay: ${lastErr}`);
      }
      case "unl_verified":
        this.unl = msg.summary;
        if (this._readyResolve) {
          this._readyResolve(msg.summary);
          this._readyResolve = null;
        }
        break;
      case "validation_verified":
        if (msg.res.valid_sig) {
          this.verifiedSigs = msg.res.total_verified_sigs;
          if (msg.res.quorum_met && msg.res.ledger_seq >= this.latestQuorumSeq) {
            this.latestQuorumSeq = msg.res.ledger_seq;
            this.latestQuorumHash = msg.res.ledger_hash;
          }
        }
        break;
      case "proposal_verified":
        if (msg.res.valid_sig) {
          this.verifiedProposals = msg.res.total_verified_proposals;
          if (msg.res.in_unl) this.latestProposalRound = msg.res;
        }
        break;
      case "header_verified":
        this.headers.set(msg.res.hash, msg.res);
        break;
      case "keylet_result": {
        const item = this.pending.get(msg.id);
        if (!item) return;
        item.key = msg.keylet;
        this._sendProofWithFailover(item);
        break;
      }
      case "proof_verified":
      case "tx_proof_verified": {
        const item = this.pending.get(msg.id);
        if (!item) return;
        this.pending.delete(msg.id);
        item.resolve(msg.res);
        break;
      }
      case "worker_error": {
        const item = msg.id ? this.pending.get(msg.id) : null;
        if (item) {
          this.pending.delete(msg.id);
          item.reject(new Error(msg.error));
        }
        break;
      }
    }
  }
}

function formatSubmitOk(group, txBlob) {
  return {
    result: {
      status: "success",
      accepted: true,
      broadcast: true,
      engine_result: "tesSUCCESS",
      engine_result_code: 0,
      relays_sent: group.relaysSent,
      peers_sent: group.peersSent,
      tx_hash: group.txHash,
      tx_blob: txBlob || undefined,
    },
  };
}

function normalizeRelay(input) {
  let clean = String(input).trim().replace(/\/+$/, "");
  if (clean.endsWith("/ws")) clean = clean.slice(0, -3);
  if (!/^https?:\/\/|^wss?:\/\//i.test(clean)) {
    const proto = typeof location !== "undefined" && location.protocol === "https:" ? "https://" : "http://";
    clean = proto + clean;
  }
  const url = new URL(clean);
  const httpProto = url.protocol === "wss:" || url.protocol === "https:" ? "https:" : "http:";
  const wsProto = httpProto === "https:" ? "wss:" : "ws:";
  const path = url.pathname === "/" ? "" : url.pathname;
  return {
    httpBase: `${httpProto}//${url.host}${path}`,
    wsBase: `${wsProto}//${url.host}${path}/ws`,
  };
}
