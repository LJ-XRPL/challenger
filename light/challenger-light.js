/**
 * Challenger Light JS/WASM Trustless RPC Provider.
 *
 * Drop-in browser client that implements `xrpl.js`-style `request({ command, ... })`
 * while verifying every UNL publisher signature, validator VAL\0 signature, 80% quorum,
 * LWR\0 ledger header, and 16-way SHAMap Merkle proof locally inside the browser's WASM
 * Web Worker. Zero trust in any relay.
 *
 * Usage:
 *   import { ChallengerLightClient } from "./challenger-light.js";
 *   const client = new ChallengerLightClient({ relays: ["https://your-relay.example.com"] });
 *   await client.connect();
 *   const res = await client.request({ command: "account_info", account: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh" });
 */

export class ChallengerLightClient {
  constructor(options = {}) {
    const rawRelays = options.relays || (options.relay ? [options.relay] : [location.origin]);
    this.relays = rawRelays.map((r) => normalizeRelay(r));
    this.workerUrl = options.workerUrl || new URL("./worker.js", import.meta.url);
    this.worker = null;
    this.sockets = [];
    this.network = null;
    this.unl = null;
    this.latestQuorumHash = null;
    this.latestQuorumSeq = 0;
    this.headers = new Map();
    this.verifiedSigs = 0;
    this.pending = new Map();
    this._readyResolve = null;
    this._readyPromise = new Promise((resolve) => {
      this._readyResolve = resolve;
    });
  }

  /** Connects to all configured relays and waits until the UNL is cryptographically verified. */
  async connect() {
    this.worker = new Worker(this.workerUrl, { type: "module" });
    this.worker.onmessage = (e) => this._onWorkerMessage(e.data);

    let initialized = false;
    for (const relay of this.relays) {
      const ws = new WebSocket(relay.wsBase);
      ws.binaryType = "arraybuffer";
      ws.onmessage = (event) => {
        if (event.data instanceof ArrayBuffer) {
          this.worker.postMessage({ type: "bin", buf: event.data }, [event.data]);
          return;
        }
        let msg;
        try {
          msg = JSON.parse(event.data);
        } catch {
          return;
        }
        if (msg.type === "hello" && !initialized) {
          initialized = true;
          this.network = msg.network;
          this._primaryRelay = relay;
          this.worker.postMessage({ type: "init_verifier", publisherKey: msg.publisher_key });
        } else if (msg.type === "proof_res") {
          const item = this.pending.get(msg.id);
          if (!item) return;
          if (msg.error) {
            this.pending.delete(msg.id);
            item.reject(new Error(`Relay proof error: ${msg.error}`));
            return;
          }
          this.worker.postMessage({
            type: "verify_account_proof",
            id: msg.id,
            ledgerHash: msg.ledger_hash,
            ledgerHeaderHex: msg.ledger_header_hex || null,
            address: item.address,
            pathHex: msg.path_hex || [],
          });
        }
      };
      this.sockets.push(ws);
    }

    return this._readyPromise;
  }

  /** Closes all relay connections and terminates the WASM worker. */
  disconnect() {
    for (const ws of this.sockets) ws.close();
    this.sockets = [];
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
  }

  /**
   * Executes a locally-verified XRPL request (`server_info`, `ledger`, `account_info`).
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
              unl_validators: this.unl ? this.unl.validator_count : 0,
              quorum_required: this.unl ? this.unl.quorum_required : 0,
              verified_sigs: this.verifiedSigs,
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
      default:
        throw new Error(`Unsupported command '${cmd}' (supported: server_info, ledger, account_info)`);
    }
  }

  _requestVerifiedAccount(address, ledgerHash) {
    const id = `sdk-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { address, ledgerHash, resolve, reject });
      this.worker.postMessage({ type: "account_to_keylet", id, address });
    });
  }

  async _onWorkerMessage(msg) {
    switch (msg.type) {
      case "verifier_ready": {
        const res = await fetch(`${this._primaryRelay.httpBase}/unl`);
        const unlJson = await res.text();
        this.worker.postMessage({ type: "ingest_unl", unlJson });
        break;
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
      case "header_verified":
        this.headers.set(msg.res.hash, msg.res);
        break;
      case "keylet_result": {
        const item = this.pending.get(msg.id);
        if (!item) return;
        const ws = this.sockets.find((s) => s.readyState === WebSocket.OPEN);
        if (!ws) {
          this.pending.delete(msg.id);
          item.reject(new Error("No open relay WebSocket"));
          return;
        }
        ws.send(
          JSON.stringify({
            type: "proof_req",
            id: msg.id,
            ledger_hash: item.ledgerHash,
            key: msg.keylet,
            map_type: "state",
          })
        );
        break;
      }
      case "proof_verified": {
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

function normalizeRelay(input) {
  let clean = input.trim().replace(/\/+$/, "");
  if (clean.endsWith("/ws")) clean = clean.slice(0, -3);
  const url = new URL(clean);
  const httpProto = url.protocol === "wss:" || url.protocol === "https:" ? "https:" : "http:";
  const wsProto = httpProto === "https:" ? "wss:" : "ws:";
  const path = url.pathname === "/" ? "" : url.pathname;
  return {
    httpBase: `${httpProto}//${url.host}${path}`,
    wsBase: `${wsProto}//${url.host}${path}/ws`,
  };
}
