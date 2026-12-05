import init, {
  LightVerifier,
  account_to_keylet,
  pay_generate_wallet,
  pay_wallet_from_seed,
  pay_sign_handle_claim,
  pay_verify_handle_claim,
  pay_build_and_sign_xrp_payment,
} from "./pkg/xrpl_light_wasm.js";

let initP = null;
let verifier = null;
let msgQueue = Promise.resolve();

function ensureInit() {
  return (initP ??= init());
}

async function handleMessage(msg) {
  try {
    await ensureInit();
    switch (msg.type) {
      case "init_verifier": {
        const t0 = performance.now();
        verifier = new LightVerifier(msg.publisherKey);
        self.postMessage({
          type: "verifier_ready",
          ms: +(performance.now() - t0).toFixed(2),
        });
        break;
      }
      case "ingest_unl": {
        if (!verifier) throw new Error("verifier not initialized");
        const t0 = performance.now();
        const rippleEpoch = Math.floor(Date.now() / 1000) - 946684800;
        const summary = JSON.parse(verifier.ingest_unl(msg.unlJson, rippleEpoch));
        self.postMessage({
          type: "unl_verified",
          id: msg.id || null,
          summary,
          ms: +(performance.now() - t0).toFixed(2),
        });
        break;
      }
      case "bin": {
        if (!verifier) return;
        const view = new Uint8Array(msg.buf);
        if (view.length < 2) return;
        const tag = view[0];
        const payload = view.subarray(1);
        if (tag === 0x01) {
          const t0 = performance.now();
          const rippleEpoch = Math.floor(Date.now() / 1000) - 946684800;
          const rawJson =
            typeof verifier.verify_validation_bytes_at === "function"
              ? verifier.verify_validation_bytes_at(payload, rippleEpoch)
              : verifier.verify_validation_bytes(payload);
          const res = JSON.parse(rawJson);
          const us = Math.round((performance.now() - t0) * 1000);
          self.postMessage({ type: "validation_verified", res, us });
        } else if (tag === 0x02) {
          verifier.ingest_manifest_bytes(payload);
        } else if (tag === 0x03) {
          const t0 = performance.now();
          const res = JSON.parse(verifier.verify_ledger_header_bytes(payload));
          const us = Math.round((performance.now() - t0) * 1000);
          self.postMessage({ type: "header_verified", res, us });
        } else if (tag === 0x04) {
          const t0 = performance.now();
          const res = JSON.parse(verifier.verify_proposal_bytes(payload));
          const us = Math.round((performance.now() - t0) * 1000);
          self.postMessage({ type: "proposal_verified", res, us });
        }
        break;
      }
      case "manifest": {
        if (!verifier) return;
        verifier.ingest_manifest(msg.rawHex);
        break;
      }
      case "validation": {
        if (!verifier) return;
        const t0 = performance.now();
        const rippleEpoch = Math.floor(Date.now() / 1000) - 946684800;
        const rawJson =
          typeof verifier.verify_validation_at === "function"
            ? verifier.verify_validation_at(msg.rawHex, rippleEpoch)
            : verifier.verify_validation(msg.rawHex);
        const res = JSON.parse(rawJson);
        const us = Math.round((performance.now() - t0) * 1000);
        self.postMessage({ type: "validation_verified", res, us });
        break;
      }
      case "ledger_header": {
        if (!verifier) return;
        const t0 = performance.now();
        const res = JSON.parse(verifier.verify_ledger_header(msg.rawHex));
        const us = Math.round((performance.now() - t0) * 1000);
        self.postMessage({ type: "header_verified", res, us });
        break;
      }
      case "account_to_keylet": {
        const keylet = account_to_keylet(msg.address);
        self.postMessage({ type: "keylet_result", id: msg.id, address: msg.address, keylet });
        break;
      }
      case "verify_account_proof": {
        if (!verifier) throw new Error("verifier not initialized");
        const t0 = performance.now();
        const res = JSON.parse(
          verifier.verify_account_proof(
            msg.ledgerHash,
            msg.ledgerHeaderHex || null,
            msg.address,
            JSON.stringify(msg.pathHex)
          )
        );
        const ms = +(performance.now() - t0).toFixed(2);
        self.postMessage({ type: "proof_verified", id: msg.id, res, ms });
        break;
      }
      case "verify_state_proof": {
        if (!verifier) throw new Error("verifier not initialized");
        if (typeof verifier.verify_state_proof !== "function") {
          throw new Error("verify_state_proof not available in WASM build");
        }
        const t0 = performance.now();
        const res = JSON.parse(
          verifier.verify_state_proof(
            msg.ledgerHash,
            msg.ledgerHeaderHex || null,
            msg.keyHex,
            JSON.stringify(msg.pathHex)
          )
        );
        const ms = +(performance.now() - t0).toFixed(2);
        self.postMessage({ type: "state_proof_verified", id: msg.id, res, ms });
        break;
      }
      case "verify_tx_proof": {
        if (!verifier) throw new Error("verifier not initialized");
        const t0 = performance.now();
        const res = JSON.parse(
          verifier.verify_tx_proof(
            msg.ledgerHash,
            msg.ledgerHeaderHex || null,
            msg.txHash,
            JSON.stringify(msg.pathHex)
          )
        );
        if (res && typeof res === "object") {
          if (res.verified === undefined) res.verified = true;
          if (res.exists === undefined && typeof res.included === "boolean") {
            res.exists = res.included;
          }
        }
        const ms = +(performance.now() - t0).toFixed(2);
        self.postMessage({ type: "tx_proof_verified", id: msg.id, res, ms });
        break;
      }
      case "pay_generate_wallet": {
        const res = JSON.parse(pay_generate_wallet());
        self.postMessage({ type: "pay_result", id: msg.id, res });
        break;
      }
      case "pay_wallet_from_seed": {
        const res = JSON.parse(pay_wallet_from_seed(String(msg.seedHex || "")));
        self.postMessage({ type: "pay_result", id: msg.id, res });
        break;
      }
      case "pay_sign_handle_claim": {
        const res = JSON.parse(
          pay_sign_handle_claim(
            String(msg.seedHex || ""),
            String(msg.handle || ""),
            BigInt(msg.timestamp)
          )
        );
        self.postMessage({ type: "pay_result", id: msg.id, res });
        break;
      }
      case "pay_verify_handle_claim": {
        const ok = Boolean(
          pay_verify_handle_claim(
            String(msg.pubKeyHex || ""),
            String(msg.address || ""),
            String(msg.handle || ""),
            BigInt(msg.timestamp),
            String(msg.sigHex || "")
          )
        );
        self.postMessage({ type: "pay_result", id: msg.id, res: { valid: ok } });
        break;
      }
      case "pay_build_and_sign_xrp_payment": {
        const res = JSON.parse(
          pay_build_and_sign_xrp_payment(
            String(msg.seedHex || ""),
            String(msg.destination || ""),
            String(msg.amountDrops || ""),
            Number(msg.sequence),
            String(msg.feeDrops || ""),
            Number(msg.lastLedgerSeq),
            msg.memo ? String(msg.memo) : null
          )
        );
        self.postMessage({ type: "pay_result", id: msg.id, res });
        break;
      }
    }
  } catch (err) {
    self.postMessage({
      type: "worker_error",
      id: msg.id || null,
      error: String(err),
    });
  }
}

self.onmessage = (event) => {
  const msg = event.data;
  msgQueue = msgQueue.then(() => handleMessage(msg));
};
