import init, { LightVerifier, account_to_keylet } from "./pkg/xrpl_light_wasm.js";

let ready = false;
let verifier = null;

async function ensureInit() {
  if (!ready) {
    await init();
    ready = true;
  }
}

self.onmessage = async (event) => {
  const msg = event.data;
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
          summary,
          ms: +(performance.now() - t0).toFixed(2),
        });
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
        const res = JSON.parse(verifier.verify_validation(msg.rawHex));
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
    }
  } catch (err) {
    self.postMessage({
      type: "worker_error",
      id: msg.id || null,
      error: String(err),
    });
  }
};
