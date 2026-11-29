const SAMPLE_ACCOUNTS = {
  mainnet: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
  testnet: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
  devnet: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
};

const el = (id) => document.getElementById(id);

const state = {
  relayHttp: "",
  relayWs: "",
  ws: null,
  reconnectTimer: 0,
  network: "—",
  peers: 0,
  unl: null,
  headersByHash: new Map(),
  latestQuorumHash: null,
  latestQuorumSeq: 0,
  latestSeenSeq: 0,
  latestLedgerHash: null,
  lastSigUs: 0,
  totalVerifiedSigs: 0,
  pendingLookups: new Map(),
  recentQuorums: [],
  feed: [],
};

const worker = new Worker("./worker.js", { type: "module" });

function defaultRelayBase() {
  const q = new URLSearchParams(location.search).get("relay");
  const saved = localStorage.getItem("challenger_relay_url");
  const raw = (q || saved || "").trim();
  if (raw) {
    return normalizeRelayBase(raw);
  }
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const httpBase = `${location.protocol}//${location.host}`;
  const wsBase = `${proto}//${location.host}/ws`;
  return { httpBase, wsBase, display: location.host };
}

function normalizeRelayBase(input) {
  let clean = input.replace(/\/+$/, "");
  if (clean.endsWith("/ws")) clean = clean.slice(0, -3);
  if (!/^https?:\/\/|^wss?:\/\//i.test(clean)) {
    const scheme = location.protocol === "https:" ? "https://" : "http://";
    clean = scheme + clean;
  }
  const url = new URL(clean);
  const httpProto = url.protocol === "wss:" || url.protocol === "https:" ? "https:" : "http:";
  const wsProto = httpProto === "https:" ? "wss:" : "ws:";
  const httpBase = `${httpProto}//${url.host}${url.pathname === "/" ? "" : url.pathname}`;
  const wsBase = `${wsProto}//${url.host}${url.pathname === "/" ? "" : url.pathname}/ws`;
  return { httpBase, wsBase, display: url.host };
}

function setStatus(label, ok) {
  el("conn-status").textContent = label;
  el("conn-dot").dataset.state = ok ? "ok" : "wait";
}

function pushFeed(line) {
  const ts = new Date().toISOString().slice(11, 19);
  state.feed.unshift(`${ts}  ${line}`);
  if (state.feed.length > 24) state.feed.length = 24;
  el("feed").textContent = state.feed.join("\n");
}

function shortHex(h) {
  return h ? `${h.slice(0, 8)}…${h.slice(-6)}` : "—";
}

function updateQuorumUI(res) {
  state.totalVerifiedSigs = res.total_verified_sigs;
  el("sig-count").textContent = state.totalVerifiedSigs.toLocaleString();
  el("sig-speed").textContent = `${state.lastSigUs} µs / sig`;

  if (res.ledger_seq >= state.latestSeenSeq) {
    state.latestSeenSeq = res.ledger_seq;
    state.latestLedgerHash = res.ledger_hash;
    el("ledger-seq").textContent = `#${res.ledger_seq.toLocaleString()}`;
    el("ledger-hash").textContent = shortHex(res.ledger_hash);

    const req = res.quorum_required || 1;
    const pct = Math.min(100, Math.round((res.quorum_count / req) * 100));
    el("quorum-ratio").textContent = `${res.quorum_count} / ${res.quorum_required}`;
    el("quorum-bar").style.width = `${pct}%`;
    el("quorum-state").textContent = res.quorum_met
      ? "QUORUM AGREED · RETURN PASS CLOSED"
      : "COLLECTING VALIDATIONS";
    el("quorum-bar").dataset.met = res.quorum_met ? "1" : "0";
  }

  if (res.quorum_met && res.ledger_seq > state.latestQuorumSeq) {
    state.latestQuorumSeq = res.ledger_seq;
    state.latestQuorumHash = res.ledger_hash;
    el("verify-btn").disabled = false;
    pushFeed(`QUORUM #${res.ledger_seq} (${res.quorum_count}/${res.quorum_required}) ${shortHex(res.ledger_hash)}`);
  }
}

worker.onmessage = (event) => {
  const msg = event.data;
  switch (msg.type) {
    case "verifier_ready":
      pushFeed(`WASM verifier ready (${msg.ms} ms)`);
      fetchAndVerifyUnl();
      break;

    case "unl_verified":
      state.unl = msg.summary;
      el("unl-status").textContent =
        `UNL #${msg.summary.sequence} · ${msg.summary.validator_count} validators (quorum ${msg.summary.quorum_required}) · verified in ${msg.ms} ms`;
      pushFeed(
        `UNL #${msg.summary.sequence} cryptographically verified (${msg.summary.validator_count} validators, ${msg.ms} ms)`
      );
      break;

    case "validation_verified":
      state.lastSigUs = msg.us;
      if (msg.res.valid_sig) {
        updateQuorumUI(msg.res);
      }
      break;

    case "header_verified": {
      const h = msg.res;
      state.headersByHash.set(h.hash, h);
      if (h.ledger_seq >= state.latestQuorumSeq) {
        el("account-root").textContent = shortHex(h.account_hash);
        el("verify-btn").disabled = false;
        if (!state.latestQuorumHash) {
          state.latestQuorumHash = h.hash;
          state.latestQuorumSeq = h.ledger_seq;
        }
      }
      pushFeed(
        `HEADER #${h.ledger_seq} LWR\\0 hash ok (${msg.us} µs)${h.parent_linked ? " · chained" : ""}`
      );
      break;
    }

    case "keylet_result": {
      const pending = state.pendingLookups.get(msg.id);
      if (!pending || !state.ws || state.ws.readyState !== WebSocket.OPEN) return;
      const targetHash = state.latestQuorumHash || state.latestLedgerHash;
      if (!targetHash) {
        renderProofError("Waiting for first verified ledger header…");
        state.pendingLookups.delete(msg.id);
        return;
      }
      pending.keylet = msg.keylet;
      pending.ledgerHash = targetHash;
      el("proof-out").innerHTML = `<p class="mono muted">Requesting SHAMap Merkle proof for ${shortHex(msg.keylet)} from relay…</p>`;
      state.ws.send(
        JSON.stringify({
          type: "proof_req",
          id: msg.id,
          ledger_hash: targetHash,
          key: msg.keylet,
          map_type: "state",
        })
      );
      break;
    }

    case "proof_verified": {
      state.pendingLookups.delete(msg.id);
      renderProofSuccess(msg.res, msg.ms);
      pushFeed(
        `PROOF OK ${msg.res.address.slice(0, 10)}… depth=${msg.res.path_depth} (${msg.ms} ms local WASM)`
      );
      break;
    }

    case "worker_error":
      if (msg.id && state.pendingLookups.has(msg.id)) {
        state.pendingLookups.delete(msg.id);
        renderProofError(msg.error);
      }
      pushFeed(`WASM ERR: ${msg.error}`);
      break;
  }
};

async function fetchAndVerifyUnl() {
  try {
    const res = await fetch(`${state.relayHttp}/unl`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const unlJson = await res.text();
    worker.postMessage({ type: "ingest_unl", unlJson });
  } catch (e) {
    el("unl-status").textContent = `UNL fetch failed: ${e.message}`;
    pushFeed(`UNL fetch error: ${e.message}`);
  }
}

function connectRelay(cfg) {
  if (state.ws) {
    state.ws.onclose = null;
    state.ws.close();
  }
  clearTimeout(state.reconnectTimer);
  state.relayHttp = cfg.httpBase;
  state.relayWs = cfg.wsBase;
  el("relay-host").textContent = cfg.display;
  el("relay-input").value = cfg.httpBase;
  setStatus("CONNECTING", false);

  const ws = new WebSocket(cfg.wsBase);
  ws.binaryType = "arraybuffer";
  state.ws = ws;

  ws.onopen = () => {
    setStatus("LIVE", true);
    pushFeed(`Connected to relay ${cfg.display}`);
  };

  ws.onmessage = (event) => {
    if (event.data instanceof ArrayBuffer) {
      const buf = event.data;
      worker.postMessage({ type: "bin", buf }, [buf]);
      return;
    }
    let msg;
    try {
      msg = JSON.parse(event.data);
    } catch {
      return;
    }
    switch (msg.type) {
      case "hello":
        state.network = msg.network;
        state.peers = msg.peers;
        el("network-badge").textContent = msg.network.toUpperCase();
        el("peer-count").textContent = `${msg.peers} hub${msg.peers === 1 ? "" : "s"}`;
        if (!el("addr-input").value) {
          el("addr-input").placeholder = SAMPLE_ACCOUNTS[msg.network] || SAMPLE_ACCOUNTS.testnet;
        }
        worker.postMessage({ type: "init_verifier", publisherKey: msg.publisher_key });
        break;

      case "peers":
        state.peers = msg.count;
        el("peer-count").textContent = `${msg.count} hub${msg.count === 1 ? "" : "s"}`;
        break;

      case "manifest":
        worker.postMessage({ type: "manifest", rawHex: msg.raw_hex });
        break;

      case "validation":
        worker.postMessage({ type: "validation", rawHex: msg.raw_hex });
        break;

      case "ledger_header":
        worker.postMessage({ type: "ledger_header", rawHex: msg.raw_hex });
        break;

      case "proof_res": {
        const pending = state.pendingLookups.get(msg.id);
        if (!pending) return;
        if (msg.error) {
          state.pendingLookups.delete(msg.id);
          renderProofError(`Peer returned error: ${msg.error}`);
          return;
        }
        worker.postMessage({
          type: "verify_account_proof",
          id: msg.id,
          ledgerHash: msg.ledger_hash,
          ledgerHeaderHex: msg.ledger_header_hex || null,
          address: pending.address,
          pathHex: msg.path_hex || [],
        });
        break;
      }

      case "error":
        pushFeed(`RELAY ERR: ${msg.message}`);
        break;
    }
  };

  ws.onclose = () => {
    setStatus("RECONNECTING", false);
    state.reconnectTimer = setTimeout(() => connectRelay(cfg), 3000);
  };

  ws.onerror = () => {
    setStatus("ERROR", false);
  };
}

function requestAccountProof(address) {
  const addr = address.trim();
  if (!addr) return;
  const id = `p-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
  state.pendingLookups.set(id, { address: addr });
  worker.postMessage({ type: "account_to_keylet", id, address: addr });
}

function renderProofSuccess(res, ms) {
  const badge = res.quorum_validated
    ? "VERIFIED · QUORUM-SIGNED ROOT · 0 BYTES TRUSTED"
    : "MERKLE PATH VERIFIED AGAINST HEADER (AWAITING QUORUM)";

  const body = res.included
    ? `
      <div class="proof-balance">${res.balance_xrp ?? "0"} <span>XRP</span></div>
      <dl class="kv">
        <div><dt>Account</dt><dd>${res.address}</dd></div>
        <div><dt>Sequence</dt><dd>${res.sequence ?? "—"}</dd></div>
        <div><dt>Owner count</dt><dd>${res.owner_count ?? 0}</dd></div>
        <div><dt>Ledger</dt><dd>#${res.ledger_seq.toLocaleString()} (${shortHex(res.ledger_hash)})</dd></div>
        <div><dt>Account root</dt><dd>${shortHex(res.account_hash)}</dd></div>
        <div><dt>SHAMap depth</dt><dd>${res.path_depth} nodes hashed in ${ms} ms (WASM)</dd></div>
      </dl>
    `
    : `
      <div class="proof-balance">UNFUNDED <span>(PROVEN ABSENT)</span></div>
      <dl class="kv">
        <div><dt>Account</dt><dd>${res.address}</dd></div>
        <div><dt>Ledger</dt><dd>#${res.ledger_seq.toLocaleString()}</dd></div>
        <div><dt>Exclusion depth</dt><dd>${res.path_depth} nodes hashed in ${ms} ms (WASM)</dd></div>
      </dl>
    `;

  el("proof-out").innerHTML = `
    <div class="proof-card ok">
      <div class="proof-badge">${badge}</div>
      ${body}
    </div>
  `;
}

function renderProofError(err) {
  el("proof-out").innerHTML = `
    <div class="proof-card err">
      <div class="proof-badge">VERIFICATION FAILED</div>
      <p class="mono">${err}</p>
    </div>
  `;
}

el("proof-form").addEventListener("submit", (e) => {
  e.preventDefault();
  requestAccountProof(el("addr-input").value);
});

el("sample-btn").addEventListener("click", () => {
  const sample = SAMPLE_ACCOUNTS[state.network] || SAMPLE_ACCOUNTS.testnet;
  el("addr-input").value = sample;
  requestAccountProof(sample);
});

el("relay-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const val = el("relay-input").value.trim();
  if (!val) {
    localStorage.removeItem("challenger_relay_url");
    connectRelay(defaultRelayBase());
    return;
  }
  try {
    const cfg = normalizeRelayBase(val);
    localStorage.setItem("challenger_relay_url", cfg.httpBase);
    connectRelay(cfg);
  } catch (err) {
    pushFeed(`Invalid relay URL: ${err.message}`);
  }
});

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("./sw.js").catch(() => {});
}

connectRelay(defaultRelayBase());
