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
  recentLedgers: [],
  verifiedHistory: [],
  feed: [],
  feedPaused: false,
  deferredPrompt: null,
};

const worker = new Worker("./worker.js", { type: "module" });

/* ---------- Navigation Tabs ---------- */
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.tab;
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${target}`));
  });
});

/* ---------- PWA Install Detection & Native Prompt ---------- */
const isStandalone =
  window.matchMedia("(display-mode: standalone)").matches ||
  window.navigator.standalone === true;
const isIos = /iphone|ipad|ipod/i.test(navigator.userAgent);

function updateInstallUI() {
  const topBtn = el("install-top-btn");
  const banner = el("pwa-banner");
  const nodeBtn = el("install-node-btn");
  const stateDesc = el("pwa-state-desc");

  if (isStandalone) {
    topBtn.textContent = "PWA Active";
    topBtn.classList.add("installed");
    topBtn.disabled = true;
    banner.classList.add("hidden");
    nodeBtn.textContent = "Running as Installed PWA ✓";
    nodeBtn.disabled = true;
    stateDesc.textContent = "Challenger Light is installed and running standalone on your device.";
    return;
  }

  if (localStorage.getItem("challenger_banner_dismissed") === "1") {
    banner.classList.add("hidden");
  }
  if (isIos) {
    el("pwa-banner-sub").textContent = "Tap Install for 2-step Safari Home Screen setup";
  }
}

window.addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  state.deferredPrompt = e;
  el("pwa-banner-sub").textContent = "Ready for 1-tap native install on this device";
});

window.addEventListener("appinstalled", () => {
  state.deferredPrompt = null;
  el("install-top-btn").textContent = "PWA Active";
  el("install-top-btn").classList.add("installed");
  el("pwa-banner").classList.add("hidden");
  pushFeed("PWA installed to home screen");
});

async function triggerInstall() {
  if (isStandalone) return;
  if (state.deferredPrompt) {
    state.deferredPrompt.prompt();
    const { outcome } = await state.deferredPrompt.userChoice;
    state.deferredPrompt = null;
    if (outcome === "accepted") {
      el("pwa-banner").classList.add("hidden");
    }
    return;
  }

  // Show clean native-style install sheet for iOS Safari / desktop browsers
  const steps = el("sheet-steps");
  if (isIos) {
    steps.innerHTML = `
      <li><span class="step-num">1</span><span>Tap the <strong>Share</strong> button (square with arrow ↑) in Safari's bottom bar.</span></li>
      <li><span class="step-num">2</span><span>Scroll down and tap <strong>Add to Home Screen</strong>.</span></li>
      <li><span class="step-num">3</span><span>Launch <strong>Challenger</strong> from your Home Screen for full-screen mode.</span></li>
    `;
  } else {
    steps.innerHTML = `
      <li><span class="step-num">1</span><span>Open your browser menu (<strong>⋮</strong> in Chrome/Edge or <strong>Share</strong> in Safari).</span></li>
      <li><span class="step-num">2</span><span>Select <strong>Install App</strong> or <strong>Add to Home Screen</strong>.</span></li>
    `;
  }
  el("install-sheet").classList.add("open");
}

el("install-top-btn").addEventListener("click", triggerInstall);
el("install-banner-btn").addEventListener("click", triggerInstall);
el("install-node-btn").addEventListener("click", triggerInstall);
el("dismiss-banner-btn").addEventListener("click", () => {
  localStorage.setItem("challenger_banner_dismissed", "1");
  el("pwa-banner").classList.add("hidden");
});
el("close-sheet-btn").addEventListener("click", () => el("install-sheet").classList.remove("open"));
el("sheet-action-btn").addEventListener("click", () => el("install-sheet").classList.remove("open"));
el("install-sheet").addEventListener("click", (e) => {
  if (e.target === el("install-sheet")) el("install-sheet").classList.remove("open");
});

updateInstallUI();

/* ---------- Relay URL Helpers ---------- */
function defaultRelayBase() {
  const q = new URLSearchParams(location.search).get("relay");
  const saved = localStorage.getItem("challenger_relay_url");
  const raw = (q || saved || "").trim();
  if (raw) return normalizeRelayBase(raw);
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  return {
    httpBase: `${location.protocol}//${location.host}`,
    wsBase: `${proto}//${location.host}/ws`,
    display: location.host,
  };
}

function normalizeRelayBase(input) {
  let clean = input.replace(/\/+$/, "");
  if (clean.endsWith("/ws")) clean = clean.slice(0, -3);
  if (!/^https?:\/\/|^wss?:\/\//i.test(clean)) {
    clean = (location.protocol === "https:" ? "https://" : "http://") + clean;
  }
  const url = new URL(clean);
  const httpProto = url.protocol === "wss:" || url.protocol === "https:" ? "https:" : "http:";
  const wsProto = httpProto === "https:" ? "wss:" : "ws:";
  const path = url.pathname === "/" ? "" : url.pathname;
  return {
    httpBase: `${httpProto}//${url.host}${path}`,
    wsBase: `${wsProto}//${url.host}${path}/ws`,
    display: url.host,
  };
}

function setStatus(label, ok) {
  el("conn-status").textContent = label;
  el("conn-dot").dataset.state = ok ? "ok" : "wait";
}

function pushFeed(line) {
  const ts = new Date().toISOString().slice(11, 19);
  state.feed.unshift(`${ts}  ${line}`);
  if (state.feed.length > 80) state.feed.length = 80;
  if (!state.feedPaused) {
    el("feed").textContent = state.feed.join("\n");
  }
}

function shortHex(h) {
  return h ? `${h.slice(0, 8)}…${h.slice(-6)}` : "—";
}

/* ---------- Quorum Matrix & Recent Ledgers ---------- */
function renderDotMatrix(total, lit) {
  const box = el("dot-matrix");
  if (!total) return;
  if (box.childElementCount !== total) {
    box.innerHTML = "";
    for (let i = 0; i < total; i++) {
      const d = document.createElement("div");
      d.className = "vdot";
      box.appendChild(d);
    }
  }
  const children = box.children;
  for (let i = 0; i < total; i++) {
    children[i].classList.toggle("on", i < lit);
  }
}

function renderRecentLedgers() {
  const box = el("recent-ledgers");
  if (!state.recentLedgers.length) return;
  box.innerHTML = state.recentLedgers
    .map(
      (l) => `
      <div class="list-row">
        <span><strong>#${l.seq.toLocaleString()}</strong> · ${shortHex(l.hash)}</span>
        <span style="color:var(--ok);">${l.quorum}</span>
      </div>`
    )
    .join("");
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
    const total = state.unl ? state.unl.validator_count : req;
    const pct = Math.min(100, Math.round((res.quorum_count / req) * 100));
    el("quorum-ratio").textContent = `${res.quorum_count} / ${res.quorum_required} req`;
    el("quorum-bar").style.width = `${pct}%`;
    el("quorum-bar").dataset.met = res.quorum_met ? "1" : "0";
    el("quorum-state").textContent = res.quorum_met ? "QUORUM AGREED" : "COLLECTING SIGS";
    renderDotMatrix(total, res.quorum_count);
  }

  if (res.quorum_met && res.ledger_seq > state.latestQuorumSeq) {
    state.latestQuorumSeq = res.ledger_seq;
    state.latestQuorumHash = res.ledger_hash;
    el("verify-btn").disabled = false;
    state.recentLedgers.unshift({
      seq: res.ledger_seq,
      hash: res.ledger_hash,
      quorum: `${res.quorum_count}/${state.unl ? state.unl.validator_count : res.quorum_required} ✓`,
    });
    if (state.recentLedgers.length > 6) state.recentLedgers.length = 6;
    renderRecentLedgers();
    pushFeed(`QUORUM #${res.ledger_seq} (${res.quorum_count}/${res.quorum_required}) ${shortHex(res.ledger_hash)}`);
  }
}

/* ---------- Worker Bridge ---------- */
worker.onmessage = (event) => {
  const msg = event.data;
  switch (msg.type) {
    case "verifier_ready":
      pushFeed(`WASM verifier ready (${msg.ms} ms)`);
      fetchAndVerifyUnl();
      break;

    case "unl_verified":
      state.unl = msg.summary;
      renderDotMatrix(msg.summary.validator_count, 0);
      el("unl-status").textContent =
        `UNL #${msg.summary.sequence} · ${msg.summary.validator_count} validators (80% = ${msg.summary.quorum_required}) · verified locally in ${msg.ms} ms`;
      pushFeed(`UNL #${msg.summary.sequence} verified (${msg.summary.validator_count} validators, ${msg.ms} ms)`);
      break;

    case "validation_verified":
      state.lastSigUs = msg.us;
      if (msg.res.valid_sig) updateQuorumUI(msg.res);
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
      pushFeed(`HEADER #${h.ledger_seq} LWR\\0 ok (${msg.us} µs)${h.parent_linked ? " · chained" : ""}`);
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
      el("proof-out").innerHTML = `<div class="card"><span class="mono muted" style="font-size:0.75rem;">Requesting 16-way SHAMap proof for ${shortHex(msg.keylet)}…</span></div>`;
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
      addVerifiedHistory(msg.res);
      pushFeed(`PROOF OK ${msg.res.address.slice(0, 10)}… depth=${msg.res.path_depth} (${msg.ms} ms WASM)`);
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
        worker.postMessage({ type: "init_verifier", publisherKey: msg.publisher_key });
        break;
      case "peers":
        state.peers = msg.count;
        el("peer-count").textContent = `${msg.count} hub${msg.count === 1 ? "" : "s"}`;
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
  ws.onerror = () => setStatus("ERROR", false);
}

/* ---------- Verify Account UI ---------- */
function requestAccountProof(address) {
  const addr = address.trim();
  if (!addr) return;
  const id = `p-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
  state.pendingLookups.set(id, { address: addr });
  worker.postMessage({ type: "account_to_keylet", id, address: addr });
}

function renderProofSuccess(res, ms) {
  const checks = `
    <div class="checks">
      <div class="check-pill">UNL Publisher ✓</div>
      <div class="check-pill">${res.quorum_validated ? "80% Quorum ✓" : "Header LWR\\0 ✓"}</div>
      <div class="check-pill">SHAMap Depth ${res.path_depth} ✓</div>
      <div class="check-pill">${ms} ms Local WASM</div>
    </div>
  `;

  const body = res.included
    ? `
      <div class="proof-balance">${res.balance_xrp ?? "0"} <span>XRP</span></div>
      ${checks}
      <dl class="kv">
        <div><dt>Account</dt><dd>${res.address}</dd></div>
        <div><dt>Sequence</dt><dd>${res.sequence ?? "—"}</dd></div>
        <div><dt>Owner count</dt><dd>${res.owner_count ?? 0}</dd></div>
        <div><dt>Ledger</dt><dd>#${res.ledger_seq.toLocaleString()}</dd></div>
        <div><dt>Account root</dt><dd>${shortHex(res.account_hash)}</dd></div>
      </dl>
    `
    : `
      <div class="proof-balance">UNFUNDED <span>ABSENT</span></div>
      ${checks}
      <dl class="kv">
        <div><dt>Account</dt><dd>${res.address}</dd></div>
        <div><dt>Ledger</dt><dd>#${res.ledger_seq.toLocaleString()}</dd></div>
      </dl>
    `;

  el("proof-out").innerHTML = `
    <div class="proof-result">
      <span class="badge ok">CRYPTOGRAPHICALLY VERIFIED · 0 BYTES TRUSTED</span>
      ${body}
    </div>
  `;
}

function renderProofError(err) {
  el("proof-out").innerHTML = `
    <div class="proof-result err">
      <span class="badge" style="color:var(--err);">VERIFICATION FAILED</span>
      <p class="mono" style="margin:0.6rem 0 0;font-size:0.75rem;">${err}</p>
    </div>
  `;
}

function addVerifiedHistory(res) {
  state.verifiedHistory = state.verifiedHistory.filter((x) => x.address !== res.address);
  state.verifiedHistory.unshift({
    address: res.address,
    balance: res.included ? `${res.balance_xrp} XRP` : "Unfunded",
  });
  if (state.verifiedHistory.length > 5) state.verifiedHistory.length = 5;
  el("history-card").style.display = "block";
  el("verified-history").innerHTML = state.verifiedHistory
    .map(
      (item) => `
      <button type="button" class="list-row" style="width:100%;cursor:pointer;color:var(--text);" data-reverify="${item.address}">
        <span>${item.address.slice(0, 14)}…</span>
        <span style="color:var(--ok);">${item.balance}</span>
      </button>`
    )
    .join("");
  document.querySelectorAll("[data-reverify]").forEach((b) => {
    b.addEventListener("click", () => {
      el("addr-input").value = b.dataset.reverify;
      requestAccountProof(b.dataset.reverify);
    });
  });
}

el("proof-form").addEventListener("submit", (e) => {
  e.preventDefault();
  requestAccountProof(el("addr-input").value);
});

document.querySelectorAll(".chip[data-addr]").forEach((chip) => {
  chip.addEventListener("click", () => {
    el("addr-input").value = chip.dataset.addr;
    requestAccountProof(chip.dataset.addr);
  });
});

el("pause-feed-btn").addEventListener("click", () => {
  state.feedPaused = !state.feedPaused;
  el("pause-feed-btn").textContent = state.feedPaused ? "Resume" : "Pause";
  if (!state.feedPaused) el("feed").textContent = state.feed.join("\n");
});
el("clear-feed-btn").addEventListener("click", () => {
  state.feed = [];
  el("feed").textContent = "";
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

document.querySelectorAll("[data-copy]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const text = el(btn.dataset.copy).textContent;
    try {
      await navigator.clipboard.writeText(text);
      const old = btn.textContent;
      btn.textContent = "Copied ✓";
      setTimeout(() => (btn.textContent = old), 1400);
    } catch {}
  });
});

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("./sw.js").catch(() => {});
}

connectRelay(defaultRelayBase());
