const el = (id) => document.getElementById(id);

const MAX_HEADERS = 256;
const UNL_REFRESH_MS = 30 * 60 * 1000;
const PINNED_PUBLISHER_KEYS = {
  mainnet: "ED2677ABFFD1B33AC6FBC3062B71F1E8397C1505E1C42C64D11AD1B28FF73F4734",
  testnet: "ED264807102805220DA0F312E71FC2C69E1552C9C5790F6C25E3729DEB573D5860",
  devnet: "EDBB54B0D9AEE071BB37784AF5A9E7CC49AC7A0EFCE868C54532BCB966B9CFC13B",
};

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const state = {
  relayHttp: "",
  relayWs: "",
  ws: null,
  extraSockets: [],
  relayConfigs: [],
  reconnectTimer: 0,
  unlRefreshTimer: 0,
  network: "—",
  peers: 0,
  activeClients: 1,
  unl: null,
  headersByHash: new Map(),
  latestQuorumHash: null,
  latestQuorumSeq: 0,
  latestSeenSeq: 0,
  latestLedgerHash: null,
  lastSigUs: 0,
  totalVerifiedSigs: 0,
  pendingLookups: new Map(),
  pendingTxLookups: new Map(),
  pendingSubmits: new Map(),
  watchingTxHash: null,
  recentLedgers: [],
  verifiedHistory: [],
  feed: [],
  feedPaused: false,
  deferredPrompt: null,
  bootDone: false,
  bootSteps: { wasm: false, unl: false, net: false },
};

/* ---------- Interactive Cryptographic Boot Stage ---------- */
function finishBootStage() {
  if (state.bootDone) return;
  state.bootDone = true;
  const stage = el("boot-stage");
  if (stage) stage.classList.add("done");
  document.body.classList.add("app-ready");
}

function markBootStep(step, detail) {
  state.bootSteps[step] = true;
  const row = el(`boot-step-${step}`);
  if (row) {
    row.classList.add("ok");
    const mark = row.querySelector(".b-mark");
    if (mark) mark.textContent = detail || "✓";
  }
  if (state.bootSteps.wasm && state.bootSteps.unl && state.bootSteps.net) {
    setTimeout(finishBootStage, 340);
  }
}

if (el("boot-skip-btn")) el("boot-skip-btn").addEventListener("click", finishBootStage);
if (el("boot-orb")) el("boot-orb").addEventListener("click", finishBootStage);
// Safety auto-dismiss so offline/slow connections never block the app.
setTimeout(finishBootStage, 2400);

function updateActiveClients(count) {
  const n = Math.max(1, Number(count) || 1);
  const changed = n !== state.activeClients;
  state.activeClients = n;
  document.querySelectorAll("[data-active-clients]").forEach((elNum) => {
    elNum.textContent = n.toLocaleString();
  });
  document.querySelectorAll("[data-active-clients-label]").forEach((elLbl) => {
    elLbl.textContent = n === 1 ? "light node live" : "light nodes live";
  });
  if (changed) {
    document.querySelectorAll("[data-live-nodes-pill]").forEach((pill) => {
      pill.classList.remove("pop");
      void pill.offsetWidth;
      pill.classList.add("pop");
      setTimeout(() => pill.classList.remove("pop"), 320);
    });
  }
}

const worker = new Worker("./worker.js", { type: "module" });

/* ---------- Theme Toggle (XRP Brand Toolkit 2026 Dark / Light) ---------- */
function applyTheme(theme) {
  if (theme === "light") {
    document.documentElement.dataset.theme = "light";
    if (el("meta-theme-color")) el("meta-theme-color").setAttribute("content", "#FFFFFF");
  } else {
    delete document.documentElement.dataset.theme;
    if (el("meta-theme-color")) el("meta-theme-color").setAttribute("content", "#141414");
  }
  localStorage.setItem("challenger_theme", theme);
}

applyTheme(localStorage.getItem("challenger_theme") || "dark");
document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    applyTheme(next);
  });
});

/* ---------- Tab Navigation (syncs mobile tabs + tablet/desktop sidebar) ---------- */
const TAB_TITLES = {
  overview: "Overview",
  verify: "Verify Account",
  ledger: "Ledger & Audit",
  settings: "Settings & RPC",
};

function switchTab(tabName) {
  document.querySelectorAll("[data-tab]").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${tabName}`));
  if (el("workspace-title")) el("workspace-title").textContent = TAB_TITLES[tabName] || "Overview";
}

document.querySelectorAll("[data-tab]").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

/* ---------- PWA Install Flow ---------- */
const isStandalone =
  window.matchMedia("(display-mode: standalone)").matches ||
  window.navigator.standalone === true;
const isIos = /iphone|ipad|ipod/i.test(navigator.userAgent);

function setInstallButtonsInstalled() {
  document.querySelectorAll("[data-install-btn]").forEach((b) => {
    b.textContent = "Installed";
    b.classList.add("installed");
    b.disabled = true;
  });
}

function updateInstallUI() {
  const banner = el("pwa-banner");
  const nodeBtn = el("install-node-btn");
  const statusPill = el("pwa-status-pill");
  const stateDesc = el("pwa-state-desc");

  if (isStandalone) {
    setInstallButtonsInstalled();
    banner.classList.add("hidden");
    statusPill.textContent = "Installed";
    statusPill.classList.add("ok");
    nodeBtn.textContent = "Running as Installed App";
    nodeBtn.disabled = true;
    stateDesc.textContent = "Challenger Light is installed and running standalone on this device.";
    return;
  }

  if (localStorage.getItem("challenger_banner_dismissed") === "1") {
    banner.classList.add("hidden");
  }
  if (isIos) {
    el("pwa-banner-sub").textContent = "Safari: Share → Add to Home Screen";
  }
}

window.addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  state.deferredPrompt = e;
  el("pwa-banner-sub").textContent = "One-tap install · Runs full-screen offline-ready";
});

window.addEventListener("appinstalled", () => {
  state.deferredPrompt = null;
  setInstallButtonsInstalled();
  el("pwa-banner").classList.add("hidden");
  el("pwa-status-pill").textContent = "Installed";
  el("pwa-status-pill").classList.add("ok");
  pushFeed("PWA installed to device");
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

  const steps = el("sheet-steps");
  if (isIos) {
    steps.innerHTML = `
      <li><span class="step-num">1</span><span>Tap the <strong>Share</strong> button in Safari's toolbar.</span></li>
      <li><span class="step-num">2</span><span>Tap <strong>Add to Home Screen</strong>.</span></li>
      <li><span class="step-num">3</span><span>Open <strong>Challenger</strong> from your Home Screen.</span></li>
    `;
  } else {
    steps.innerHTML = `
      <li><span class="step-num">1</span><span>In Chrome/Edge, click the <strong>Install</strong> icon in the address bar (or menu <strong>⋮ → Install App</strong>).</span></li>
      <li><span class="step-num">2</span><span>In macOS Safari, choose <strong>File → Add to Dock…</strong>.</span></li>
    `;
  }
  el("install-sheet").classList.add("open");
}

document.querySelectorAll("[data-install-btn]").forEach((b) => b.addEventListener("click", triggerInstall));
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
function defaultRelayList() {
  const q = new URLSearchParams(location.search).get("relay");
  const saved = localStorage.getItem("challenger_relay_url");
  const raw = (q || saved || "").trim();
  if (raw) {
    const parts = raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length) return parts.map((u) => normalizeRelayBase(u));
  }
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  return [
    {
      httpBase: `${location.protocol}//${location.host}`,
      wsBase: `${proto}//${location.host}/ws`,
      display: location.host,
    },
  ];
}

function defaultRelayBase() {
  return defaultRelayList()[0];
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
  document.querySelectorAll("[data-conn-status]").forEach((n) => (n.textContent = label));
  document.querySelectorAll("[data-conn-dot]").forEach((d) => (d.dataset.state = ok ? "ok" : "wait"));
}

function pushFeed(line) {
  const ts = new Date().toISOString().slice(11, 19);
  state.feed.unshift(`${ts}  ${line}`);
  if (state.feed.length > 100) state.feed.length = 100;
  if (!state.feedPaused) {
    el("feed").textContent = state.feed.join("\n");
  }
}

function shortHex(h) {
  return h ? `${h.slice(0, 8)}…${h.slice(-6)}` : "—";
}

function formatXrpDisplay(xrpStr) {
  if (!xrpStr) return "0";
  const [whole, frac] = String(xrpStr).split(".");
  const formattedWhole = Number(whole).toLocaleString();
  return frac ? `${formattedWhole}.${frac}` : formattedWhole;
}

/* ---------- Validator Matrix & Ledger Chain ---------- */
function renderDotMatrix(total, lit) {
  const box = el("dot-matrix");
  if (!total) return;
  if (box.childElementCount !== total) {
    box.innerHTML = "";
    for (let i = 0; i < total; i++) {
      const d = document.createElement("div");
      d.className = "vdot";
      d.title = `UNL Validator #${i + 1} — click to inspect`;
      d.addEventListener("click", () => {
        const verified = d.classList.contains("on");
        el("unl-status").textContent = verified
          ? `Validator #${i + 1} of ${total} · VAL\\0 signature verified locally in WASM (${state.lastSigUs || 25} µs)`
          : `Validator #${i + 1} of ${total} · waiting for next ledger VAL\\0 broadcast…`;
      });
      box.appendChild(d);
    }
  }
  const children = box.children;
  for (let i = 0; i < total; i++) {
    children[i].classList.toggle("on", i < lit);
  }
}

function renderRecentLedgers() {
  if (!state.recentLedgers.length) return;
  const html = state.recentLedgers
    .map(
      (l) => `
      <div class="list-row mono" style="font-size:0.71rem;">
        <span><strong>#${l.seq.toLocaleString()}</strong> · ${esc(shortHex(l.hash))}</span>
        <span style="color:var(--ok-bright);">${esc(l.quorum)}</span>
      </div>`
    )
    .join("");
  if (el("recent-ledgers")) el("recent-ledgers").innerHTML = html;
  if (el("overview-ledgers")) {
    el("overview-ledgers").innerHTML = state.recentLedgers
      .slice(0, 4)
      .map(
        (l) => `
        <div class="list-row mono" style="font-size:0.71rem;">
          <span><strong>#${l.seq.toLocaleString()}</strong> · ${esc(shortHex(l.hash))}</span>
          <span style="color:var(--ok-bright);">${esc(l.quorum)}</span>
        </div>`
      )
      .join("");
  }
}

function enableVerifyButtons() {
  el("verify-btn").disabled = false;
  el("quick-verify-btn").disabled = false;
  if (el("tx-verify-btn")) el("tx-verify-btn").disabled = false;
  if (el("submit-tx-btn")) el("submit-tx-btn").disabled = false;
}

function updateQuorumUI(res) {
  state.totalVerifiedSigs = res.total_verified_sigs;
  el("sig-count").textContent = state.totalVerifiedSigs.toLocaleString();
  el("sig-speed").textContent = `${state.lastSigUs} µs`;

  if (res.ledger_seq >= state.latestSeenSeq) {
    const isNewLedger = res.ledger_seq > state.latestSeenSeq;
    state.latestSeenSeq = res.ledger_seq;
    state.latestLedgerHash = res.ledger_hash;
    const seqEl = el("ledger-seq");
    seqEl.textContent = `#${res.ledger_seq.toLocaleString()}`;
    if (isNewLedger) {
      seqEl.classList.remove("flash");
      void seqEl.offsetWidth;
      seqEl.classList.add("flash");
      setTimeout(() => seqEl.classList.remove("flash"), 500);
    }
    el("ledger-hash").textContent = `Hash ${shortHex(res.ledger_hash)}`;

    const req = res.quorum_required || 1;
    const total = state.unl ? state.unl.validator_count : req;
    const pct = Math.min(100, Math.round((res.quorum_count / req) * 100));
    el("quorum-ratio").textContent = `${res.quorum_count} / ${total}`;
    el("quorum-bar").style.width = `${pct}%`;
    el("quorum-bar").dataset.met = res.quorum_met ? "1" : "0";
    el("quorum-state").textContent = res.quorum_met ? "Verified by your device" : "Verifying validator quorum";
    el("plain-summary").textContent = res.quorum_met
      ? `${res.quorum_count} of ${total} trusted validators cryptographically agreed on this ledger. Verified locally in WebAssembly.`
      : `Collecting independent validator signatures (${res.quorum_count} of ${req} required for 80% quorum)…`;
    renderDotMatrix(total, res.quorum_count);
  }

  if (res.quorum_met && res.ledger_seq > state.latestQuorumSeq) {
    state.latestQuorumSeq = res.ledger_seq;
    state.latestQuorumHash = res.ledger_hash;
    enableVerifyButtons();
    state.recentLedgers.unshift({
      seq: res.ledger_seq,
      hash: res.ledger_hash,
      quorum: `${res.quorum_count}/${state.unl ? state.unl.validator_count : res.quorum_required} ✓`,
    });
    if (state.recentLedgers.length > 8) state.recentLedgers.length = 8;
    renderRecentLedgers();
    pushFeed(`QUORUM #${res.ledger_seq} (${res.quorum_count}/${res.quorum_required}) ${shortHex(res.ledger_hash)}`);
  }
}

/* ---------- Worker Bridge ---------- */
worker.onmessage = (event) => {
  const msg = event.data;
  switch (msg.type) {
    case "verifier_ready":
      markBootStep("wasm", `${msg.ms} ms ✓`);
      pushFeed(`WASM verifier initialized (${msg.ms} ms)`);
      fetchAndVerifyUnl();
      break;

    case "unl_verified":
      state.unl = msg.summary;
      if (!state.unlRefreshTimer) {
        state.unlRefreshTimer = setInterval(fetchAndVerifyUnl, UNL_REFRESH_MS);
      }
      markBootStep("unl", `${msg.summary.validator_count} UNL ✓`);
      renderDotMatrix(msg.summary.validator_count, 0);
      el("unl-status").textContent =
        `UNL #${msg.summary.sequence} · ${msg.summary.validator_count} validators (80% quorum = ${msg.summary.quorum_required}) · verified in ${msg.ms} ms`;
      pushFeed(`UNL #${msg.summary.sequence} signature verified (${msg.summary.validator_count} validators, ${msg.ms} ms)`);
      break;

    case "validation_verified":
      state.lastSigUs = msg.us;
      if (msg.res.valid_sig) updateQuorumUI(msg.res);
      break;

    case "proposal_verified": {
      const p = msg.res;
      if (!p.valid_sig) break;
      const req = p.quorum_required || 1;
      const total = state.unl ? state.unl.validator_count : req;
      const pct = Math.min(100, Math.round((p.leading_proposers / req) * 100));
      if (el("proposal-bar")) {
        el("proposal-bar").style.width = `${pct}%`;
        el("proposal-bar").dataset.met = p.converged ? "1" : "0";
      }
      if (el("proposal-ratio")) {
        el("proposal-ratio").textContent = `${p.leading_proposers} / ${total} UNL proposers · r${p.propose_seq}`;
      }
      if (el("proposal-txset")) {
        el("proposal-txset").textContent = `tx_set ${shortHex(p.leading_tx_set)}`;
      }
      if (el("consensus-badge")) {
        el("consensus-badge").textContent = p.converged
          ? "Converged ✓ · Observer"
          : p.competing_sets > 1
            ? `Dispute (${p.competing_sets} sets) · Observer`
            : "Proposing · Observer";
        el("consensus-badge").classList.toggle("ok", p.converged);
      }
      if (el("proposal-detail")) {
        el("proposal-detail").textContent =
          `${p.total_verified_proposals.toLocaleString()} PRP\\0 proposals verified locally (${msg.us} µs) · prev ${shortHex(p.previous_ledger)}`;
      }
      if (p.converged && state.lastConvergedTxSet !== p.leading_tx_set) {
        state.lastConvergedTxSet = p.leading_tx_set;
        pushFeed(
          `CONVERGED tx_set=${shortHex(p.leading_tx_set)} (${p.leading_proposers}/${total} UNL, r${p.propose_seq}, ${msg.us} µs)`
        );
      }
      break;
    }

    case "header_verified": {
      const h = msg.res;
      state.headersByHash.set(h.hash, h);
      while (state.headersByHash.size > MAX_HEADERS) {
        const oldest = state.headersByHash.keys().next().value;
        if (oldest === state.latestQuorumHash) {
          const kept = state.headersByHash.get(oldest);
          state.headersByHash.delete(oldest);
          state.headersByHash.set(oldest, kept);
          if (state.headersByHash.size <= 1) break;
          continue;
        }
        state.headersByHash.delete(oldest);
      }
      if (h.quorum_validated && h.ledger_seq >= state.latestQuorumSeq) {
        el("account-root").textContent = shortHex(h.account_hash);
        enableVerifyButtons();
        state.latestQuorumHash = h.hash;
        state.latestQuorumSeq = h.ledger_seq;
      }
      pushFeed(`HEADER #${h.ledger_seq} LWR\\0 ok (${msg.us} µs)${h.parent_linked ? " · parent_hash linked" : ""}`);
      if (state.watchingTxHash && h.quorum_validated) {
        requestTxProof(state.watchingTxHash, h.hash, true);
      }
      break;
    }

    case "tx_proof_verified": {
      const pending = state.pendingTxLookups.get(msg.id);
      state.pendingTxLookups.delete(msg.id);
      if (!pending) return;
      const res = msg.res;
      if (res.quorum_validated !== true) {
        if (!pending.silent) {
          renderTxProofError("Rejected transaction proof: ledger header is not quorum-validated.");
        }
        break;
      }
      if (res.included) {
        state.watchingTxHash = null;
        renderTxProofSuccess(res, msg.ms);
        pushFeed(`TX PROVEN ${shortHex(res.tx_hash)} -> ${res.tx_result || "ok"} in #${res.ledger_seq} (${msg.ms} ms WASM)`);
      } else if (pending.remaining && pending.remaining.length > 0) {
        const nextHash = pending.remaining.shift();
        sendTxProofReq(pending.txHash, nextHash, pending.remaining, pending.silent);
      } else if (!pending.silent) {
        renderTxProofError(
          `Transaction ${shortHex(pending.txHash)} not found in checked ledger(s) (cryptographically proven absent in each checked tx tree).`
        );
      }
      break;
    }

    case "keylet_result": {
      const pending = state.pendingLookups.get(msg.id);
      if (!pending || !state.ws || state.ws.readyState !== WebSocket.OPEN) return;
      // Pick the newest ledger hash that has BOTH reached quorum and already has its verified header.
      let targetHash =
        state.latestQuorumHash && state.headersByHash.has(state.latestQuorumHash)
          ? state.latestQuorumHash
          : null;
      if (!targetHash && state.headersByHash.size > 0) {
        let best = null;
        for (const h of state.headersByHash.values()) {
          if (h.quorum_validated && (!best || h.ledger_seq > best.ledger_seq)) {
            best = h;
          }
        }
        if (best) targetHash = best.hash;
      }
      if (!targetHash) {
        renderProofError("Waiting for first quorum-validated ledger header…");
        state.pendingLookups.delete(msg.id);
        return;
      }
      pending.ledgerHash = targetHash;
      el("proof-out").innerHTML = `<div class="card"><span class="mono muted" style="font-size:0.75rem;">Requesting 16-way SHAMap proof for ${esc(shortHex(msg.keylet))}…</span></div>`;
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
      if (msg.res?.quorum_validated !== true) {
        renderProofError("Rejected proof: ledger header is not quorum-validated.");
        break;
      }
      renderProofSuccess(msg.res, msg.ms);
      addVerifiedHistory(msg.res);
      pushFeed(`SHAMAP OK ${msg.res.address.slice(0, 10)}… depth=${msg.res.path_depth} (${msg.ms} ms local WASM)`);
      break;
    }

    case "worker_error":
      if (msg.id && state.pendingLookups.has(msg.id)) {
        state.pendingLookups.delete(msg.id);
        renderProofError(msg.error);
      }
      if (msg.id && state.pendingTxLookups.has(msg.id)) {
        const txPending = state.pendingTxLookups.get(msg.id);
        state.pendingTxLookups.delete(msg.id);
        if (!txPending.silent) renderTxProofError(msg.error);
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
  setStatus("Connecting", false);

  const ws = new WebSocket(cfg.wsBase);
  ws.binaryType = "arraybuffer";
  state.ws = ws;

  ws.onopen = () => {
    setStatus("Live", true);
    pushFeed(`Connected to transport relay ${cfg.display}`);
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
      case "hello": {
        const net = String(msg.network || "mainnet").toLowerCase();
        const pinned = PINNED_PUBLISHER_KEYS[net];
        if (!pinned) {
          pushFeed(`RELAY REJECTED: unknown network '${net}'`);
          ws.close();
          break;
        }
        if (msg.publisher_key && String(msg.publisher_key).trim().toUpperCase() !== pinned) {
          pushFeed(`RELAY REJECTED: publisher_key mismatch for ${net}`);
          console.warn(`[challenger-light] relay publisher_key mismatch for ${net}`);
          ws.close();
          break;
        }
        state.network = net;
        state.peers = msg.peers;
        if (typeof msg.active_clients === "number") updateActiveClients(msg.active_clients);
        markBootStep("net", `${msg.peers} hubs ✓`);
        document.querySelectorAll("[data-network-badge]").forEach((n) => (n.textContent = net.toUpperCase()));
        document.querySelectorAll("[data-peer-count]").forEach((n) => (n.textContent = `${msg.peers} hub${msg.peers === 1 ? "" : "s"}`));
        worker.postMessage({ type: "init_verifier", publisherKey: pinned });
        break;
      }
      case "clients":
        if (typeof msg.active === "number") updateActiveClients(msg.active);
        break;
      case "peers":
        state.peers = msg.count;
        document.querySelectorAll("[data-peer-count]").forEach((n) => (n.textContent = `${msg.count} hub${msg.count === 1 ? "" : "s"}`));
        break;
      case "proof_res": {
        const txPending = state.pendingTxLookups.get(msg.id);
        if (txPending) {
          if (
            msg.error ||
            (msg.ledger_hash &&
              String(msg.ledger_hash).toLowerCase() !== String(txPending.ledgerHash).toLowerCase())
          ) {
            state.pendingTxLookups.delete(msg.id);
            const errMsg = msg.error
              ? `Peer returned error: ${msg.error}`
              : "Relay returned mismatched ledger_hash";
            if (txPending.remaining && txPending.remaining.length > 0) {
              const nextHash = txPending.remaining.shift();
              sendTxProofReq(txPending.txHash, nextHash, txPending.remaining, txPending.silent);
            } else if (!txPending.silent) {
              renderTxProofError(errMsg);
            }
            return;
          }
          worker.postMessage({
            type: "verify_tx_proof",
            id: msg.id,
            ledgerHash: txPending.ledgerHash,
            ledgerHeaderHex: msg.ledger_header_hex || null,
            txHash: txPending.txHash,
            pathHex: msg.path_hex || [],
          });
          return;
        }
        const pending = state.pendingLookups.get(msg.id);
        if (!pending) return;
        if (msg.error) {
          state.pendingLookups.delete(msg.id);
          renderProofError(`Peer returned error: ${msg.error}`);
          return;
        }
        if (
          msg.ledger_hash &&
          String(msg.ledger_hash).toLowerCase() !== String(pending.ledgerHash).toLowerCase()
        ) {
          state.pendingLookups.delete(msg.id);
          renderProofError("Relay returned mismatched ledger_hash");
          return;
        }
        worker.postMessage({
          type: "verify_account_proof",
          id: msg.id,
          ledgerHash: pending.ledgerHash,
          ledgerHeaderHex: msg.ledger_header_hex || null,
          address: pending.address,
          pathHex: msg.path_hex || [],
        });
        break;
      }
      case "submit_res": {
        state.pendingSubmits.delete(msg.id);
        if (msg.error) {
          renderSubmitError(msg.error);
          pushFeed(`SUBMIT ERR: ${msg.error}`);
        } else {
          renderSubmitSuccess(msg.tx_hash, msg.peers_sent);
          pushFeed(`SUBMITTED ${shortHex(msg.tx_hash)} to ${msg.peers_sent} XRPL hub(s)`);
        }
        break;
      }
      case "error":
        pushFeed(`RELAY ERR: ${msg.message}`);
        break;
    }
  };

  ws.onclose = () => {
    setStatus("Reconnecting", false);
    state.reconnectTimer = setTimeout(() => connectRelay(cfg), 3000);
  };
  ws.onerror = () => setStatus("Offline", false);
}

/* ---------- Verify Account UI ---------- */
function requestAccountProof(address) {
  const addr = address.trim();
  if (!addr) return;
  el("addr-input").value = addr;
  const id = `p-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
  state.pendingLookups.set(id, { address: addr });
  worker.postMessage({ type: "account_to_keylet", id, address: addr });
}

function renderProofSuccess(res, ms) {
  const balanceLine = res.included
    ? `<div class="balance-amount">${esc(formatXrpDisplay(res.balance_xrp))}<span>XRP</span></div>`
    : `<div class="balance-amount">Unfunded<span>Proven Absent</span></div>`;

  const detailsRows = res.included
    ? `
      <div><dt>Account Sequence</dt><dd>${esc(res.sequence ?? "—")}</dd></div>
      <div><dt>Owner Count</dt><dd>${esc(res.owner_count ?? 0)}</dd></div>
      <div><dt>Ledger Sequence</dt><dd>#${res.ledger_seq.toLocaleString()}</dd></div>
      <div><dt>Ledger Hash (LWR\\0)</dt><dd>${esc(shortHex(res.ledger_hash))}</dd></div>
      <div><dt>Account Root</dt><dd>${esc(shortHex(res.account_hash))}</dd></div>
      <div><dt>AccountRoot Keylet</dt><dd>${esc(shortHex(res.keylet))}</dd></div>
      <div><dt>SHAMap Path Depth</dt><dd>${esc(res.path_depth)} nodes (${esc(ms)} ms WASM)</dd></div>
    `
    : `
      <div><dt>Ledger Sequence</dt><dd>#${res.ledger_seq.toLocaleString()}</dd></div>
      <div><dt>Account Root</dt><dd>${esc(shortHex(res.account_hash))}</dd></div>
      <div><dt>Exclusion Depth</dt><dd>${esc(res.path_depth)} nodes (${esc(ms)} ms WASM)</dd></div>
    `;

  el("proof-out").innerHTML = `
    <div class="balance-card">
      <span class="pill ok">Verified on your device · Zero server trust</span>
      ${balanceLine}
      <div class="balance-addr">${esc(res.address)}</div>
      <div class="proof-summary">
        <div class="proof-tag">UNL Publisher ✓</div>
        <div class="proof-tag">${res.quorum_validated ? "80% Quorum ✓" : "Header LWR\\0 ✓"}</div>
        <div class="proof-tag">16-Way SHAMap ✓</div>
        <div class="proof-tag">${esc(ms)} ms Local WASM</div>
      </div>
      <details class="tech-drawer">
        <summary>
          <span>Inspect Cryptographic Proof</span>
          <span class="mono muted" style="font-size:0.68rem;">SHAMap · LWR\\0</span>
        </summary>
        <dl class="kv">${detailsRows}</dl>
      </details>
    </div>
  `;
}

function renderProofError(err) {
  el("proof-out").innerHTML = `
    <div class="balance-card err">
      <span class="pill" style="color:var(--err);border-color:rgba(239,68,68,0.4);">Verification Failed</span>
      <p class="mono" style="margin:0.65rem 0 0;font-size:0.75rem;color:var(--text-2);">${esc(err)}</p>
    </div>
  `;
}

function addVerifiedHistory(res) {
  state.verifiedHistory = state.verifiedHistory.filter((x) => x.address !== res.address);
  state.verifiedHistory.unshift({
    address: res.address,
    balance: res.included ? `${formatXrpDisplay(res.balance_xrp)} XRP` : "Unfunded",
  });
  if (state.verifiedHistory.length > 5) state.verifiedHistory.length = 5;
  el("history-card").style.display = "block";
  el("verified-history").innerHTML = state.verifiedHistory
    .map(
      (item) => `
      <button type="button" class="list-row mono" style="width:100%;cursor:pointer;color:var(--text);font-size:0.72rem;" data-reverify="${esc(item.address)}">
        <span>${esc(item.address.slice(0, 14))}…</span>
        <span style="color:var(--ok-bright);">${esc(item.balance)}</span>
      </button>`
    )
    .join("");
  document.querySelectorAll("[data-reverify]").forEach((b) => {
    b.addEventListener("click", () => requestAccountProof(b.dataset.reverify));
  });
}

/* Quick verify from Overview tab -> jumps straight to Verify tab */
el("quick-verify-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const addr = el("quick-addr-input").value.trim();
  if (!addr) return;
  switchTab("verify");
  requestAccountProof(addr);
});

document.querySelectorAll("[data-quick-addr]").forEach((chip) => {
  chip.addEventListener("click", () => {
    el("quick-addr-input").value = chip.dataset.quickAddr;
    switchTab("verify");
    requestAccountProof(chip.dataset.quickAddr);
  });
});

el("proof-form").addEventListener("submit", (e) => {
  e.preventDefault();
  requestAccountProof(el("addr-input").value);
});

document.querySelectorAll(".chip[data-addr]").forEach((chip) => {
  chip.addEventListener("click", () => requestAccountProof(chip.dataset.addr));
});

/* ---------- Verify Transaction Finality & Broadcast Signed tx_blob ---------- */
function sendTxProofReq(txHash, ledgerHash, remaining, silent) {
  if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return;
  const id = `tx-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
  state.pendingTxLookups.set(id, { txHash, ledgerHash, remaining, silent });
  state.ws.send(
    JSON.stringify({
      type: "proof_req",
      id,
      ledger_hash: ledgerHash,
      key: txHash,
      map_type: "tx",
    })
  );
}

function requestTxProof(rawTxHash, rawLedgerHash = "", silent = false) {
  const txHash = rawTxHash.trim().toUpperCase();
  if (!/^[0-9A-F]{64}$/.test(txHash)) {
    if (!silent) renderTxProofError("Transaction hash must be 64 hexadecimal characters.");
    return;
  }
  let targets = [];
  const lh = (rawLedgerHash || "").trim().toUpperCase();
  if (lh) {
    if (!/^[0-9A-F]{64}$/.test(lh)) {
      if (!silent) renderTxProofError("Optional ledger_hash must be 64 hexadecimal characters.");
      return;
    }
    targets = [lh];
  } else {
    targets = Array.from(state.headersByHash.values())
      .filter((h) => h.quorum_validated)
      .sort((a, b) => b.ledger_seq - a.ledger_seq)
      .slice(0, 6)
      .map((h) => h.hash);
    if (!targets.length) {
      if (!silent) renderTxProofError("Waiting for first quorum-validated ledger header…");
      return;
    }
  }
  if (!silent) {
    el("tx-proof-out").innerHTML = `<div class="mono muted" style="font-size:0.74rem;">Fetching 16-way SHAMap tx proof across ${targets.length} ledger(s)…</div>`;
  }
  const first = targets.shift();
  sendTxProofReq(txHash, first, targets, silent);
}

function renderTxProofSuccess(res, ms) {
  const out = el("tx-proof-out");
  out.innerHTML = `
    <div class="balance-card">
      <span class="pill ok">Proven Included · ${esc(res.tx_result || "tesSUCCESS")}</span>
      <div style="margin-top:0.55rem;font-size:1.05rem;font-weight:600;">
        ${esc(res.tx_type || "Transaction")} <span class="mono muted" style="font-size:0.76rem;">in #${res.ledger_seq.toLocaleString()}</span>
      </div>
      <div class="balance-addr">${esc(res.tx_hash)}</div>
      <div class="proof-summary">
        <div class="proof-tag">${res.quorum_validated ? "80% Quorum ✓" : "Header LWR\\0 ✓"}</div>
        <div class="proof-tag">SHAMap tx_hash ✓</div>
        <div class="proof-tag">${esc(res.path_depth)} nodes · ${esc(ms)} ms WASM</div>
      </div>
      <details class="tech-drawer">
        <summary>
          <span>Inspect Verified TX &amp; Metadata</span>
          <span class="mono muted" style="font-size:0.68rem;">${esc(shortHex(res.transaction_hash))}</span>
        </summary>
        <pre class="code-box" style="max-height:16rem;overflow:auto;"></pre>
      </details>
    </div>
  `;
  const pre = out.querySelector("pre.code-box");
  if (pre) pre.textContent = JSON.stringify({ tx: res.tx_json, meta: res.meta_json }, null, 2);
}

function renderTxProofError(msg) {
  el("tx-proof-out").innerHTML = `
    <div class="balance-card err">
      <span class="pill" style="color:var(--err);border-color:rgba(239,68,68,0.4);">Not Proven</span>
      <p class="mono" style="margin:0.5rem 0 0;font-size:0.74rem;color:var(--text-2);">${esc(msg)}</p>
    </div>
  `;
}

function renderSubmitSuccess(txHash, peersSent) {
  el("submit-tx-out").innerHTML = `
    <div class="balance-card">
      <span class="pill ok">Broadcast to ${esc(peersSent)} XRPL P2P Hub${peersSent === 1 ? "" : "s"}</span>
      <div class="balance-addr" style="margin-top:0.5rem;">${esc(txHash)}</div>
      <p style="margin:0.45rem 0 0.65rem;font-size:0.76rem;color:var(--mute);">
        Broadcast does not guarantee finality until validators close a ledger. Click below to cryptographically verify inclusion as new ledgers arrive.
      </p>
      <button type="button" class="btn-secondary" id="watch-tx-btn">Watch &amp; Prove Finality</button>
    </div>
  `;
  const btn = el("watch-tx-btn");
  if (btn) {
    btn.addEventListener("click", () => {
      state.watchingTxHash = txHash;
      el("tx-hash-input").value = txHash;
      el("tx-ledger-input").value = "";
      el("tx-proof-out").innerHTML = `<div class="mono" style="font-size:0.74rem;color:var(--ok-bright);">Watching incoming quorum ledgers for ${esc(shortHex(txHash))}…</div>`;
      requestTxProof(txHash, "", true);
    });
  }
}

function renderSubmitError(msg) {
  el("submit-tx-out").innerHTML = `
    <div class="balance-card err">
      <span class="pill" style="color:var(--err);border-color:rgba(239,68,68,0.4);">Broadcast Rejected</span>
      <p class="mono" style="margin:0.5rem 0 0;font-size:0.74rem;color:var(--text-2);">${esc(msg)}</p>
    </div>
  `;
}

if (el("tx-proof-form")) {
  el("tx-proof-form").addEventListener("submit", (e) => {
    e.preventDefault();
    state.watchingTxHash = null;
    requestTxProof(el("tx-hash-input").value, el("tx-ledger-input").value, false);
  });
}

function connectRelays(rawList) {
  for (const s of state.extraSockets) {
    s.onclose = null;
    s.close();
  }
  state.extraSockets = [];
  const cfgs = rawList.map((u) => (typeof u === "string" ? normalizeRelayBase(u) : u));
  state.relayConfigs = cfgs;
  connectRelay(cfgs[0]);
  if (cfgs.length > 1) {
    el("relay-host").textContent = `${cfgs[0].display} (+${cfgs.length - 1} backup)`;
    el("relay-input").value = cfgs.map((c) => c.httpBase).join(", ");
    for (const extra of cfgs.slice(1)) {
      const ws = new WebSocket(extra.wsBase);
      ws.binaryType = "arraybuffer";
      ws.onmessage = (event) => {
        if (event.data instanceof ArrayBuffer) {
          worker.postMessage({ type: "bin", buf: event.data }, [event.data]);
          return;
        }
        try {
          const msg = JSON.parse(event.data);
          if (msg.type === "submit_res" && state.pendingSubmits.has(msg.id)) {
            state.pendingSubmits.delete(msg.id);
            if (!msg.error) {
              renderSubmitSuccess(msg.tx_hash, msg.peers_sent);
              pushFeed(`SUBMITTED (backup relay) ${shortHex(msg.tx_hash)} to ${msg.peers_sent} hub(s)`);
            }
          }
        } catch {}
      };
      state.extraSockets.push(ws);
    }
  }
}

if (el("submit-tx-form")) {
  el("submit-tx-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const blob = el("tx-blob-input").value.trim();
    if (!blob) return;
    const allOpen = [state.ws, ...state.extraSockets].filter(
      (s) => s && s.readyState === WebSocket.OPEN
    );
    if (!allOpen.length) {
      renderSubmitError("Not connected to any relay.");
      return;
    }
    const id = `sub-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
    state.pendingSubmits.set(id, true);
    el("submit-tx-out").innerHTML = `<div class="mono muted" style="font-size:0.74rem;">Validating &amp; fanning out signed tx_blob across ${allOpen.length} relay(s)…</div>`;
    for (const sock of allOpen) {
      sock.send(JSON.stringify({ type: "submit_tx", id, tx_blob: blob }));
    }
  });
}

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
    connectRelays([defaultRelayBase()]);
    return;
  }
  try {
    const urls = val
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const cfgs = urls.map((u) => normalizeRelayBase(u));
    localStorage.setItem("challenger_relay_url", cfgs.map((c) => c.httpBase).join(","));
    connectRelays(cfgs);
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

document.addEventListener("visibilitychange", () => {
  if (
    document.visibilityState === "visible" &&
    (!state.ws || state.ws.readyState === WebSocket.CLOSED || state.ws.readyState === WebSocket.CLOSING)
  ) {
    connectRelays(defaultRelayList());
  }
});

connectRelays(defaultRelayList());
