import { ChallengerLightClient, normalizeRelay } from "./challenger-light.js";

const el = (id) => document.getElementById(id);

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const state = {
  client: null,
  activeClients: 1,
  latestQuorumSeq: 0,
  latestSeenSeq: 0,
  lastSigUs: 0,
  lastConvergedTxSet: null,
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
    applyTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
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
    if (outcome === "accepted") el("pwa-banner").classList.add("hidden");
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

/* ---------- Relay URL & Formatting Helpers ---------- */
function defaultRelayList() {
  const q = new URLSearchParams(location.search).get("relay");
  const saved = localStorage.getItem("challenger_relay_url");
  const raw = (q || saved || "").trim();
  if (raw) {
    const parts = raw.split(",").map((s) => s.trim()).filter(Boolean);
    if (parts.length) return parts.map((u) => normalizeRelay(u));
  }
  return [normalizeRelay(location.origin)];
}

function setStatus(label, ok) {
  document.querySelectorAll("[data-conn-status]").forEach((n) => (n.textContent = label));
  document.querySelectorAll("[data-conn-dot]").forEach((d) => (d.dataset.state = ok ? "ok" : "wait"));
}

function pushFeed(line) {
  const ts = new Date().toISOString().slice(11, 19);
  state.feed.unshift(`${ts}  ${line}`);
  if (state.feed.length > 100) state.feed.length = 100;
  if (!state.feedPaused) el("feed").textContent = state.feed.join("\n");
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
  const row = (l) => `
    <div class="list-row mono" style="font-size:0.71rem;">
      <span><strong>#${l.seq.toLocaleString()}</strong> · ${esc(shortHex(l.hash))}</span>
      <span style="color:var(--ok-bright);">${esc(l.quorum)}</span>
    </div>`;
  if (el("recent-ledgers")) el("recent-ledgers").innerHTML = state.recentLedgers.map(row).join("");
  if (el("overview-ledgers")) {
    el("overview-ledgers").innerHTML = state.recentLedgers.slice(0, 4).map(row).join("");
  }
}

function enableVerifyButtons() {
  el("verify-btn").disabled = false;
  el("quick-verify-btn").disabled = false;
  if (el("tx-verify-btn")) el("tx-verify-btn").disabled = false;
  if (el("submit-tx-btn")) el("submit-tx-btn").disabled = false;
}

function updateQuorumUI(res, unl) {
  el("sig-count").textContent = res.total_verified_sigs.toLocaleString();
  el("sig-speed").textContent = `${state.lastSigUs} µs`;

  if (res.ledger_seq >= state.latestSeenSeq) {
    const isNewLedger = res.ledger_seq > state.latestSeenSeq;
    state.latestSeenSeq = res.ledger_seq;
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
    const total = unl ? unl.validator_count : req;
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
    enableVerifyButtons();
    state.recentLedgers.unshift({
      seq: res.ledger_seq,
      hash: res.ledger_hash,
      quorum: `${res.quorum_count}/${unl ? unl.validator_count : res.quorum_required} ✓`,
    });
    if (state.recentLedgers.length > 8) state.recentLedgers.length = 8;
    renderRecentLedgers();
    pushFeed(`QUORUM #${res.ledger_seq} (${res.quorum_count}/${res.quorum_required}) ${shortHex(res.ledger_hash)}`);
  }
}

/* ---------- ChallengerLightClient Lifecycle ---------- */
function connectRelays(rawList) {
  if (state.client) state.client.disconnect();
  const cfgs = rawList.map((u) => (typeof u === "string" ? normalizeRelay(u) : u));
  el("relay-host").textContent =
    cfgs.length > 1 ? `${cfgs[0].display} (+${cfgs.length - 1} backup)` : cfgs[0].display;
  el("relay-input").value = cfgs.map((c) => c.httpBase).join(", ");
  setStatus("Connecting", false);

  const client = new ChallengerLightClient({ relays: cfgs.map((c) => c.httpBase) });
  state.client = client;

  client.on("relay_status", ({ relay, state: st, error, openCount }) => {
    if (st === "open") {
      setStatus("Live", true);
      pushFeed(`Connected to transport relay ${relay.display}`);
    } else if (st === "rejected") {
      pushFeed(`RELAY REJECTED: ${error}`);
      if (openCount === 0) setStatus("Offline", false);
    } else if (st === "error") {
      if (openCount === 0) setStatus("Offline", false);
    } else if (st === "closed" && openCount === 0) {
      setStatus("Reconnecting", false);
    }
  });

  client.on("hello", ({ network, peers, activeClients }) => {
    if (typeof activeClients === "number") updateActiveClients(activeClients);
    markBootStep("net", `${peers} hubs ✓`);
    document.querySelectorAll("[data-network-badge]").forEach((n) => (n.textContent = network.toUpperCase()));
    document.querySelectorAll("[data-peer-count]").forEach((n) => (n.textContent = `${peers} hub${peers === 1 ? "" : "s"}`));
  });

  client.on("peers", ({ count }) => {
    document.querySelectorAll("[data-peer-count]").forEach((n) => (n.textContent = `${count} hub${count === 1 ? "" : "s"}`));
  });

  client.on("clients", ({ active }) => {
    if (typeof active === "number") updateActiveClients(active);
  });

  client.on("verifier_ready", ({ ms }) => {
    markBootStep("wasm", `${ms} ms ✓`);
    pushFeed(`WASM verifier initialized (${ms} ms)`);
  });

  client.on("unl", ({ summary, ms }) => {
    markBootStep("unl", `${summary.validator_count} UNL ✓`);
    renderDotMatrix(summary.validator_count, 0);
    el("unl-status").textContent =
      `UNL #${summary.sequence} · ${summary.validator_count} validators (80% quorum = ${summary.quorum_required}) · verified in ${ms} ms`;
    pushFeed(`UNL #${summary.sequence} signature verified (${summary.validator_count} validators, ${ms} ms)`);
  });

  client.on("unl_error", ({ error }) => {
    el("unl-status").textContent = `UNL fetch failed: ${error}`;
    pushFeed(`UNL fetch error: ${error}`);
  });

  client.on("validation", ({ res, us }) => {
    state.lastSigUs = us;
    if (res.valid_sig) updateQuorumUI(res, client.unl);
  });

  client.on("proposal", ({ res: p, us }) => {
    if (!p.valid_sig) return;
    const req = p.quorum_required || 1;
    const total = client.unl ? client.unl.validator_count : req;
    const pct = Math.min(100, Math.round((p.leading_proposers / req) * 100));
    if (el("proposal-bar")) {
      el("proposal-bar").style.width = `${pct}%`;
      el("proposal-bar").dataset.met = p.converged ? "1" : "0";
    }
    if (el("proposal-ratio")) {
      el("proposal-ratio").textContent = `${p.leading_proposers} / ${total} UNL proposers · r${p.propose_seq}`;
    }
    if (el("proposal-txset")) el("proposal-txset").textContent = `tx_set ${shortHex(p.leading_tx_set)}`;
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
        `${p.total_verified_proposals.toLocaleString()} PRP\\0 proposals verified locally (${us} µs) · prev ${shortHex(p.previous_ledger)}`;
    }
    if (p.converged && state.lastConvergedTxSet !== p.leading_tx_set) {
      state.lastConvergedTxSet = p.leading_tx_set;
      pushFeed(
        `CONVERGED tx_set=${shortHex(p.leading_tx_set)} (${p.leading_proposers}/${total} UNL, r${p.propose_seq}, ${us} µs)`
      );
    }
  });

  client.on("header", ({ res: h, us }) => {
    if (h.quorum_validated && h.ledger_seq >= state.latestQuorumSeq) {
      el("account-root").textContent = shortHex(h.account_hash);
      enableVerifyButtons();
      state.latestQuorumSeq = h.ledger_seq;
    }
    pushFeed(`HEADER #${h.ledger_seq} LWR\\0 ok (${us} µs)${h.parent_linked ? " · parent_hash linked" : ""}`);
    if (state.watchingTxHash && h.quorum_validated) {
      requestTxProof(state.watchingTxHash, h.hash, true);
    }
  });

  client.on("relay_error", ({ message }) => pushFeed(`RELAY ERR: ${message}`));
  client.on("worker_error", ({ error }) => pushFeed(`WASM ERR: ${error}`));

  client.connect().catch(() => {});
}

/* ---------- Verify Account UI ---------- */
async function requestAccountProof(address) {
  const addr = address.trim();
  if (!addr || !state.client) return;
  el("addr-input").value = addr;
  el("proof-out").innerHTML = `<div class="card"><span class="mono muted" style="font-size:0.75rem;">Requesting 16-way SHAMap proof for ${esc(addr)}…</span></div>`;
  try {
    const { result } = await state.client.request({ command: "account_info", account: addr });
    const cp = result.challenger_proof || {};
    const proof =
      result.status === "success"
        ? {
            included: true,
            address: result.account_data.Account,
            balance_xrp: cp.balance_xrp,
            sequence: result.account_data.Sequence,
            owner_count: result.account_data.OwnerCount,
            ledger_seq: result.ledger_index,
            ledger_hash: result.ledger_hash,
            account_hash: cp.account_hash,
            keylet: result.account_data.index,
            path_depth: cp.shamap_depth,
            quorum_validated: cp.quorum_validated,
          }
        : {
            included: false,
            address: addr,
            ledger_seq: result.ledger_index,
            ledger_hash: result.ledger_hash,
            account_hash: cp.account_hash,
            path_depth: cp.shamap_depth,
            quorum_validated: cp.quorum_validated,
          };
    renderProofSuccess(proof, cp.verify_ms ?? 0);
    addVerifiedHistory(proof);
    pushFeed(`SHAMAP OK ${proof.address.slice(0, 10)}… depth=${proof.path_depth} (${cp.verify_ms ?? 0} ms local WASM)`);
  } catch (err) {
    renderProofError(err.message || String(err));
  }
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
async function requestTxProof(rawTxHash, rawLedgerHash = "", silent = false) {
  if (!state.client) return;
  const txHash = rawTxHash.trim().toUpperCase();
  if (!/^[0-9A-F]{64}$/.test(txHash)) {
    if (!silent) renderTxProofError("Transaction hash must be 64 hexadecimal characters.");
    return;
  }
  const lh = (rawLedgerHash || "").trim().toUpperCase();
  if (lh && !/^[0-9A-F]{64}$/.test(lh)) {
    if (!silent) renderTxProofError("Optional ledger_hash must be 64 hexadecimal characters.");
    return;
  }
  if (!silent) {
    el("tx-proof-out").innerHTML = `<div class="mono muted" style="font-size:0.74rem;">Fetching 16-way SHAMap tx proof across recent verified ledger(s)…</div>`;
  }
  try {
    const req = { command: "tx", transaction: txHash };
    if (lh) req.ledger_hash = lh;
    const { result } = await state.client.request(req);
    if (result.status === "success") {
      state.watchingTxHash = null;
      const cp = result.challenger_proof || {};
      const proof = {
        tx_hash: result.hash,
        ledger_seq: result.ledger_index,
        quorum_validated: cp.quorum_validated,
        transaction_hash: cp.transaction_hash,
        path_depth: cp.shamap_depth,
        tx_type: cp.tx_type || result.TransactionType,
        tx_result: cp.tx_result,
        tx_json: cp.tx_json,
        meta_json: result.meta,
      };
      renderTxProofSuccess(proof, cp.verify_ms ?? 0);
      pushFeed(`TX PROVEN ${shortHex(proof.tx_hash)} -> ${proof.tx_result || "ok"} in #${proof.ledger_seq} (${cp.verify_ms ?? 0} ms WASM)`);
    } else if (!silent) {
      renderTxProofError(
        `Transaction ${shortHex(txHash)} not found in checked ledger(s) (cryptographically proven absent in each checked tx tree).`
      );
    }
  } catch (err) {
    if (!silent) renderTxProofError(err.message || String(err));
  }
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

if (el("submit-tx-form")) {
  el("submit-tx-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const blob = el("tx-blob-input").value.trim();
    if (!blob || !state.client) return;
    const openCount = state.client.relaysStatus().filter((r) => r.connected).length;
    if (!openCount) {
      renderSubmitError("Not connected to any relay.");
      return;
    }
    el("submit-tx-out").innerHTML = `<div class="mono muted" style="font-size:0.74rem;">Validating &amp; fanning out signed tx_blob across ${openCount} relay(s)…</div>`;
    try {
      const { result } = await state.client.submit(blob);
      renderSubmitSuccess(result.tx_hash, result.peers_sent);
      pushFeed(`SUBMITTED ${shortHex(result.tx_hash)} to ${result.peers_sent} XRPL hub(s) via ${result.relays_sent} relay(s)`);
    } catch (err) {
      const msg = err.message || String(err);
      renderSubmitError(msg);
      pushFeed(`SUBMIT ERR: ${msg}`);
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
    connectRelays(defaultRelayList());
    return;
  }
  try {
    const cfgs = val.split(",").map((s) => s.trim()).filter(Boolean).map((u) => normalizeRelay(u));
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
  if (document.visibilityState === "visible" && (!state.client || !state.client.isConnected())) {
    connectRelays(defaultRelayList());
  }
});

connectRelays(defaultRelayList());
