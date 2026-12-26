import {
  ChallengerLightClient,
  MAX_RELAYS,
  normalizeRelay,
  parseRelayList,
} from "./challenger-light.js";
import { initChallengerPay } from "./pay.js?v=83";

let payController = null;
let pendingRelayReconnect = null;

const el = (id) => document.getElementById(id);

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const esc = escapeHtml;

const state = {
  client: null,
  activeRelays: null,
  currentNetwork: "mainnet",
  activeClients: 1,
  relayClients: 1,
  latestQuorumSeq: 0,
  latestQuorumHeaderSeq: 0,
  latestQuorumHash: "",
  latestAccountHash: "",
  latestSeenSeq: 0,
  unlVerifiedSigs: 0,
  unlVerifiedProposals: 0,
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
  if (typeof maybeShowIntroModal === "function") {
    maybeShowIntroModal();
  }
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

/* ---------- 3D Mechanical Drum Odometer & Real-Time Global Fleet Engine ---------- */
const FLEET_SELECTORS = {
  live: "[data-fleet-live]",
  total: "[data-fleet-total]",
  ledgers: "[data-fleet-ledgers]",
};

const DIGIT_TRACK_HTML = "<i>0</i><i>1</i><i>2</i><i>3</i><i>4</i><i>5</i><i>6</i><i>7</i><i>8</i><i>9</i>";

function renderOdometer(node, formattedStr, animateInitial = false) {
  if (!node) return;
  const text = String(formattedStr || "—");
  if (!/\d/.test(text)) {
    delete node.dataset.odoShape;
    delete node.dataset.odoText;
    node.textContent = text;
    return;
  }

  const prevText = node.dataset.odoText || "";
  if (prevText === text && node.querySelector(".odo")) return;

  const chars = Array.from(text);
  const shape = chars.map((ch) => (ch >= "0" && ch <= "9" ? "D" : ch)).join("");
  const prevShape = node.dataset.odoShape || "";
  let wrap = node.querySelector(".odo");

  if (!wrap || shape !== prevShape) {
    wrap = document.createElement("span");
    wrap.className = "odo";
    wrap.setAttribute("aria-hidden", "true");
    let digitFromRight = 0;
    const totalDigits = chars.filter((c) => c >= "0" && c <= "9").length;
    let seenDigits = 0;
    for (let i = 0; i < chars.length; i++) {
      const ch = chars[i];
      if (ch >= "0" && ch <= "9") {
        digitFromRight = totalDigits - 1 - seenDigits;
        seenDigits += 1;
        const col = document.createElement("span");
        col.className = "odo-col";
        const track = document.createElement("span");
        track.className = "odo-track";
        track.style.setProperty("--stagger", `${Math.min(digitFromRight * 28, 196)}ms`);
        track.style.setProperty("--d", animateInitial ? "0" : ch);
        track.innerHTML = DIGIT_TRACK_HTML;
        col.appendChild(track);
        wrap.appendChild(col);
      } else {
        const sep = document.createElement("span");
        sep.className = "odo-sep";
        sep.textContent = ch;
        wrap.appendChild(sep);
      }
    }
    node.textContent = "";
    node.setAttribute("aria-label", text);
    node.appendChild(wrap);
    node.dataset.odoShape = shape;
    node.dataset.odoText = text;
    if (animateInitial) {
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          const cols = wrap.querySelectorAll(".odo-col");
          let dIdx = 0;
          for (const ch of chars) {
            if (ch >= "0" && ch <= "9") {
              const col = cols[dIdx++];
              const tr = col?.firstElementChild;
              if (tr) tr.style.setProperty("--d", ch);
            }
          }
        });
      });
    }
    return;
  }

  node.setAttribute("aria-label", text);
  node.dataset.odoText = text;
  const children = wrap.children;
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i];
    if (ch >= "0" && ch <= "9") {
      const col = children[i];
      const track = col?.firstElementChild;
      if (!track) continue;
      const curD = track.style.getPropertyValue("--d");
      if (curD !== ch) {
        track.style.setProperty("--d", ch);
        col.classList.add("spin");
        if (col._spinTimer) clearTimeout(col._spinTimer);
        col._spinTimer = setTimeout(() => {
          col._spinTimer = 0;
          col.classList.remove("spin");
        }, 620);
      }
    }
  }
}

const fleetCounter = {
  initialized: false,
  live: 1,
  serverLive: 0,
  serverLedgersBase: 0,
  hasValue: { live: false, total: false, ledgers: false },
  displayed: { live: 0, total: 0, ledgers: 0 },
  targets: { live: 0, total: 0, ledgers: 0 },
  stepTimers: { live: [], total: [], ledgers: [] },
  tickTimers: { live: 0, total: 0, ledgers: 0 },
  waveTimer: 0,
  deltaTimer: 0,
};

function clearStepTimers(key) {
  const arr = fleetCounter.stepTimers[key];
  if (arr && arr.length) {
    while (arr.length) clearTimeout(arr.pop());
  }
}

function animateCounterValue(key, targetValue, durationMs = 650) {
  const selector = FLEET_SELECTORS[key];
  if (!selector) return;
  const nextTarget = Math.max(0, Math.floor(Number(targetValue) || 0));
  const nodes = document.querySelectorAll(selector);
  const firstRender = !fleetCounter.hasValue[key];
  fleetCounter.hasValue[key] = true;

  if (!nodes.length) {
    fleetCounter.displayed[key] = nextTarget;
    fleetCounter.targets[key] = nextTarget;
    return;
  }

  const reducedMotion = Boolean(
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
  clearStepTimers(key);

  if (reducedMotion || durationMs <= 0) {
    fleetCounter.displayed[key] = nextTarget;
    fleetCounter.targets[key] = nextTarget;
    const txt = nextTarget.toLocaleString();
    nodes.forEach((n) => renderOdometer(n, txt, false));
    return;
  }

  if (firstRender) {
    fleetCounter.displayed[key] = nextTarget;
    fleetCounter.targets[key] = nextTarget;
    const txt = nextTarget.toLocaleString();
    nodes.forEach((n) => renderOdometer(n, txt, true));
    return;
  }

  if (nextTarget === fleetCounter.displayed[key]) {
    fleetCounter.targets[key] = nextTarget;
    const txt = nextTarget.toLocaleString();
    nodes.forEach((n) => renderOdometer(n, txt, false));
    return;
  }

  const fromVal = fleetCounter.displayed[key];
  const diff = nextTarget - fromVal;
  fleetCounter.targets[key] = nextTarget;

  if (diff > 0) {
    nodes.forEach((n) => n.classList.add("is-ticking"));
    if (fleetCounter.tickTimers[key]) clearTimeout(fleetCounter.tickTimers[key]);
    fleetCounter.tickTimers[key] = setTimeout(() => {
      fleetCounter.tickTimers[key] = 0;
      document.querySelectorAll(selector).forEach((n) => n.classList.remove("is-ticking"));
    }, 750);
  }

  // Cascade large jumps in 3 crisp mechanical drum steps so hundreds/tens/ones reels visibly roll!
  if (Math.abs(diff) >= 6 && durationMs >= 500) {
    const step1 = Math.round(fromVal + diff * 0.36);
    const step2 = Math.round(fromVal + diff * 0.74);
    fleetCounter.displayed[key] = step1;
    nodes.forEach((n) => renderOdometer(n, step1.toLocaleString(), false));
    fleetCounter.stepTimers[key].push(
      setTimeout(() => {
        fleetCounter.displayed[key] = step2;
        document.querySelectorAll(selector).forEach((n) => renderOdometer(n, step2.toLocaleString(), false));
      }, 240),
      setTimeout(() => {
        fleetCounter.displayed[key] = nextTarget;
        document.querySelectorAll(selector).forEach((n) => renderOdometer(n, nextTarget.toLocaleString(), false));
      }, 490)
    );
  } else {
    fleetCounter.displayed[key] = nextTarget;
    const txt = nextTarget.toLocaleString();
    nodes.forEach((n) => renderOdometer(n, txt, false));
  }
}

function triggerConsensusShockwave(deltaLedgers) {
  document.querySelectorAll(".fleet-strip").forEach((strip) => {
    strip.classList.remove("pulse-wave");
    void strip.offsetWidth;
    strip.classList.add("pulse-wave");
  });
  if (fleetCounter.waveTimer) clearTimeout(fleetCounter.waveTimer);
  fleetCounter.waveTimer = setTimeout(() => {
    document.querySelectorAll(".fleet-strip").forEach((strip) => strip.classList.remove("pulse-wave"));
  }, 980);

  if (deltaLedgers > 0) {
    const label = `+${deltaLedgers.toLocaleString()}`;
    document.querySelectorAll("[data-fleet-delta]").forEach((chip) => {
      chip.textContent = label;
      chip.classList.add("pop");
    });
    if (fleetCounter.deltaTimer) clearTimeout(fleetCounter.deltaTimer);
    fleetCounter.deltaTimer = setTimeout(() => {
      document.querySelectorAll("[data-fleet-delta]").forEach((chip) => chip.classList.remove("pop"));
    }, 1750);
  }

  const desk = el("desk-mode-overlay");
  if (desk && desk.classList.contains("open")) {
    desk.classList.remove("close-shock");
    void desk.offsetWidth;
    desk.classList.add("close-shock");
    setTimeout(() => desk.classList.remove("close-shock"), 850);
    if (typeof triggerWallQuorumBurst === "function") {
      triggerWallQuorumBurst(state.latestQuorumHeaderSeq || state.latestQuorumSeq || 0);
    }
  }
}

function applyEffectiveLiveClients(count) {
  const n = Math.max(1, Math.floor(Number(count) || 1));
  const changed = n !== state.activeClients;
  state.activeClients = n;
  fleetCounter.live = n;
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

let liveDropTimer = 0;

function maxMapValue(map, fallback = 0) {
  if (!map || !map.size) return fallback;
  let m = fallback;
  for (const v of map.values()) {
    if (v > m) m = v;
  }
  return m;
}

function commitLiveClients(effective) {
  applyEffectiveLiveClients(effective);
  animateCounterValue("live", effective, 600);
}

function computeEffectiveLive() {
  if (fleetCounter.serverLive > 0) {
    return Math.max(1, fleetCounter.serverLive);
  }
  return Math.max(state.relayClients || 1, 1);
}

function scheduleLiveClients(rawEffective, forceImmediate = false) {
  const next = Math.max(1, Math.floor(Number(rawEffective) || 1));
  const current = state.activeClients || 0;
  // Upward increases, first paint, or initial authoritative server sync apply immediately
  if (forceImmediate || current === 0 || next >= current) {
    if (liveDropTimer) {
      clearTimeout(liveDropTimer);
      liveDropTimer = 0;
    }
    commitLiveClients(next);
    return;
  }
  if (!liveDropTimer) {
    liveDropTimer = setTimeout(() => {
      liveDropTimer = 0;
      commitLiveClients(computeEffectiveLive());
    }, 12000);
  }
}

function updateActiveClients(count, relay) {
  const relayN = Math.max(1, Math.floor(Number(count) || 1));
  if (!state.relayClientsByOrigin) state.relayClientsByOrigin = new Map();
  const key = relay?.origin || relay?.httpBase || "primary";
  state.relayClientsByOrigin.set(key, relayN);
  const maxRelay = maxMapValue(state.relayClientsByOrigin, relayN);
  state.relayClients = maxRelay;
  // Once IP-deduplicated serverLive is available, ignore raw unverified WS socket churn
  if (fleetCounter.serverLive > 0) return;
  scheduleLiveClients(maxRelay);
}

function updateRelayPeers(count, relay) {
  const peerN = Math.max(0, Math.floor(Number(count) || 0));
  if (!state.relayPeersByOrigin) state.relayPeersByOrigin = new Map();
  const key = relay?.origin || relay?.httpBase || "primary";
  state.relayPeersByOrigin.set(key, peerN);
  const maxPeers = maxMapValue(state.relayPeersByOrigin, peerN);
  document
    .querySelectorAll("[data-peer-count]")
    .forEach((n) => (n.textContent = `${maxPeers} hub${maxPeers === 1 ? "" : "s"}`));
}

function syncFleetCounters(data) {
  if (!data || typeof data !== "object") return;
  const serverLive = Math.max(0, Math.floor(Number(data.live_count) || 0));
  const serverTotal = Math.max(0, Math.floor(Number(data.total_count) || 0));
  const serverLedgers = Math.max(0, Math.floor(Number(data.total_ledgers_verified) || 0));

  const hadServerLive = fleetCounter.serverLive > 0;
  fleetCounter.serverLive = serverLive;
  const effectiveLive = computeEffectiveLive();
  scheduleLiveClients(effectiveLive, !hadServerLive && serverLive > 0);

  if (serverTotal > 0 || !fleetCounter.hasValue.total) {
    const nextTotal = Math.max(serverTotal, effectiveLive);
    animateCounterValue("total", nextTotal, 700);
  }

  if (serverLedgers > 0 || !fleetCounter.hasValue.ledgers) {
    fleetCounter.serverLedgersBase = Math.max(fleetCounter.serverLedgersBase, serverLedgers);
    const reconciledLedgers = Math.max(
      fleetCounter.displayed.ledgers,
      fleetCounter.targets.ledgers,
      serverLedgers
    );
    animateCounterValue("ledgers", reconciledLedgers, 850);
  }
  fleetCounter.initialized = true;
}

function tickFleetConsensusLedger() {
  const liveNodes = Math.max(1, fleetCounter.live || state.activeClients || 1);
  if (!fleetCounter.hasValue.ledgers) {
    triggerConsensusShockwave(liveNodes);
    return;
  }
  const maxOptimistic = fleetCounter.serverLedgersBase + Math.max(30, liveNodes * 18);
  const currentTarget = Math.max(fleetCounter.displayed.ledgers, fleetCounter.targets.ledgers);
  const headroom = maxOptimistic - currentTarget;
  const delta = headroom >= liveNodes ? liveNodes : headroom > 1 ? headroom : 1;
  animateCounterValue("ledgers", currentTarget + delta, 900);
  triggerConsensusShockwave(delta);
}

/* ---------- 5-Theme Cockpit Studio (Pure Asphalt, Sunset Keys, Phosphor CRT, Night Grid, Salt Flat) ---------- */
const THEMES = [
  {
    id: "asphalt",
    name: "Pure Asphalt",
    sub: "Pitwall Dark",
    metaColor: "#0D0C0B",
    swatches: ["#0D0C0B", "#2EE898", "#F3EFE6"],
  },
  {
    id: "vice",
    name: "Sunset Keys",
    sub: "Neon Dusk",
    metaColor: "#11071F",
    swatches: ["#11071F", "#FF2E93", "#00F0FF"],
  },
  {
    id: "phosphor",
    name: "Phosphor CRT",
    sub: "84 Mainframe",
    metaColor: "#040A06",
    swatches: ["#040A06", "#3CE865", "#C8FF4D"],
  },
  {
    id: "cyber",
    name: "Night Grid",
    sub: "2099 Cyber",
    metaColor: "#070912",
    swatches: ["#070912", "#FCEE0A", "#00E5FF"],
  },
  {
    id: "daylight",
    name: "Salt Flat",
    sub: "High Noon",
    metaColor: "#F7F6F2",
    swatches: ["#F7F6F2", "#0A9940", "#141413"],
  },
];

const THEME_ALIASES = {
  dark: "asphalt",
  light: "daylight",
  sunset: "vice",
  miami: "vice",
  crt: "phosphor",
  matrix: "phosphor",
  grid: "cyber",
};

function resolveThemeId(raw) {
  const key = String(raw || "").trim().toLowerCase();
  const mapped = THEME_ALIASES[key] || key;
  return THEMES.some((t) => t.id === mapped) ? mapped : "asphalt";
}

let currentThemeId = "asphalt";

function renderThemePickers() {
  document.querySelectorAll("[data-theme-picker]").forEach((grid) => {
    if (!grid.dataset.rendered) {
      grid.innerHTML = THEMES.map(
        (t) => `
        <button type="button" class="theme-card" data-select-theme="${esc(t.id)}" aria-pressed="false">
          <span class="theme-swatches" aria-hidden="true">
            ${t.swatches.map((hex) => `<i class="theme-dot" style="background:${esc(hex)}"></i>`).join("")}
          </span>
          <span class="theme-card-name">${esc(t.name)}</span>
          <span class="theme-card-sub">${esc(t.sub)}</span>
        </button>`
      ).join("");
      grid.querySelectorAll("[data-select-theme]").forEach((btn) => {
        btn.addEventListener("click", () => applyTheme(btn.dataset.selectTheme));
      });
      grid.dataset.rendered = "1";
    }
    grid.querySelectorAll("[data-select-theme]").forEach((btn) => {
      const active = btn.dataset.selectTheme === currentThemeId;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
      if (active && grid.closest(".intro-theme-box")) {
        btn.scrollIntoView({ block: "nearest", inline: "nearest" });
      }
    });
  });
}

function applyTheme(rawTheme) {
  const id = resolveThemeId(rawTheme);
  currentThemeId = id;
  const meta = THEMES.find((t) => t.id === id) || THEMES[0];
  if (id === "asphalt") {
    delete document.documentElement.dataset.theme;
  } else {
    document.documentElement.dataset.theme = id;
  }
  if (el("meta-theme-color")) {
    el("meta-theme-color").setAttribute("content", meta.metaColor);
  }
  document.querySelectorAll("[data-theme-label]").forEach((node) => {
    node.textContent = meta.name;
  });
  renderThemePickers();
  try {
    localStorage.setItem("challenger_theme", id);
  } catch {}
}

function cycleTheme() {
  const idx = THEMES.findIndex((t) => t.id === currentThemeId);
  const next = THEMES[(idx + 1) % THEMES.length];
  applyTheme(next.id);
}

const initialUrlTheme = (() => {
  try {
    return new URLSearchParams(location.search).get("theme");
  } catch {
    return null;
  }
})();
const savedTheme = (() => {
  try {
    return localStorage.getItem("challenger_theme");
  } catch {
    return null;
  }
})();
applyTheme(initialUrlTheme || savedTheme || "asphalt");

document.querySelectorAll("[data-theme-cycle], [data-theme-toggle]").forEach((btn) => {
  btn.addEventListener("click", cycleTheme);
});

/* ---------- Tab Navigation (syncs mobile tabs + tablet/desktop sidebar) ---------- */
const TAB_TITLES = {
  overview: "Overview",
  pay: "Pay P2P (Experimental)",
  vpn: "Shield dVPN (Experimental)",
  mesh: "Mesh Network (Experimental)",
  verify: "Verify Account",
  ledger: "Ledger & Audit",
  squads: "Squad Wars",
  leaderboard: "Uptime Leaderboard",
  settings: "Settings & RPC",
};

let activeTab = "overview";
let lastUserActivityAt = Date.now();

function syncCompactMode() {
  const compact =
    document.visibilityState === "hidden" ||
    activeTab !== "overview" ||
    Date.now() - lastUserActivityAt > 60000;
  state.client?.setCompactMode(compact);
}

function onUserActivity() {
  const now = Date.now();
  if (now - lastUserActivityAt < 1000 && !state.client?.compactMode) return;
  lastUserActivityAt = now;
  if (state.client?.compactMode) {
    syncCompactMode();
  }
}

["pointerdown", "keydown", "touchstart"].forEach((evt) => {
  window.addEventListener(evt, onUserActivity, { passive: true });
});

function closeMobileSidebar() {
  el("app-sidebar")?.classList.remove("mobile-open");
  el("sidebar-backdrop")?.classList.remove("open");
}

function switchTab(tabName) {
  activeTab = tabName;
  closeMobileSidebar();
  document.querySelectorAll("[data-tab]").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${tabName}`));
  if (el("workspace-title")) el("workspace-title").textContent = TAB_TITLES[tabName] || "Overview";
  syncCompactMode();
  if (tabName === "leaderboard" && typeof refreshLeaderboard === "function") {
    refreshLeaderboard();
  } else if (tabName === "squads" && typeof refreshSquads === "function") {
    refreshSquads();
  } else if (tabName === "pay" && payController) {
    payController.onTabOpened();
  } else if (tabName === "mesh") {
    const host = el("mesh-shadow-host");
    if (host && !host.dataset.meshMounted) {
      host.dataset.meshMounted = "1";
      import("./mesh-lab.js?v=18")
        .then((mod) => mod.mountMeshInShadow(host))
        .catch((err) => {
          host.dataset.meshMounted = "";
          console.error("Failed to mount Mesh tab:", err);
        });
    }
  }
}

if (el("mobile-menu-btn")) {
  el("mobile-menu-btn").addEventListener("click", () => {
    const sb = el("app-sidebar");
    const bd = el("sidebar-backdrop");
    if (!sb) return;
    const opening = !sb.classList.contains("mobile-open");
    sb.classList.toggle("mobile-open", opening);
    bd?.classList.toggle("open", opening);
  });
}
if (el("sidebar-backdrop")) {
  el("sidebar-backdrop").addEventListener("click", closeMobileSidebar);
}
if (el("mobile-sidebar-close")) {
  el("mobile-sidebar-close").addEventListener("click", closeMobileSidebar);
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
function fallbackOriginRelay() {
  try {
    return normalizeRelay(location.origin);
  } catch {
    const isHttps = location.protocol === "https:";
    const httpProto = isHttps ? "https:" : "http:";
    const wsProto = isHttps ? "wss:" : "ws:";
    return {
      httpBase: `${httpProto}//${location.host}`,
      wsBase: `${wsProto}//${location.host}/ws`,
      origin: `${httpProto}//${location.host}`,
      display: location.host || "localhost",
    };
  }
}

function defaultRelayList() {
  try {
    const saved = (localStorage.getItem("challenger_relay_url") || "").trim();
    if (saved) {
      const parsed = parseRelayList(saved);
      if (parsed.length > 0) return parsed;
    }
  } catch {
    try {
      localStorage.removeItem("challenger_relay_url");
    } catch {}
  }
  const primary = fallbackOriginRelay();
  const isOfficialHost =
    primary.origin === "https://light.challenger.sh" ||
    primary.origin === "https://light.lukejudges.com" ||
    location.hostname.endsWith(".pages.dev");
  if (isOfficialHost) {
    try {
      const cached = sessionStorage.getItem("challenger_fastest_relays_v2");
      if (cached) {
        const parsed = parseRelayList(cached);
        if (parsed.length > 0) return parsed;
      }
    } catch {}
    try {
      return [
        normalizeRelay("https://mesh.challenger.sh"),
        normalizeRelay("https://us-east.light.lukejudges.com"),
        normalizeRelay("https://us-west.light.lukejudges.com"),
        normalizeRelay("https://apac.light.lukejudges.com"),
        normalizeRelay("https://gcc.lukejudges.com"),
      ];
    } catch {}
  }
  return [primary];
}

// Background regional RTT race: if user didn't pin a custom relay, pick the closest live relay from network.json
(async function autoSelectClosestGlobalRelay() {
  try {
    if ((localStorage.getItem("challenger_relay_url") || "").trim()) return;
    if (
      location.origin !== "https://light.challenger.sh" &&
      location.origin !== "https://light.lukejudges.com" &&
      !location.hostname.endsWith(".pages.dev")
    ) return;
    if (sessionStorage.getItem("challenger_fastest_relays_v2")) return;
    const r = await fetch("https://challenger.sh/network.json", { cache: "no-store" });
    if (!r.ok) return;
    const data = await r.json();
    const nodes = (data?.nodes || []).filter(
      (n) =>
        n &&
        n.healthy !== false &&
        typeof n.url === "string" &&
        n.url.startsWith("https://") &&
        (!Array.isArray(n.capabilities) || n.capabilities.includes("compact_ws"))
    );
    if (nodes.length < 2) return;
    const probed = await Promise.all(
      nodes.map(async (n) => {
        const u = n.health_url || `${n.url.replace(/\/$/, "")}/health`;
        const ac = new AbortController();
        const tm = setTimeout(() => ac.abort(), 2500);
        const t0 = performance.now();
        try {
          const pr = await fetch(u, { cache: "no-store", signal: ac.signal });
          clearTimeout(tm);
          return { url: n.url, rtt: pr.ok ? performance.now() - t0 : Infinity };
        } catch {
          clearTimeout(tm);
          return { url: n.url, rtt: Infinity };
        }
      })
    );
    const live = probed.filter((p) => Number.isFinite(p.rtt)).sort((a, b) => a.rtt - b.rtt);
    if (!live.length) return;
    const ordered = live.map((p) => p.url);
    sessionStorage.setItem("challenger_fastest_relays_v2", ordered.join(","));
    const curOrigin = state.activeRelays?.[0]?.origin;
    const bestRtt = live[0].rtt;
    const curEntry = live.find((p) => p.url === curOrigin);
    if (curOrigin && ordered[0] !== curOrigin && (!curEntry || curEntry.rtt - bestRtt > 25)) {
      pushFeed(`Mesh auto-routed to fastest regional relay: ${new URL(ordered[0]).host} (${Math.round(bestRtt)} ms)`);
      connectRelays(ordered);
    }
  } catch { /* non-fatal */ }
})();

function stripQueryParam(paramName) {
  try {
    const url = new URL(location.href);
    if (!url.searchParams.has(paramName)) return;
    url.searchParams.delete(paramName);
    history.replaceState(null, "", `${url.pathname}${url.search}${url.hash}`);
  } catch {}
}

function inspectPendingQueryRelay() {
  let rawRelayParam = "";
  try {
    rawRelayParam = (new URLSearchParams(location.search).get("relay") || "").trim();
  } catch {
    return;
  }
  if (!rawRelayParam) return;

  let requestedCfgs;
  try {
    requestedCfgs = parseRelayList(rawRelayParam, { rejectPrivateHosts: true });
  } catch (err) {
    stripQueryParam("relay");
    pushFeed(`Blocked unsafe ?relay= URL parameter: ${err.message || String(err)}`);
    return;
  }
  if (!requestedCfgs.length) {
    stripQueryParam("relay");
    return;
  }

  const currentBases = (state.activeRelays || []).map((c) => c.httpBase).join(",");
  const requestedBases = requestedCfgs.map((c) => c.httpBase).join(",");
  if (currentBases === requestedBases) {
    stripQueryParam("relay");
    return;
  }

  const banner = el("relay-confirm-banner");
  const originEl = el("relay-confirm-origin");
  const acceptBtn = el("relay-confirm-accept");
  const cancelBtn = el("relay-confirm-cancel");
  const summaryText = requestedCfgs.map((c) => c.httpBase).join(", ");

  if (!banner || !originEl || !acceptBtn || !cancelBtn) {
    const ok = window.confirm(
      `Connect to untrusted custom transport relay(s)?\n\n${summaryText}\n\nRelays can observe your IP or withhold data. Only XRPL Mainnet proofs signed by the pinned UNL publisher key will be accepted.`
    );
    stripQueryParam("relay");
    if (ok) connectRelays(requestedCfgs);
    return;
  }

  originEl.textContent = summaryText;
  banner.classList.add("open");

  const onAccept = () => {
    cleanup();
    stripQueryParam("relay");
    connectRelays(requestedCfgs);
  };
  const onCancel = () => {
    cleanup();
    stripQueryParam("relay");
    pushFeed(`Ignored unconfirmed ?relay= parameter (${summaryText})`);
  };
  function cleanup() {
    banner.classList.remove("open");
    acceptBtn.removeEventListener("click", onAccept);
    cancelBtn.removeEventListener("click", onCancel);
  }
  acceptBtn.addEventListener("click", onAccept);
  cancelBtn.addEventListener("click", onCancel);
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
  const deskBar = el("desk-vbar");
  if (deskBar) {
    if (deskBar.childElementCount !== total) {
      deskBar.innerHTML = "";
      for (let i = 0; i < total; i++) {
        const dd = document.createElement("span");
        dd.className = "desk-vdot";
        deskBar.appendChild(dd);
      }
    }
    const dKids = deskBar.children;
    for (let i = 0; i < total; i++) {
      dKids[i].classList.toggle("on", i < lit);
    }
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
  el("sig-count").textContent = (Number(state.unlVerifiedSigs) || 0).toLocaleString();
  el("sig-speed").textContent = `${Number(state.lastSigUs) || 0} µs`;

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
    const totalVal = unl ? unl.validator_count : res.quorum_required;
    const qRatio = `${res.quorum_count}/${totalVal}`;
    state.lastQuorumRatio = qRatio;
    enableVerifyButtons();
    state.recentLedgers.unshift({
      seq: res.ledger_seq,
      hash: res.ledger_hash,
      quorum: `${qRatio} ✓`,
    });
    if (state.recentLedgers.length > 8) state.recentLedgers.length = 8;
    renderRecentLedgers();
    if (typeof pushChainTapeBlock === "function") {
      pushChainTapeBlock(res.ledger_seq, res.ledger_hash, "", qRatio);
    }
    if (typeof triggerWallQuorumBurst === "function") {
      triggerWallQuorumBurst(res.ledger_seq);
    }
    pushFeed(`QUORUM #${res.ledger_seq} (${res.quorum_count}/${res.quorum_required}) ${shortHex(res.ledger_hash)}`);
  }
}

/* ---------- ChallengerLightClient Lifecycle ---------- */
function connectRelays(rawList) {
  if (state.client && payController?.isSendInFlight()) {
    pendingRelayReconnect = rawList;
    pushFeed("Relay switch deferred until in-flight Challenger Pay payment settles");
    return;
  }
  pendingRelayReconnect = null;
  if (state.client) state.client.disconnect();
  let cfgs = [];
  try {
    cfgs = rawList
      .slice(0, MAX_RELAYS)
      .map((u) => (typeof u === "string" ? normalizeRelay(u) : u));
  } catch (err) {
    pushFeed(`Relay URL fallback applied: ${err.message || String(err)}`);
    cfgs = [fallbackOriginRelay()];
  }
  if (!cfgs.length) cfgs = [fallbackOriginRelay()];
  state.activeRelays = cfgs;
  state.unlVerifiedSigs = 0;
  state.unlVerifiedProposals = 0;
  state.relayClientsByOrigin = new Map();
  state.relayPeersByOrigin = new Map();

  el("relay-host").textContent =
    cfgs.length > 1 ? `${cfgs[0].display} (+${cfgs.length - 1} backup)` : cfgs[0].display;
  el("relay-input").value = cfgs.map((c) => c.httpBase).join(", ");
  setStatus("Connecting", false);

  const client = new ChallengerLightClient({
    network: "mainnet",
    relays: cfgs.map((c) => c.httpBase),
  });
  state.client = client;
  syncCompactMode();
  if (!payController) {
    payController = initChallengerPay({
      client,
      getClient: () => state.client,
      apiBase: "https://challenger.sh",
      pushFeed,
      onSwitchToPay: () => switchTab("pay"),
      onSendComplete: () => {
        if (pendingRelayReconnect) {
          const nextRelays = pendingRelayReconnect;
          pendingRelayReconnect = null;
          connectRelays(nextRelays);
        }
      },
    });
  } else {
    payController.setClient(client);
  }

  function recordQuorumHeader(h) {
    if (!h || !h.quorum_validated || !h.hash || !h.account_hash) return;
    if (h.ledger_seq >= state.latestQuorumHeaderSeq) {
      const advanced = h.ledger_seq > state.latestQuorumHeaderSeq;
      state.latestQuorumHeaderSeq = h.ledger_seq;
      state.latestQuorumHash = String(h.hash).toLowerCase();
      state.latestAccountHash = String(h.account_hash).toLowerCase();
      el("account-root").textContent = shortHex(h.account_hash);
      enableVerifyButtons();
      if (h.ledger_seq > state.latestQuorumSeq) {
        state.latestQuorumSeq = h.ledger_seq;
      }
      if (advanced && typeof pushChainTapeBlock === "function") {
        pushChainTapeBlock(h.ledger_seq, h.hash, h.account_hash);
      }
      if (advanced && typeof onVerifiedLedgerAdvance === "function") {
        onVerifiedLedgerAdvance(h.ledger_seq);
      }
    }
  }

  client.on("relay_status", ({ relay, state: st, error, openCount }) => {
    if (st === "open") {
      setStatus("Live", true);
      pushFeed(`Connected to transport relay ${relay.display}`);
    } else {
      const rKey = relay?.origin || relay?.httpBase;
      if (rKey) {
        state.relayClientsByOrigin?.delete(rKey);
        state.relayPeersByOrigin?.delete(rKey);
        state.relayClients = maxMapValue(state.relayClientsByOrigin, 1);
      }
      if (st === "rejected") {
        pushFeed(`RELAY REJECTED: ${error}`);
        if (openCount === 0) setStatus("Offline", false);
      } else if (st === "error") {
        if (openCount === 0) setStatus("Offline", false);
      } else if (st === "closed" && openCount === 0) {
        setStatus("Reconnecting", false);
      }
    }
  });

  client.on("hello", ({ network, peers, activeClients, relay }) => {
    if (state.currentNetwork && state.currentNetwork !== network) {
      state.latestQuorumSeq = 0;
      state.latestQuorumHeaderSeq = 0;
      state.latestQuorumHash = "";
      state.latestAccountHash = "";
    }
    state.currentNetwork = network;
    if (typeof activeClients === "number") updateActiveClients(activeClients, relay);
    markBootStep("net", `${peers} hubs ✓`);
    document.querySelectorAll("[data-network-badge]").forEach((n) => (n.textContent = network.toUpperCase()));
    updateRelayPeers(peers, relay);
  });

  client.on("peers", ({ count, relay }) => {
    updateRelayPeers(count, relay);
  });

  client.on("clients", ({ active, relay }) => {
    if (typeof active === "number") updateActiveClients(active, relay);
  });

  client.on("verifier_ready", ({ ms }) => {
    markBootStep("wasm", `${ms} ms ✓`);
    pushFeed(`WASM verifier initialized (${ms} ms)`);
  });

  client.on("unl", ({ summary, ms }) => {
    state.unlCount = summary.validator_count;
    state.quorumRequired = summary.quorum_required;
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
    if (!res.valid_sig || !res.on_unl) return;
    state.lastSigUs = us;
    state.unlVerifiedSigs += 1;
    if (typeof spawnWallPacket === "function") spawnWallPacket("val");
    updateQuorumUI(res, client.unl);
    if (res.quorum_met) {
      const cachedHdr = client.headers.get(res.ledger_hash);
      if (cachedHdr) recordQuorumHeader(cachedHdr);
    }
  });

  client.on("proposal", ({ res: p, us }) => {
    if (!p.valid_sig || !p.in_unl) return;
    state.unlVerifiedProposals += 1;
    if (typeof spawnWallPacket === "function") spawnWallPacket("prop");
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
        `${state.unlVerifiedProposals.toLocaleString()} UNL PRP\\0 proposals verified locally (${us} µs) · prev ${shortHex(p.previous_ledger)}`;
    }
    if (p.converged && state.lastConvergedTxSet !== p.leading_tx_set) {
      state.lastConvergedTxSet = p.leading_tx_set;
      pushFeed(
        `CONVERGED tx_set=${shortHex(p.leading_tx_set)} (${p.leading_proposers}/${total} UNL, r${p.propose_seq}, ${us} µs)`
      );
    }
  });

  client.on("header", ({ res: h, us }) => {
    if (h.quorum_validated) {
      recordQuorumHeader(h);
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
      const rawTxResult = cp.tx_result || result.meta?.TransactionResult;
      const txResult = rawTxResult || "UNKNOWN";
      const txSucceeded = rawTxResult === "tesSUCCESS";
      const deliveredAmount = txSucceeded
        ? (result.delivered_amount ??
          result.meta?.delivered_amount ??
          result.meta?.DeliveredAmount ??
          null)
        : null;
      const proof = {
        tx_hash: result.hash,
        ledger_seq: result.ledger_index,
        quorum_validated: cp.quorum_validated,
        transaction_hash: cp.transaction_hash,
        path_depth: cp.shamap_depth,
        tx_type: cp.tx_type || result.TransactionType,
        tx_result: txResult,
        tx_succeeded: txSucceeded,
        delivered_amount: deliveredAmount,
        tx_json: cp.tx_json || result,
        meta_json: result.meta,
      };
      renderTxProofSuccess(proof, cp.verify_ms ?? 0);
      pushFeed(
        `TX PROVEN ${shortHex(proof.tx_hash)} -> ${proof.tx_result}${proof.tx_succeeded ? "" : " (FAILED · 0 MOVED)"} in #${proof.ledger_seq} (${cp.verify_ms ?? 0} ms WASM)`
      );
    } else if (!silent && result.verified === true && result.exists === false) {
      const checkedCount = Math.max(1, Number(result.checked_ledgers) || 1);
      renderTxProofAbsent(
        txHash,
        checkedCount,
        result.ledger_index_min ?? result.ledger_index,
        result.ledger_index_max ?? result.ledger_index
      );
    } else if (!silent) {
      renderTxProofError(
        result.error_message || "Transaction proof unavailable from relay (not proven absent)."
      );
    }
  } catch (err) {
    if (!silent) renderTxProofError(err.message || String(err));
  }
}

function formatDeliveredAmount(amt) {
  if (amt === "unavailable") {
    return "Unavailable (not recorded in ledger metadata)";
  }
  if (typeof amt === "string" && /^\d+$/.test(amt)) {
    const drops = BigInt(amt);
    const whole = drops / 1_000_000n;
    const frac = String(drops % 1_000_000n).padStart(6, "0").replace(/0+$/, "");
    const xrpStr = frac ? `${whole}.${frac}` : `${whole}`;
    return `${formatXrpDisplay(xrpStr)} XRP`;
  }
  if (amt && typeof amt === "object") {
    if (amt.value !== undefined && amt.currency) {
      const issuerTag = amt.issuer ? ` (${shortHex(String(amt.issuer))})` : "";
      return `${amt.value} ${amt.currency}${issuerTag}`;
    }
    return JSON.stringify(amt);
  }
  return String(amt);
}

function renderTxProofSuccess(res, ms) {
  const out = el("tx-proof-out");
  const safeSeq = (Number(res.ledger_seq) || 0).toLocaleString();
  const txSucceeded = res.tx_succeeded === true && res.tx_result === "tesSUCCESS";
  const txResultLabel = res.tx_result || "UNKNOWN";
  const isPartialPayment = ((Number(res.tx_json?.Flags) || 0) & 0x00020000) !== 0;

  const statusPill = txSucceeded
    ? `<span class="pill ok">Proven Executed · tesSUCCESS</span>`
    : `<span class="pill" style="color:var(--err);border-color:rgba(239,68,68,0.45);">Included in Ledger · FAILED (${esc(txResultLabel)}) · 0 Funds Moved</span>`;

  const partialBadge = isPartialPayment
    ? `<span class="pill" style="margin-left:0.45rem;color:var(--warn);border-color:rgba(245,158,11,0.45);">Partial Payment Flag Set</span>`
    : "";

  const outcomeSection = txSucceeded
    ? res.delivered_amount != null
      ? `<div class="mono" style="margin:0.5rem 0 0.2rem;font-size:0.85rem;color:var(--ok-bright);font-weight:600;">
           Delivered: ${esc(formatDeliveredAmount(res.delivered_amount))}${partialBadge}
         </div>`
      : partialBadge
        ? `<div style="margin:0.45rem 0 0.2rem;">${partialBadge}</div>`
        : ""
    : `<p class="mono" style="margin:0.55rem 0 0.25rem;font-size:0.75rem;color:var(--err);font-weight:600;">
         Warning: <code>tec*</code> / non-<code>tesSUCCESS</code> transactions are included in the ledger strictly to burn the network fee and transferred ZERO funds.
       </p>`;

  out.innerHTML = `
    <div class="balance-card${txSucceeded ? "" : " err"}">
      ${statusPill}
      <div style="margin-top:0.55rem;font-size:1.05rem;font-weight:600;">
        ${esc(res.tx_type || "Transaction")} <span class="mono muted" style="font-size:0.76rem;">in #${safeSeq}</span>
      </div>
      ${outcomeSection}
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

function renderTxProofAbsent(txHash, checkedCount, minLedgerSeq, maxLedgerSeq) {
  const minN = Number(minLedgerSeq) || 0;
  const maxN = Number(maxLedgerSeq) || minN;
  const rangeLabel =
    minN > 0 && maxN > minN
      ? ` #${minN.toLocaleString()}–#${maxN.toLocaleString()}`
      : maxN > 0
        ? ` #${maxN.toLocaleString()}`
        : "";
  el("tx-proof-out").innerHTML = `
    <div class="balance-card">
      <span class="pill">Proven Absent in Checked Window</span>
      <p class="mono" style="margin:0.55rem 0 0;font-size:0.74rem;color:var(--text-2);">
        Transaction ${escapeHtml(shortHex(txHash))} was proven absent only across contiguous ledger window${escapeHtml(rangeLabel)} (${Number(checkedCount) || 1} ledger(s); full history not searched).
      </p>
    </div>
  `;
}

function renderTxProofError(msg) {
  el("tx-proof-out").innerHTML = `
    <div class="balance-card err">
      <span class="pill" style="color:var(--err);border-color:rgba(239,68,68,0.4);">Proof Unavailable · Not Proven Absent</span>
      <p class="mono" style="margin:0.5rem 0 0;font-size:0.74rem;color:var(--text-2);">${escapeHtml(msg)}</p>
    </div>
  `;
}

function renderSubmitSuccess(txHash, peersSent, relayHashMismatch = false) {
  const safePeers = Math.max(0, Number(peersSent) || 0);
  const mismatchNote = relayHashMismatch
    ? `<p class="mono" style="margin:0.4rem 0 0;font-size:0.7rem;color:var(--warn);">Note: A relay reported a different hash; displaying locally computed SHA-512Half(TXN\\0 || tx_blob).</p>`
    : "";
  el("submit-tx-out").innerHTML = `
    <div class="balance-card">
      <span class="pill ok">Broadcast to ${safePeers} XRPL P2P Hub${safePeers === 1 ? "" : "s"}</span>
      <div class="balance-addr" style="margin-top:0.5rem;">${escapeHtml(txHash)}</div>
      ${mismatchNote}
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
      el("tx-proof-out").innerHTML = `<div class="mono" style="font-size:0.74rem;color:var(--ok-bright);">Watching incoming quorum ledgers for ${escapeHtml(shortHex(txHash))}…</div>`;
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
      if (result.relay_hash_mismatch) {
        pushFeed(
          `WARN: relay reported mismatched tx_hash; using locally verified ${shortHex(result.tx_hash)}`
        );
      }
      renderSubmitSuccess(result.tx_hash, result.peers_sent, Boolean(result.relay_hash_mismatch));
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
    const cfgs = parseRelayList(val);
    if (!cfgs.length) throw new Error("Enter at least one valid relay URL");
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

/* ---------- OTA Service Worker Updates ---------- */
const otaState = {
  reg: null,
  updateReady: false,
  reloading: false,
  version: "",
  lastAutoCheckAt: 0,
  alreadyUpToDateClicked: false,
};

function setOtaStatus(msg, tone = "") {
  const box = el("ota-status-msg");
  if (!box) return;
  box.textContent = msg || "";
  box.style.color = tone === "ok" ? "var(--ok-bright)" : tone === "err" ? "var(--warn)" : "var(--mute)";
}

function markOtaUpdateReady() {
  otaState.updateReady = true;
  otaState.alreadyUpToDateClicked = false;
  el("ota-update-banner")?.classList.remove("hidden");
  const btn = el("ota-update-btn");
  if (btn) {
    btn.textContent = "Apply Update & Reload";
    btn.classList.remove("btn-secondary");
    btn.classList.add("btn-primary");
    btn.disabled = false;
  }
  setOtaStatus("New version downloaded — tap to reload.", "ok");
}

function querySwVersion() {
  const ctrl = navigator.serviceWorker?.controller;
  if (!ctrl) return;
  try {
    const ch = new MessageChannel();
    ch.port1.onmessage = (ev) => {
      if (ev.data && ev.data.type === "sw_version" && ev.data.version) {
        otaState.version = ev.data.version;
        if (el("pwa-version-label")) el("pwa-version-label").textContent = ev.data.version;
      }
    };
    ctrl.postMessage({ type: "GET_VERSION" }, [ch.port2]);
  } catch {}
}

function triggerOtaReload() {
  if (otaState.reloading) return;
  otaState.reloading = true;
  setOtaStatus("Applying update…", "ok");
  const hardReload = () => {
    try {
      const u = new URL(window.location.href);
      u.searchParams.set("_ota", String(Date.now()));
      window.location.replace(u.toString());
    } catch {
      window.location.reload();
    }
  };
  const waiting = otaState.reg?.waiting;
  if (waiting) {
    try {
      waiting.postMessage({ type: "SKIP_WAITING" });
    } catch {}
    setTimeout(hardReload, 700);
  } else {
    hardReload();
  }
}

try {
  const _u = new URL(window.location.href);
  if (_u.searchParams.has("_ota")) {
    _u.searchParams.delete("_ota");
    window.history.replaceState({}, "", _u.toString());
  }
} catch {}

async function checkOrApplyOtaUpdate() {
  const btn = el("ota-update-btn");
  if (otaState.updateReady) {
    triggerOtaReload();
    return;
  }
  if (!("serviceWorker" in navigator)) {
    window.location.reload();
    return;
  }
  if (otaState.alreadyUpToDateClicked) {
    // Second tap forces a full cache refresh & reload
    if (btn) btn.disabled = true;
    setOtaStatus("Refreshing cached app shell…");
    try {
      if ("caches" in window) {
        const keys = await caches.keys();
        await Promise.all(keys.map((k) => caches.delete(k)));
      }
      if (otaState.reg) await otaState.reg.update();
    } catch {}
    window.location.reload();
    return;
  }

  if (btn) {
    btn.disabled = true;
    btn.textContent = "Checking…";
  }
  setOtaStatus("Checking for newer Challenger Light build…");
  try {
    const reg = otaState.reg || (await navigator.serviceWorker.getRegistration());
    otaState.reg = reg || null;
    if (!reg) {
      window.location.reload();
      return;
    }
    const prevVersion = otaState.version;
    await reg.update();

    if (reg.waiting) {
      markOtaUpdateReady();
      triggerOtaReload();
      return;
    }
    if (reg.installing) {
      setOtaStatus("Downloading new version…", "ok");
      await new Promise((resolve) => {
        const sw = reg.installing;
        const done = () => resolve();
        sw.addEventListener("statechange", () => {
          if (sw.state === "installed" || sw.state === "activated" || sw.state === "redundant") done();
        });
        setTimeout(done, 8000);
      });
      if (reg.waiting || otaState.updateReady) {
        triggerOtaReload();
        return;
      }
    }

    querySwVersion();
    if (prevVersion && otaState.version && otaState.version !== prevVersion) {
      triggerOtaReload();
      return;
    }
    otaState.alreadyUpToDateClicked = true;
    setOtaStatus(`Up to date${otaState.version ? ` (${otaState.version})` : ""}. Tap again to force refresh.`, "ok");
    if (btn) {
      btn.textContent = "Force Refresh App";
      btn.disabled = false;
    }
  } catch (err) {
    setOtaStatus(`Update check failed: ${err.message}`, "err");
    if (btn) {
      btn.textContent = "Check for Update";
      btn.disabled = false;
    }
  }
}

if (el("ota-update-btn")) {
  el("ota-update-btn").addEventListener("click", checkOrApplyOtaUpdate);
}
if (el("ota-banner-btn")) {
  el("ota-banner-btn").addEventListener("click", triggerOtaReload);
}
if (el("ota-banner-dismiss")) {
  el("ota-banner-dismiss").addEventListener("click", () => {
    el("ota-update-banner")?.classList.add("hidden");
  });
}

if ("serviceWorker" in navigator) {
  let hadController = Boolean(navigator.serviceWorker.controller);
  navigator.serviceWorker.addEventListener("controllerchange", () => {
    querySwVersion();
    if (hadController) {
      if (otaState.reloading) {
        window.location.reload();
      } else {
        markOtaUpdateReady();
      }
    }
    hadController = true;
  });

  navigator.serviceWorker
    .register("./sw.js", { updateViaCache: "none" })
    .then((reg) => {
      otaState.reg = reg;
      querySwVersion();
      if (reg.waiting && navigator.serviceWorker.controller) {
        markOtaUpdateReady();
      }
      reg.addEventListener("updatefound", () => {
        const sw = reg.installing;
        if (!sw) return;
        sw.addEventListener("statechange", () => {
          if (sw.state === "installed" && navigator.serviceWorker.controller) {
            markOtaUpdateReady();
          }
        });
      });
      setInterval(() => {
        if (document.visibilityState === "visible") {
          reg.update().catch(() => {});
        }
      }, 15 * 60 * 1000);
    })
    .catch(() => {});
}

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") {
    lastUserActivityAt = Date.now();
    if (otaState.reg && Date.now() - otaState.lastAutoCheckAt > 60000) {
      otaState.lastAutoCheckAt = Date.now();
      otaState.reg.update().catch(() => {});
    }
    if (!state.client || !state.client.isConnected()) {
      connectRelays(pendingRelayReconnect || state.activeRelays || defaultRelayList());
    }
    if (typeof fetchLeaderboard === "function" && Date.now() - (lbState?.lastFetchAt || 0) > 15000) {
      fetchLeaderboard();
    }
  }
  syncCompactMode();
});

setInterval(syncCompactMode, 15000);

connectRelays(defaultRelayList());
inspectPendingQueryRelay();

/* ---------- Light Node Identity, Unique SVG PFP & Uptime Leaderboard ---------- */
const LB_API_BASE = "https://challenger.sh";
const LB_ADJS = [
  "Quorum", "Merkle", "ShaMap", "Ledger", "Apex", "Turbo", "Salt", "Zero",
  "Pulse", "Beacon", "Proof", "Delta", "Vortex", "Vector", "Prism", "Cipher",
  "Flux", "Orbit", "Nova", "Cobalt", "Nitro", "Mach", "Kinetic", "Verify",
];
const LB_NOUNS = [
  "Falcon", "Kestrel", "Sentinel", "Racer", "Watch", "Node", "Runner", "Relay",
  "Scout", "Spark", "Arrow", "Comet", "Anchor", "Forge", "Vanguard", "Pilot",
  "Drifter", "Specter", "Striker", "Harrier", "Sabre", "Mirage", "Viper", "Hornet",
];
const LB_TIERS = [
  { name: "Spark", min: 0, next: 3600, nextName: "Cruiser (1h)" },
  { name: "Cruiser", min: 3600, next: 12 * 3600, nextName: "Runner (12h)" },
  { name: "Runner", min: 12 * 3600, next: 3 * 86400, nextName: "Salt Flat (3d)" },
  { name: "Salt Flat", min: 3 * 86400, next: 14 * 86400, nextName: "Bonneville (14d)" },
  { name: "Bonneville", min: 14 * 86400, next: null, nextName: "Max Tier" },
];

function fnv1a(str) {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h >>> 0;
}

function getOrCreateNodeId() {
  let id = "";
  try {
    id = localStorage.getItem("challenger_light_node_id") || "";
  } catch {}
  if (!id || !/^[0-9a-f]{16,32}$/.test(id)) {
    const bytes = new Uint8Array(8);
    crypto.getRandomValues(bytes);
    id = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    try {
      localStorage.setItem("challenger_light_node_id", id);
    } catch {}
  }
  return id;
}

function getOrCreateAuthToken() {
  let tok = "";
  try {
    tok = localStorage.getItem("challenger_light_auth_token") || "";
  } catch {}
  if (!tok || !/^[0-9a-f]{64}$/.test(tok)) {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    tok = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    try {
      localStorage.setItem("challenger_light_auth_token", tok);
    } catch {}
  }
  return tok;
}

function getSavedPublicId() {
  try {
    const pid = (localStorage.getItem("challenger_light_public_id") || "").trim().toLowerCase();
    return /^[0-9a-f]{8,64}$/.test(pid) ? pid : "";
  } catch {
    return "";
  }
}

function savePublicId(rawPid) {
  const pid = String(rawPid || "").trim().toLowerCase();
  if (!/^[0-9a-f]{8,64}$/.test(pid)) return;
  lbState.publicId = pid;
  try {
    localStorage.setItem("challenger_light_public_id", pid);
  } catch {}
}

function generateCallsign(seedStr) {
  const h1 = fnv1a(seedStr + ":adj");
  const h2 = fnv1a(seedStr + ":noun");
  const adj = LB_ADJS[h1 % LB_ADJS.length];
  const noun = LB_NOUNS[h2 % LB_NOUNS.length];
  const tag = seedStr.slice(0, 2).toUpperCase();
  return `${adj}-${noun}-${tag}`;
}

function getOrCreateCallsign(nodeId) {
  let name = localStorage.getItem("challenger_light_callsign");
  if (!name || !name.trim()) {
    name = generateCallsign(nodeId);
    localStorage.setItem("challenger_light_callsign", name);
  }
  return name.trim();
}

function detectPlatform() {
  const ua = navigator.userAgent || "";
  if (/iphone|ipad|ipod/i.test(ua)) return "ios";
  if (/android/i.test(ua)) return "android";
  if (/macintosh|mac os x/i.test(ua)) return "macos";
  if (/windows/i.test(ua)) return "windows";
  if (/linux/i.test(ua)) return "linux";
  return "web";
}

const avatar32Cache = new Map();

function renderNodeAvatarSvg(seedInput, size = 64) {
  const nodeId = String(seedInput || "anon");
  const safeSize = Math.max(16, Math.min(1024, Math.floor(Number(size) || 64)));
  if (safeSize === 32) {
    const cached = avatar32Cache.get(nodeId);
    if (cached) return cached;
  }
  const bgs = ["#0D0C0B", "#0E1311", "#13110E", "#0E1117", "#140F14"];
  const accents = ["#2EE898", "#FFB23E", "#38BDF8", "#F3EFE6", "#FF5240", "#A78BFA", "#FB923C"];
  const h0 = fnv1a(nodeId + ":bg");
  const h1 = fnv1a(nodeId + ":c1");
  const h2 = fnv1a(nodeId + ":c2");
  const bg = bgs[h0 % bgs.length];
  const c1 = accents[h1 % accents.length];
  let c2 = accents[h2 % accents.length];
  if (c2 === c1) c2 = accents[(h2 + 2) % accents.length];

  // 5x5 symmetric geometric SHAMap/racing-patch glyph
  let bits = fnv1a(nodeId + ":grid");
  let cells = "";
  const pad = 10;
  const cell = 8.8; // 5 * 8.8 = 44 -> 10 + 44 + 10 = 64
  for (let row = 0; row < 5; row++) {
    for (let col = 0; col < 3; col++) {
      const bit = (bits >>> (row * 3 + col)) & 1;
      const alt = ((h1 >>> (row * 3 + col)) & 1) === 1;
      if (bit || (row === 2 && col === 2)) {
        const fill = (row === 2 && col === 2) ? c2 : (alt ? c2 : c1);
        const rx = col === 2 ? 1.5 : 1;
        const x1 = (pad + col * cell).toFixed(1);
        const y = (pad + row * cell).toFixed(1);
        const w = (cell - 1.2).toFixed(1);
        cells += `<rect x="${x1}" y="${y}" width="${w}" height="${w}" rx="${rx}" fill="${fill}"/>`;
        if (col < 2) {
          const mirrorCol = 4 - col;
          const x2 = (pad + mirrorCol * cell).toFixed(1);
          cells += `<rect x="${x2}" y="${y}" width="${w}" height="${w}" rx="${rx}" fill="${fill}"/>`;
        }
      }
    }
  }
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="${safeSize}" height="${safeSize}" role="img" aria-label="Node avatar">
    <rect width="64" height="64" fill="${bg}"/>
    <path d="M4 12V4h8M52 4h8v8M60 52v8h-8M12 60H4v-8" stroke="${c1}" stroke-opacity="0.45" stroke-width="1.5" fill="none"/>
    ${cells}
  </svg>`;
  if (safeSize === 32) {
    if (avatar32Cache.size >= 1200) {
      const oldestKey = avatar32Cache.keys().next().value;
      avatar32Cache.delete(oldestKey);
    }
    avatar32Cache.set(nodeId, svg);
  }
  return svg;
}

function fmtDuration(sec) {
  const s = Math.max(0, Math.floor(Number(sec) || 0));
  if (s < 60) return `${s}s`;
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function sanitizeTierSlug(name) {
  return (
    String(name || "spark")
      .toLowerCase()
      .replace(/\s+/g, "")
      .replace(/[^a-z0-9_-]/g, "") || "spark"
  );
}

function getSavedRefCode() {
  try {
    const rc = (localStorage.getItem("challenger_light_ref_code") || "").trim().toLowerCase();
    return /^[0-9a-f]{6,16}$/.test(rc) ? rc : "";
  } catch {
    return "";
  }
}

function saveRefCode(rawRc) {
  const rc = String(rawRc || "").trim().toLowerCase();
  if (!/^[0-9a-f]{6,16}$/.test(rc)) return;
  lbState.refCode = rc;
  try {
    localStorage.setItem("challenger_light_ref_code", rc);
  } catch {}
}

function captureReferralFromUrl(myNodeId, myPublicId, myRc) {
  try {
    const q = (new URLSearchParams(location.search).get("ref") || "").trim().toLowerCase();
    if (
      /^[0-9a-f]{6,16}$/.test(q) &&
      !myNodeId.startsWith(q) &&
      (!myPublicId || !myPublicId.startsWith(q)) &&
      (!myRc || q !== myRc)
    ) {
      if (!localStorage.getItem("challenger_light_referred_by")) {
        localStorage.setItem("challenger_light_referred_by", q);
      }
    }
  } catch {}
  try {
    return localStorage.getItem("challenger_light_referred_by") || "";
  } catch {
    return "";
  }
}

const lbState = {
  nodeId: getOrCreateNodeId(),
  authToken: getOrCreateAuthToken(),
  publicId: getSavedPublicId(),
  refCode: getSavedRefCode(),
  callsign: "",
  platform: detectPlatform(),
  window: "all",
  visibleLimit: 100,
  lastData: null,
  lastFetchAt: 0,
  checkedInitialMe: false,
  searchQuery: "",
  searchServerEntries: null,
  searchLoading: false,
  optIn: localStorage.getItem("challenger_light_lb_optin") !== "0",
  referredBy: "",
  ledgersPending: 0,
  lastBeatAt: 0,
  me: null,
};
lbState.callsign = getOrCreateCallsign(lbState.nodeId);
lbState.referredBy = captureReferralFromUrl(lbState.nodeId, lbState.publicId, lbState.refCode);

// Pre-derive publicId and refCode locally via SHA-256 on first boot so avatar & invite URL match server before first beat.
if ((!lbState.publicId || !lbState.refCode) && globalThis.crypto?.subtle) {
  (async () => {
    try {
      const enc = new TextEncoder();
      if (!lbState.publicId) {
        const pubBuf = await crypto.subtle.digest("SHA-256", enc.encode(`pub:${lbState.nodeId}`));
        const pubHex = Array.from(new Uint8Array(pubBuf), (b) => b.toString(16).padStart(2, "0"))
          .join("")
          .slice(0, 16);
        if (!lbState.publicId) savePublicId(pubHex);
      }
      if (!lbState.refCode) {
        const refBuf = await crypto.subtle.digest("SHA-256", enc.encode(`ref:${lbState.nodeId}`));
        const refHex = Array.from(new Uint8Array(refBuf), (b) => b.toString(16).padStart(2, "0"))
          .join("")
          .slice(0, 8);
        if (!lbState.refCode) saveRefCode(refHex);
      }
      renderMyIdentityCard();
    } catch {}
  })();
}

function myRefCode() {
  const rawRef = lbState.me?.ref_code ? String(lbState.me.ref_code).trim().toLowerCase() : "";
  if (/^[0-9a-zA-Z_-]{4,32}$/.test(rawRef)) return rawRef;
  if (lbState.refCode) return lbState.refCode;
  return lbState.nodeId.slice(0, 8);
}

function myInviteUrl() {
  return `https://light.challenger.sh/?ref=${encodeURIComponent(myRefCode())}`;
}

function myAvatarSeed() {
  return lbState.publicId || lbState.nodeId || lbState.callsign;
}

function renderMyIdentityCard() {
  const avatarSeed = myAvatarSeed();
  if (el("lb-my-avatar")) el("lb-my-avatar").innerHTML = renderNodeAvatarSvg(avatarSeed, 64);
  if (el("lb-callsign-input") && document.activeElement !== el("lb-callsign-input")) {
    el("lb-callsign-input").value = lbState.callsign;
  }
  if (el("lb-ref-url")) el("lb-ref-url").textContent = myInviteUrl();
  if (el("lb-my-sub")) {
    const pubLabel = (lbState.publicId || lbState.nodeId).slice(0, 8);
    el("lb-my-sub").textContent = `ID ${pubLabel} · ${lbState.platform.toUpperCase()} · ${lbState.optIn ? "Publishing 60s verified heartbeats" : "Leaderboard paused (Settings)"}`;
  }
  const me = lbState.me;
  const uptimeS = Number(me?.uptime_s) || 0;
  const score = Number(me?.score_s) || uptimeS || 0;
  const rawBoost = Number(me?.boost_mult ?? me?.boost_x) || 0;
  const boostX = rawBoost > 0 ? rawBoost : 1.0;
  const refs = Math.max(0, Math.floor(Number(me?.referrals_count) || 0));
  const pending = Math.max(0, Math.floor(Number(me?.pending_referrals) || 0));
  const rankNum = Math.max(0, Math.floor(Number(me?.rank) || 0));
  const streakS = Number(me?.streak_s) || 0;
  const ledgersVerified = Math.max(0, Math.floor(Number(me?.ledgers_verified) || 0));

  if (el("lb-my-boost")) {
    el("lb-my-boost").textContent = `${boostX.toFixed(boostX % 1 === 0 ? 1 : 2)}x${boostX > 1 ? " ⚡" : ""}`;
    el("lb-my-boost").classList.toggle("active", boostX > 1);
  }
  if (el("lb-ref-stats")) {
    const pendTxt = pending > 0 ? ` · ${pending} warming up (<30m)` : "";
    el("lb-ref-stats").textContent = `${refs} ${refs === 1 ? "recruit" : "recruits"}${pendTxt} · ${boostX.toFixed(boostX % 1 === 0 ? 1 : 2)}x speed`;
  }

  const tierObj = [...LB_TIERS].reverse().find((t) => score >= t.min) || LB_TIERS[0];
  if (el("lb-my-tier")) {
    el("lb-my-tier").textContent = tierObj.name;
    el("lb-my-tier").className = `lb-tier-badge lb-tier-${sanitizeTierSlug(tierObj.name)}`;
  }
  if (el("lb-my-rank")) el("lb-my-rank").textContent = rankNum > 0 ? `#${rankNum}` : "—";
  if (el("lb-my-uptime")) el("lb-my-uptime").textContent = fmtDuration(score);
  if (el("lb-my-streak")) el("lb-my-streak").textContent = fmtDuration(streakS);
  if (el("lb-my-ledgers")) el("lb-my-ledgers").textContent = ledgersVerified.toLocaleString();

  // Next-rank target + Daily Streak + 1x/day Streak Shield
  const targetEl = el("lb-next-target");
  if (targetEl) {
    if (rankNum === 1) {
      targetEl.innerHTML = `<strong>🏆 #1 on the Mainnet Leaderboard</strong>`;
    } else if (me?.next_target && Number(me.next_target.rank) > 0) {
      const nextRank = Math.max(1, Math.floor(Number(me.next_target.rank) || 0));
      const gapTxt = escapeHtml(fmtDuration(Math.max(1, Number(me.next_target.gap_s) || 1)));
      const tName = escapeHtml(me.next_target.callsign || "next operator");
      targetEl.innerHTML = `🎯 <strong>${gapTxt}</strong> behind <strong>#${nextRank}</strong> (${tName})`;
    } else if (rankNum > 1) {
      targetEl.textContent = `Ranked #${rankNum} · Keep verifying to climb`;
    } else {
      targetEl.textContent = "Verifying live ledgers to enter the rankings…";
    }
  }
  const dailyDays = Math.max(1, Math.floor(Number(me?.daily_streak) || 1));
  if (el("lb-daily-streak")) {
    el("lb-daily-streak").textContent = `🔥 ${dailyDays}d streak`;
  }
  const shieldEl = el("lb-streak-shield");
  if (shieldEl) {
    const ready = me ? me.shield_available !== false : true;
    shieldEl.textContent = ready ? "🛡 Shield Ready" : "🛡 Shield Used Today";
    shieldEl.classList.toggle("ready", ready);
  }
  const badgesEl = el("lb-badges-row");
  if (badgesEl) {
    const badges = Array.isArray(me?.badges) ? me.badges : [];
    const allowedTones = new Set(["gold", "emerald", "amber", "sky"]);
    badgesEl.innerHTML = badges
      .map((b) => {
        const tone = allowedTones.has(b.tone) ? b.tone : "";
        return `<span class="lb-badge-pill ${tone}">${escapeHtml(b.icon || "★")} ${escapeHtml(b.label || "")}</span>`;
      })
      .join("");
  }
  updateLiveTabTitle();

  let pct = 100;
  if (tierObj.next) {
    pct = Math.max(0, Math.min(100, Math.round(((score - tierObj.min) / (tierObj.next - tierObj.min)) * 100)));
    if (el("lb-prog-label")) el("lb-prog-label").textContent = `Next tier: ${tierObj.nextName}`;
  } else {
    if (el("lb-prog-label")) el("lb-prog-label").textContent = "Top tier unlocked: Bonneville";
  }
  if (el("lb-prog-pct")) el("lb-prog-pct").textContent = `${pct}%`;
  if (el("lb-prog-fill")) el("lb-prog-fill").style.width = `${pct}%`;
  syncIntroModalIdentity();
  if (typeof updateDeskModeDisplay === "function") updateDeskModeDisplay();
}

async function computeHeaderProof(nodeId, verifiedSeq, ledgerHashLower, accountHashLower) {
  if (!globalThis.crypto?.subtle) return null;
  const msg = `${nodeId}:${verifiedSeq}:${ledgerHashLower}:${accountHashLower}`;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(msg));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0"))
    .join("")
    .slice(0, 32);
}

async function sendLightHeartbeat(force = false) {
  if (!lbState.optIn) return;
  const hasHeader =
    state.latestQuorumHeaderSeq > 0 &&
    Boolean(state.latestQuorumHash) &&
    Boolean(state.latestAccountHash);
  const verifiedSeq = hasHeader ? state.latestQuorumHeaderSeq : state.latestQuorumSeq;
  if (!verifiedSeq || verifiedSeq <= 0) return;
  if (globalThis.crypto?.subtle && !hasHeader) return;
  const ledgerHash = hasHeader ? state.latestQuorumHash.toLowerCase() : "";
  const accountHash = hasHeader ? state.latestAccountHash.toLowerCase() : "";
  const now = Date.now();
  if (!force && now - lbState.lastBeatAt < 55000) return;
  lbState.lastBeatAt = now;
  const delta = Math.min(30, lbState.ledgersPending);
  lbState.ledgersPending = 0;
  try {
    const payload = {
      node_id: lbState.nodeId,
      auth_token: lbState.authToken,
      callsign: lbState.callsign,
      platform: lbState.platform,
      verified_seq: verifiedSeq,
      ledgers_delta: delta,
      referred_by: lbState.referredBy || undefined,
    };
    if (hasHeader) {
      const headerProof = await computeHeaderProof(
        lbState.nodeId.toLowerCase(),
        verifiedSeq,
        ledgerHash,
        accountHash
      );
      if (headerProof) {
        payload.ledger_hash = ledgerHash;
        payload.account_hash = accountHash;
        payload.header_proof = headerProof;
      }
    }
    const resp = await fetch(`${LB_API_BASE}/api/light/heartbeat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (resp.ok) {
      const data = await resp.json();
      if (data && data.ok) {
        if (data.public_id) savePublicId(data.public_id);
        else if (data.me?.public_id) savePublicId(data.me.public_id);
        if (data.ref_code) saveRefCode(data.ref_code);
        else if (data.me?.ref_code) saveRefCode(data.me.ref_code);
        if (data.callsign_adjusted && typeof data.callsign === "string" && data.callsign.trim()) {
          lbState.callsign = data.callsign.trim();
          try {
            localStorage.setItem("challenger_light_callsign", lbState.callsign);
          } catch {}
          const csInput = el("lb-callsign-input");
          if (csInput && document.activeElement !== csInput) {
            csInput.value = lbState.callsign;
          }
          pushFeed(`Callsign disambiguated to ${lbState.callsign}`);
        }
        if (data.shield_triggered) {
          pushFeed("🛡 Streak Shield activated — absorbed your disconnect gap and saved your streak!");
        }
        lbState.me =
          data.me && typeof data.me === "object"
            ? { ...(lbState.me || {}), ...data, ...data.me }
            : { ...(lbState.me || {}), ...data };
        renderMyIdentityCard();
        if (lbState.lastData) renderLeaderboardTable();
      }
    }
  } catch {}
}

function updateLiveTabTitle() {
  try {
    const seq = state.latestQuorumHeaderSeq || state.latestQuorumSeq || 0;
    const rankNum = Math.max(0, Math.floor(Number(lbState.me?.rank) || 0));
    if (seq > 0 && rankNum > 0) {
      document.title = `● #${Number(seq).toLocaleString()} · #${rankNum} — Challenger Light`;
    } else if (seq > 0) {
      document.title = `● #${Number(seq).toLocaleString()} — Challenger Light`;
    } else {
      document.title = "Challenger Light — Zero-Trust XRPL Node";
    }
  } catch {}
}

function onVerifiedLedgerAdvance() {
  lbState.ledgersPending += 1;
  tickFleetConsensusLedger();
  if (lbState.lastBeatAt === 0) {
    sendLightHeartbeat(true);
  }
  updateLiveTabTitle();
  if (typeof updateDeskModeDisplay === "function") updateDeskModeDisplay();
}

let lbFetchSeq = 0;
let lbSearchTimer = 0;
let lbSearchAbort = null;

function isEntryMe(e) {
  if (!e) return false;
  return Boolean(
    e.is_me ||
      (lbState.publicId && e.public_id && String(e.public_id).toLowerCase() === lbState.publicId) ||
      (e.node_id && e.node_id === lbState.nodeId)
  );
}

function entryDedupKey(e) {
  if (e?.public_id) return `pub:${String(e.public_id).toLowerCase()}`;
  if (e?.node_id) return `nid:${String(e.node_id).toLowerCase()}`;
  return `cs:${String(e?.callsign || "").toLowerCase()}:${Math.floor(Number(e?.rank) || 0)}`;
}

function synthesizeMeEntry(w) {
  const me = lbState.me;
  if (!me) return null;
  const rank =
    w === "sprint" && Number(me.sprint_rank) > 0
      ? Math.floor(Number(me.sprint_rank))
      : Math.max(0, Math.floor(Number(me.rank) || 0));
  if (rank <= 0) return null;
  const uptimeS = Number(me.uptime_s) || 0;
  const scoreS =
    w === "sprint" && me.sprint_score_s != null
      ? Number(me.sprint_score_s) || 0
      : Number(me.score_s) || uptimeS || 0;
  const tierObj = [...LB_TIERS].reverse().find((t) => scoreS >= t.min) || LB_TIERS[0];
  return {
    rank,
    public_id: lbState.publicId || me.public_id || lbState.nodeId,
    is_me: true,
    callsign: lbState.callsign || me.callsign || "Anon-Node",
    platform: lbState.platform || me.platform || "web",
    is_cli: Boolean(me.is_cli),
    tier: me.tier || tierObj.name,
    uptime_s: uptimeS,
    score_s: scoreS,
    sprint_score_s: Number(me.sprint_score_s) || 0,
    boost_x: Number(me.boost_mult ?? me.boost_x) || 1.0,
    referrals_count: Math.max(0, Math.floor(Number(me.referrals_count) || 0)),
    streak_s: Number(me.streak_s) || 0,
    ledgers_verified: Math.max(0, Math.floor(Number(me.ledgers_verified) || 0)),
    ref_code: myRefCode(),
    live: me.live !== undefined ? Boolean(me.live) : Boolean(state.client?.isConnected() ?? true),
  };
}

function renderLeaderboardRow(e, { isMe = false, extraClass = "" } = {}) {
  const rank = Math.max(0, Math.floor(Number(e.rank) || 0));
  const rCls = rank >= 1 && rank <= 3 ? `lb-rank-${rank}` : "";
  const uptimeS = Number(e.uptime_s) || 0;
  const streakS = Number(e.streak_s) || 0;
  const w = lbState.window || "all";
  const sc =
    w === "sprint" && e.sprint_score_s != null && e.score_s == null
      ? Number(e.sprint_score_s) || 0
      : Number(e.score_s) || uptimeS || 0;
  const rawBoost = Number(e.boost_mult ?? e.boost_x) || 0;
  const bx = rawBoost > 0 ? rawBoost : 1.0;
  const refs = Math.max(0, Math.floor(Number(e.referrals_count) || 0));
  const ledgersVerified = Math.max(0, Math.floor(Number(e.ledgers_verified) || 0));
  const tierClass = sanitizeTierSlug(e.tier || "spark");
  const safeTier = escapeHtml(e.tier || "Spark");
  const safeCallsign = escapeHtml(e.callsign || "Anon-Node");
  const safePlatform = escapeHtml(e.platform || "web");
  const safeRefCode = escapeHtml(e.ref_code || "");
  const avatarSeed = e.public_id || e.node_id || e.callsign || "anon";
  const boostLabel =
    bx > 1
      ? `<span style="color:var(--warn);font-weight:600;">${bx.toFixed(bx % 1 === 0 ? 1 : 2)}x</span> <span class="muted">(${refs})</span>`
      : `<span class="muted">1.0x</span>`;
  const rowClasses = [isMe ? "is-me" : "", extraClass].filter(Boolean).join(" ");
  const rankLabel = rank > 0 ? `#${rank.toLocaleString()}` : "—";
  return `<tr class="${rowClasses}" data-ref="${safeRefCode}" data-streak="${Math.floor(streakS)}">
    <td class="${rCls}">${rankLabel}</td>
    <td>
      <div class="lb-node-cell">
        <span class="lb-avatar lb-avatar-sm">${renderNodeAvatarSvg(avatarSeed, 32)}</span>
        <span class="lb-live-dot ${e.live ? "on" : ""}" title="${e.live ? "Live now" : "Offline"}"></span>
        <span>${safeCallsign}</span>
        ${e.is_cli ? '<span class="lb-p2p-tag" title="Running native Direct P2P Rust CLI">P2P</span>' : ""}
        ${isMe ? '<span class="lb-you-tag">You</span>' : ""}
      </div>
    </td>
    <td><span class="lb-tier-badge lb-tier-${tierClass}">${safeTier}</span></td>
    <td class="num">${fmtDuration(sc)}</td>
    <td class="num">${boostLabel}</td>
    <td class="num">${ledgersVerified.toLocaleString()}</td>
    <td class="muted">${safePlatform}</td>
  </tr>`;
}

function getClientSearchMatches(rawQuery, fullEntries, w) {
  const qLower = String(rawQuery || "").trim().toLowerCase();
  if (!qLower) return [];
  const isRankQuery = /^#\d+$/.test(qLower);
  const rankPrefix = isRankQuery ? qLower.slice(1) : "";
  const matchesEntry = (e) => {
    const cs = String(e?.callsign || "").toLowerCase();
    if (cs.includes(qLower)) return true;
    if (isRankQuery) {
      const rStr = String(Math.max(0, Math.floor(Number(e?.rank) || 0)));
      if (rStr === rankPrefix || rStr.startsWith(rankPrefix)) return true;
    }
    return false;
  };
  const matched = fullEntries.filter(matchesEntry);
  if (!fullEntries.some(isEntryMe)) {
    const meSynth = synthesizeMeEntry(w);
    if (meSynth && matchesEntry(meSynth)) {
      matched.push(meSynth);
    }
  }
  return matched;
}

function renderLeaderboardTable() {
  const tbody = el("lb-tbody");
  if (!tbody) return;
  const data = lbState.lastData;
  if (!data) return;

  const w = lbState.window || "all";
  const fullEntries = Array.isArray(data.entries) ? data.entries : [];
  const pagBar = el("lb-pagination-bar");
  const pagInfo = el("lb-pagination-info");
  const showMoreBtn = el("lb-show-more-btn");
  const collapseBtn = el("lb-collapse-top-btn");

  const activeQuery = (lbState.searchQuery || "").trim();
  if (activeQuery) {
    const clientMatches = getClientSearchMatches(activeQuery, fullEntries, w);
    const mergedMap = new Map();
    clientMatches.forEach((e) => mergedMap.set(entryDedupKey(e), e));
    if (Array.isArray(lbState.searchServerEntries)) {
      lbState.searchServerEntries.forEach((e) => mergedMap.set(entryDedupKey(e), e));
    }
    const merged = Array.from(mergedMap.values()).sort(
      (a, b) => (Number(a.rank) || 999999) - (Number(b.rank) || 999999)
    );

    if (!merged.length) {
      const safeQ = escapeHtml(activeQuery);
      tbody.innerHTML = lbState.searchLoading
        ? `<tr><td colspan="7" class="muted">Searching global fleet for “${safeQ}”…</td></tr>`
        : `<tr><td colspan="7" class="muted">No light nodes matching “${safeQ}” found in global fleet.</td></tr>`;
    } else {
      tbody.innerHTML = merged
        .map((e) => renderLeaderboardRow(e, { isMe: isEntryMe(e) }))
        .join("");
    }

    if (pagBar && pagInfo) {
      pagBar.classList.remove("hidden");
      const fleetTotal = Math.max(fullEntries.length, Math.floor(Number(data.total_count) || 0));
      pagInfo.textContent = lbState.searchLoading
        ? `Searching all ${fleetTotal.toLocaleString()} nodes…`
        : `${merged.length.toLocaleString()} matching ${merged.length === 1 ? "node" : "nodes"} across ${fleetTotal.toLocaleString()} global nodes`;
      showMoreBtn?.classList.add("hidden");
      collapseBtn?.classList.add("hidden");
    }
    return;
  }

  if (!fullEntries.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No nodes in this window yet. Keep your light node open to claim #1.</td></tr>`;
    pagBar?.classList.add("hidden");
    return;
  }

  const limit = Math.max(100, Math.min(500, lbState.visibleLimit || 100));
  const visibleEntries = fullEntries.slice(0, limit);
  const meInVisible = visibleEntries.some(isEntryMe);

  let html = visibleEntries
    .map((e) => renderLeaderboardRow(e, { isMe: isEntryMe(e) }))
    .join("");

  if (!meInVisible) {
    const meInFull = fullEntries.find(isEntryMe);
    let pinnedMe = meInFull || null;
    if (
      !pinnedMe &&
      Number(lbState.me?.rank) > 0 &&
      (w === "all" || Boolean(data.me?.rank) || fullEntries.length >= 500)
    ) {
      pinnedMe = synthesizeMeEntry(w);
    }

    const meRank = Math.max(0, Math.floor(Number(pinnedMe?.rank) || 0));
    if (pinnedMe && meRank > 0) {
      const meScore =
        w === "sprint" && pinnedMe.sprint_score_s != null && pinnedMe.score_s == null
          ? Number(pinnedMe.sprint_score_s) || 0
          : Number(pinnedMe.score_s ?? pinnedMe.uptime_s) || 0;
      const score100 =
        Number(data.rank_100_score_s) ||
        Number(fullEntries[99]?.score_s ?? fullEntries[99]?.uptime_s) ||
        0;
      const score500 =
        Number(data.rank_500_score_s) ||
        Number(fullEntries[499]?.score_s ?? fullEntries[499]?.uptime_s) ||
        0;

      let gapHtml = "";
      if (meRank > 500 && score500 > 0) {
        const gapS = Math.max(60, score500 - meScore);
        gapHtml = ` · <strong>${esc(fmtDuration(gapS))}</strong> to break Top 500`;
      } else if (meRank > 100 && score100 > 0) {
        const gapS = Math.max(60, score100 - meScore);
        gapHtml = ` · <strong>${esc(fmtDuration(gapS))}</strong> to break Top 100`;
      }
      html += `<tr class="lb-pinned-sep"><td colspan="7">⋯ · Your Live Position${gapHtml}</td></tr>`;
      html += renderLeaderboardRow(pinnedMe, { isMe: true, extraClass: "lb-pinned-me" });
    }
  }

  tbody.innerHTML = html;

  if (pagBar && pagInfo) {
    const shownCount = visibleEntries.length;
    const totalCount = Math.max(0, Math.floor(Number(data.total_count) || 0));
    const liveCount = Math.max(0, Math.floor(Number(data.live_count) || 0));
    const poolCount =
      w === "live"
        ? Math.max(fullEntries.length, liveCount)
        : Math.max(fullEntries.length, totalCount);

    pagBar.classList.remove("hidden");
    if (w === "live") {
      pagInfo.textContent =
        poolCount > shownCount
          ? `Showing Top ${shownCount.toLocaleString()} of ${poolCount.toLocaleString()} live nodes`
          : `Showing ${shownCount.toLocaleString()} live ${shownCount === 1 ? "node" : "nodes"}`;
    } else {
      pagInfo.textContent =
        poolCount > shownCount
          ? `Showing Top ${shownCount.toLocaleString()} of ${poolCount.toLocaleString()} nodes`
          : `Showing all ${shownCount.toLocaleString()} ${shownCount === 1 ? "node" : "nodes"}`;
    }

    if (showMoreBtn) {
      const remaining = fullEntries.length - shownCount;
      if (remaining > 0) {
        const nextStep = Math.min(100, remaining);
        showMoreBtn.textContent = `Show ${nextStep} More`;
        showMoreBtn.classList.remove("hidden");
      } else {
        showMoreBtn.classList.add("hidden");
      }
    }
    if (collapseBtn) {
      collapseBtn.classList.toggle("hidden", lbState.visibleLimit <= 100);
    }
  }
}

function scheduleServerCallsignSearch(queryStr) {
  if (lbSearchTimer) {
    clearTimeout(lbSearchTimer);
    lbSearchTimer = 0;
  }
  if (lbSearchAbort) {
    lbSearchAbort.abort();
    lbSearchAbort = null;
  }

  const q = String(queryStr || "").trim();
  const w = lbState.window || "all";
  const fullEntries = Array.isArray(lbState.lastData?.entries) ? lbState.lastData.entries : [];
  const clientMatches = getClientSearchMatches(q, fullEntries, w);

  if (q.length < 2 || clientMatches.length >= 10) {
    lbState.searchLoading = false;
    renderLeaderboardTable();
    return;
  }

  lbState.searchLoading = true;
  renderLeaderboardTable();

  lbSearchTimer = setTimeout(async () => {
    lbSearchTimer = 0;
    const ctrl = new AbortController();
    lbSearchAbort = ctrl;
    try {
      const url = `${LB_API_BASE}/api/light/leaderboard?window=${encodeURIComponent(w)}&q=${encodeURIComponent(q)}`;
      const resp = await fetch(url, { signal: ctrl.signal });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const sData = await resp.json();
      if (ctrl.signal.aborted || lbState.searchQuery !== q || (lbState.window || "all") !== w) {
        return;
      }
      lbState.searchServerEntries = Array.isArray(sData.entries) ? sData.entries : [];
      lbState.searchLoading = false;
      if (Number(sData.total_count) > 0) syncFleetCounters(sData);
      renderLeaderboardTable();
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (lbState.searchQuery === q) {
        lbState.searchLoading = false;
        renderLeaderboardTable();
      }
    } finally {
      if (lbSearchAbort === ctrl) lbSearchAbort = null;
    }
  }, 250);
}

async function refreshLeaderboard() {
  const reqSeq = ++lbFetchSeq;
  try {
    const w = lbState.window || "all";
    // Omit &node_id=... once initial check ran or lbState.me is populated so Cloudflare serves edge-cached HITs.
    const includeNodeId = !lbState.me && !lbState.checkedInitialMe;
    lbState.checkedInitialMe = true;
    const url = includeNodeId
      ? `${LB_API_BASE}/api/light/leaderboard?window=${encodeURIComponent(w)}&node_id=${encodeURIComponent(lbState.nodeId)}`
      : `${LB_API_BASE}/api/light/leaderboard?window=${encodeURIComponent(w)}`;
    const resp = await fetch(url);
    if (!resp.ok || reqSeq !== lbFetchSeq) return;
    const data = await resp.json();
    if (reqSeq !== lbFetchSeq) return;

    lbState.lastData = data;
    lbState.lastFetchAt = Date.now();

    if (data.public_id) savePublicId(data.public_id);
    if (data.ref_code) saveRefCode(data.ref_code);
    if (data.me && typeof data.me === "object") {
      if (data.me.public_id) savePublicId(data.me.public_id);
      if (data.me.ref_code) saveRefCode(data.me.ref_code);
      lbState.me = { ...(lbState.me || {}), ...data.me };
    }

    syncFleetCounters(data);

    const liveCount = Math.max(0, Math.floor(Number(data.live_count) || 0));
    const totalCount = Math.max(0, Math.floor(Number(data.total_count) || 0));
    const totalLedgers = Math.max(0, Math.floor(Number(data.total_ledgers_verified) || 0));

    if (el("lb-network-totals")) {
      if (w === "sprint" && data.sprint_label) {
        const resetTxt = fmtDuration(Math.max(60, Number(data.sprint_resets_in_s) || 0));
        el("lb-network-totals").textContent =
          `${data.sprint_label} · resets in ${resetTxt} · ${liveCount.toLocaleString()} live now`;
      } else {
        el("lb-network-totals").textContent =
          `${liveCount.toLocaleString()} live now · ${totalCount.toLocaleString()} nodes · ${totalLedgers.toLocaleString()} ledgers verified`;
      }
    }
    if (el("lb-fleet-meta")) {
      if (w === "sprint" && data.sprint_label) {
        const resetTxt = fmtDuration(Math.max(60, Number(data.sprint_resets_in_s) || 0));
        el("lb-fleet-meta").textContent = `${data.sprint_label} · ${resetTxt} left`;
      } else {
        el("lb-fleet-meta").textContent = "Mainnet Quorum · Live";
      }
    }

    const entries = Array.isArray(data.entries) ? data.entries : [];
    if (w === "all" && lbState.me) {
      const myEntry = entries.find(isEntryMe);
      const myRank = Math.max(0, Math.floor(Number(myEntry?.rank) || 0));
      if (myRank > 0) lbState.me.rank = myRank;
    }

    renderLeaderboardTable();
    renderMyIdentityCard();
    if (typeof syncGlobeBeacons === "function") syncGlobeBeacons();
  } catch {}
}

const fetchLeaderboard = refreshLeaderboard;

// Clickable "live nodes" pill & Overview Global Fleet Strip jump straight to Leaderboard
document.querySelectorAll("[data-live-nodes-pill]").forEach((pill) => {
  pill.addEventListener("click", () => switchTab("leaderboard"));
});
if (el("overview-fleet-strip")) {
  el("overview-fleet-strip").addEventListener("click", (e) => {
    if (e.target && e.target.closest("[data-open-fleet-wall]")) return;
    switchTab("leaderboard");
  });
  el("overview-fleet-strip").addEventListener("keydown", (e) => {
    if (e.target && e.target.closest("[data-open-fleet-wall]")) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      switchTab("leaderboard");
    }
  });
}

document.querySelectorAll("[data-open-fleet-wall]").forEach((btn) => {
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    enterDeskMode("wall");
  });
});

// Progressive "Show 100 More" & "Top 100 ↑" buttons
if (el("lb-show-more-btn")) {
  el("lb-show-more-btn").addEventListener("click", () => {
    lbState.visibleLimit = Math.min(500, (lbState.visibleLimit || 100) + 100);
    renderLeaderboardTable();
  });
}
if (el("lb-collapse-top-btn")) {
  el("lb-collapse-top-btn").addEventListener("click", () => {
    lbState.visibleLimit = 100;
    renderLeaderboardTable();
    el("lb-board-card")?.scrollIntoView({ behavior: "smooth", block: "start" });
  });
}

// Instant Callsign / #Rank Search Bar
function clearLeaderboardSearch(refocus = false) {
  const inp = el("lb-search-input");
  if (inp) inp.value = "";
  el("lb-search-clear")?.classList.add("hidden");
  if (lbSearchTimer) {
    clearTimeout(lbSearchTimer);
    lbSearchTimer = 0;
  }
  if (lbSearchAbort) {
    lbSearchAbort.abort();
    lbSearchAbort = null;
  }
  lbState.searchQuery = "";
  lbState.searchServerEntries = null;
  lbState.searchLoading = false;
  renderLeaderboardTable();
  if (refocus && inp) inp.focus();
}

if (el("lb-search-input")) {
  el("lb-search-input").addEventListener("input", () => {
    const raw = el("lb-search-input").value || "";
    el("lb-search-clear")?.classList.toggle("hidden", raw.length === 0);
    const q = raw.trim();
    lbState.searchQuery = q;
    lbState.searchServerEntries = null;
    if (!q) {
      clearLeaderboardSearch(false);
      return;
    }
    scheduleServerCallsignSearch(q);
  });
}
if (el("lb-search-clear")) {
  el("lb-search-clear").addEventListener("click", () => clearLeaderboardSearch(true));
}

// Window filter buttons
document.querySelectorAll("[data-lb-window]").forEach((btn) => {
  btn.addEventListener("click", () => {
    lbState.window = btn.dataset.lbWindow;
    lbState.visibleLimit = 100;
    lbState.searchServerEntries = null;
    document.querySelectorAll("[data-lb-window]").forEach((b) => b.classList.toggle("active", b === btn));
    refreshLeaderboard().then(() => {
      if ((lbState.searchQuery || "").length >= 2) {
        scheduleServerCallsignSearch(lbState.searchQuery);
      }
    });
  });
});

// Callsign save & reroll
if (el("lb-save-callsign")) {
  el("lb-save-callsign").addEventListener("click", () => {
    const v = (el("lb-callsign-input").value || "").replace(/\s+/g, " ").trim().slice(0, 28).trim();
    if (!v) return;
    lbState.callsign = v;
    localStorage.setItem("challenger_light_callsign", v);
    renderMyIdentityCard();
    sendLightHeartbeat(true).then(() => refreshLeaderboard());
  });
}
if (el("lb-reroll-callsign")) {
  el("lb-reroll-callsign").addEventListener("click", () => {
    const salt = Math.random().toString(16).slice(2, 8);
    const v = generateCallsign(lbState.nodeId + salt);
    lbState.callsign = v;
    localStorage.setItem("challenger_light_callsign", v);
    if (el("lb-callsign-input")) el("lb-callsign-input").value = v;
    renderMyIdentityCard();
    sendLightHeartbeat(true).then(() => refreshLeaderboard());
  });
}

// Share to X / Copy Invite / Copy Proof / Download SVG PFP
function buildProofText() {
  const me = lbState.me || {};
  const rank = me.rank ? `Rank #${me.rank}` : "Live";
  const sc = fmtDuration(me.score_s ?? me.uptime_s ?? 0);
  const ledgers = (me.ledgers_verified || 0).toLocaleString();
  const tier = me.tier || "Spark";
  return `Running my own XRP node straight from my browser (${lbState.callsign} · ${tier} · ${rank} · ${sc} score, ${ledgers} ledgers verified). Spin yours up in 2s with a +15m boost: ${myInviteUrl()}`;
}
if (el("lb-copy-invite")) {
  el("lb-copy-invite").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(myInviteUrl());
      const btn = el("lb-copy-invite");
      btn.textContent = "Copied ✓";
      setTimeout(() => (btn.textContent = "Copy Invite"), 1500);
    } catch {}
  });
}
if (el("lb-share-x")) {
  el("lb-share-x").addEventListener("click", () => {
    const txt = encodeURIComponent(buildProofText());
    window.open(`https://x.com/intent/tweet?text=${txt}`, "_blank", "noopener");
  });
}
if (el("lb-copy-proof")) {
  el("lb-copy-proof").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(buildProofText());
      const btn = el("lb-copy-proof");
      btn.textContent = "Copied ✓";
      setTimeout(() => (btn.textContent = "Copy Proof"), 1500);
    } catch {}
  });
}
if (el("lb-download-pfp")) {
  el("lb-download-pfp").addEventListener("click", () => {
    const svg = renderNodeAvatarSvg(myAvatarSeed(), 512);
    const blob = new Blob([svg], { type: "image/svg+xml" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${lbState.callsign.toLowerCase().replace(/[^a-z0-9-]+/g, "-")}-pfp.svg`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
}

// Opt-in toggle in Settings
if (el("lb-optin-toggle")) {
  el("lb-optin-toggle").checked = lbState.optIn;
  el("lb-optin-toggle").addEventListener("change", (e) => {
    lbState.optIn = e.target.checked;
    localStorage.setItem("challenger_light_lb_optin", lbState.optIn ? "1" : "0");
    renderMyIdentityCard();
    if (lbState.optIn) sendLightHeartbeat(true);
  });
}

renderMyIdentityCard();
fetchLeaderboard();
setInterval(() => sendLightHeartbeat(false), 60000);
setInterval(() => {
  if (document.visibilityState !== "hidden") fetchLeaderboard();
}, 20000);

/* ---------- First-Visit Explainer & Terms of Use Clickwrap ---------- */
const INTRO_SEEN_KEY = "challenger_light_intro_seen";
const TOS_ACCEPTED_KEY = "challenger_light_tos_v1";

function hasAcceptedTos() {
  try {
    return localStorage.getItem(TOS_ACCEPTED_KEY) === "accepted";
  } catch {
    return false;
  }
}

function recordTosAcceptance() {
  try {
    localStorage.setItem(TOS_ACCEPTED_KEY, "accepted");
    localStorage.setItem(INTRO_SEEN_KEY, "1");
  } catch {}
  syncTosGateUI();
}

function syncTosGateUI() {
  const accepted = hasAcceptedTos();
  const checkbox = el("intro-tos-checkbox");
  const box = el("intro-tos-box");
  const closeBtn = el("intro-close-btn");
  const startBtn = el("intro-start-btn");
  const verifyBtn = el("intro-try-verify-btn");
  const lbBtn = el("intro-open-lb-btn");
  const custBtn = el("intro-customize-btn");
  const statusPill = el("tos-status-pill");

  if (checkbox && accepted && !checkbox.checked) {
    checkbox.checked = true;
  }
  const unlocked = accepted || Boolean(checkbox?.checked);

  if (box) box.classList.toggle("checked", unlocked);
  if (closeBtn) closeBtn.style.display = accepted ? "" : "none";
  if (startBtn) {
    startBtn.disabled = !unlocked;
    startBtn.textContent = accepted
      ? "Back to Live Node →"
      : "Accept Terms & Enter Live Node →";
  }
  if (verifyBtn) verifyBtn.disabled = !unlocked;
  if (lbBtn) lbBtn.disabled = !unlocked;
  if (custBtn) custBtn.disabled = !unlocked;
  if (statusPill) {
    statusPill.textContent = accepted ? "Accepted ✓" : "Pending";
    statusPill.classList.toggle("ok", accepted);
  }
}

function syncIntroModalIdentity() {
  if (el("intro-node-avatar")) {
    el("intro-node-avatar").innerHTML = renderNodeAvatarSvg(myAvatarSeed(), 38);
  }
  if (el("intro-node-callsign")) {
    el("intro-node-callsign").textContent = lbState.callsign;
  }
  if (el("intro-ref-banner")) {
    el("intro-ref-banner").classList.toggle("visible", Boolean(lbState.referredBy));
  }
  syncTosGateUI();
}

function openIntroModal() {
  const modal = el("intro-modal");
  if (!modal) return;
  syncIntroModalIdentity();
  modal.classList.add("open");
  const focusTarget = hasAcceptedTos() ? el("intro-start-btn") : el("intro-tos-checkbox");
  if (focusTarget) {
    setTimeout(() => focusTarget.focus({ preventScroll: true }), 40);
  }
}

function closeIntroModal(fromAcceptAction = false) {
  if (!hasAcceptedTos() && !fromAcceptAction) {
    return;
  }
  if (fromAcceptAction) {
    recordTosAcceptance();
  }
  const modal = el("intro-modal");
  if (!modal) return;
  modal.classList.remove("open");
  try {
    localStorage.setItem(INTRO_SEEN_KEY, "1");
  } catch {}
}

function openTosModal() {
  el("tos-modal")?.classList.add("open");
}

function closeTosModal() {
  el("tos-modal")?.classList.remove("open");
}

function maybeShowIntroModal() {
  try {
    const forceIntro = new URLSearchParams(location.search).get("intro") === "1";
    const alreadySeen = localStorage.getItem(INTRO_SEEN_KEY) === "1";
    if (forceIntro || !alreadySeen || !hasAcceptedTos()) {
      openIntroModal();
    }
  } catch {
    openIntroModal();
  }
}

if (el("intro-tos-checkbox")) {
  el("intro-tos-checkbox").addEventListener("change", syncTosGateUI);
}

document.querySelectorAll("[data-open-intro]").forEach((btn) => {
  btn.addEventListener("click", () => openIntroModal());
});

document.querySelectorAll("[data-open-tos]").forEach((btn) => {
  btn.addEventListener("click", (e) => {
    e.preventDefault();
    e.stopPropagation();
    openTosModal();
  });
});

if (el("tos-close-btn")) {
  el("tos-close-btn").addEventListener("click", closeTosModal);
}
if (el("tos-modal")) {
  el("tos-modal").addEventListener("click", (e) => {
    if (e.target === el("tos-modal")) closeTosModal();
  });
}
if (el("tos-accept-modal-btn")) {
  el("tos-accept-modal-btn").addEventListener("click", () => {
    if (el("intro-tos-checkbox")) el("intro-tos-checkbox").checked = true;
    recordTosAcceptance();
    closeTosModal();
  });
}

if (el("intro-close-btn")) {
  el("intro-close-btn").addEventListener("click", () => closeIntroModal(false));
}
if (el("intro-start-btn")) {
  el("intro-start-btn").addEventListener("click", () => {
    if (!hasAcceptedTos() && !el("intro-tos-checkbox")?.checked) return;
    closeIntroModal(true);
  });
}
if (el("intro-modal")) {
  el("intro-modal").addEventListener("click", (e) => {
    if (e.target === el("intro-modal") && hasAcceptedTos()) {
      closeIntroModal(false);
    }
  });
}
if (el("intro-customize-btn")) {
  el("intro-customize-btn").addEventListener("click", () => {
    if (!hasAcceptedTos() && !el("intro-tos-checkbox")?.checked) return;
    closeIntroModal(true);
    switchTab("leaderboard");
    setTimeout(() => el("lb-callsign-input")?.focus(), 80);
  });
}
if (el("intro-open-lb-btn")) {
  el("intro-open-lb-btn").addEventListener("click", () => {
    if (!hasAcceptedTos() && !el("intro-tos-checkbox")?.checked) return;
    closeIntroModal(true);
    switchTab("leaderboard");
  });
}
if (el("intro-try-verify-btn")) {
  el("intro-try-verify-btn").addEventListener("click", () => {
    if (!hasAcceptedTos() && !el("intro-tos-checkbox")?.checked) return;
    closeIntroModal(true);
    const sampleAddr = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
    switchTab("verify");
    requestAccountProof(sampleAddr);
  });
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    if (document.activeElement === el("lb-search-input") && el("lb-search-input")?.value) {
      e.preventDefault();
      clearLeaderboardSearch(true);
      return;
    }
    if (el("desk-mode-overlay")?.classList.contains("open")) {
      exitDeskMode();
      return;
    }
    if (el("tos-modal")?.classList.contains("open")) {
      closeTosModal();
      return;
    }
    if (el("intro-modal")?.classList.contains("open") && hasAcceptedTos()) {
      closeIntroModal(false);
    }
    if (el("install-sheet")?.classList.contains("open")) {
      el("install-sheet").classList.remove("open");
    }
  }
});

// Mobile swipe-down on sheet header to close (once Terms are accepted)
(function attachSheetSwipeClose() {
  const dragHead = el("intro-drag-header");
  const card = el("intro-modal-card");
  if (!dragHead || !card) return;
  let startY = 0;
  let deltaY = 0;
  let tracking = false;

  dragHead.addEventListener(
    "touchstart",
    (e) => {
      if (!hasAcceptedTos() || e.touches.length !== 1) return;
      startY = e.touches[0].clientY;
      deltaY = 0;
      tracking = true;
      card.style.transition = "none";
    },
    { passive: true }
  );

  dragHead.addEventListener(
    "touchmove",
    (e) => {
      if (!tracking) return;
      deltaY = Math.max(0, e.touches[0].clientY - startY);
      if (deltaY > 0) {
        card.style.transform = `translateY(${Math.min(deltaY, 220)}px)`;
      }
    },
    { passive: true }
  );

  function finishSwipe() {
    if (!tracking) return;
    tracking = false;
    card.style.transition = "transform 0.2s ease";
    if (deltaY > 72 && hasAcceptedTos()) {
      card.style.transform = "";
      card.style.transition = "";
      closeIntroModal(false);
    } else {
      card.style.transform = "";
      setTimeout(() => {
        card.style.transition = "";
      }, 210);
    }
  }

  dragHead.addEventListener("touchend", finishSwipe, { passive: true });
  dragHead.addEventListener("touchcancel", finishSwipe, { passive: true });
})();

syncIntroModalIdentity();
if (state.bootDone) {
  maybeShowIntroModal();
}

/* ---------- OLED Desk Mode (Screen Wake Lock) ---------- */
let deskWakeLock = null;
let deskTickTimer = 0;
let deskShiftTick = 0;

function setDeskWakeStatus(active, label) {
  const pill = el("desk-wake-pill");
  if (!pill) return;
  pill.textContent = label;
  pill.classList.toggle("warn", !active);
}

async function acquireDeskWakeLock() {
  if (!("wakeLock" in navigator) || !navigator.wakeLock?.request) {
    setDeskWakeStatus(false, "Auto-lock: keep device awake");
    return;
  }
  try {
    deskWakeLock = await navigator.wakeLock.request("screen");
    setDeskWakeStatus(true, "Screen Awake ✓");
    deskWakeLock.addEventListener("release", () => {
      if (el("desk-mode-overlay")?.classList.contains("open")) {
        setDeskWakeStatus(false, "Wake lock paused");
      }
    });
  } catch {
    setDeskWakeStatus(false, "Wake lock unavailable");
  }
}

function releaseDeskWakeLock() {
  if (deskWakeLock) {
    deskWakeLock.release().catch(() => {});
    deskWakeLock = null;
  }
}

/* ---------- 3D Dot-Matrix Globe, Great-Circle Quorum Arcs & Ledger Chain Tape ---------- */
const EARTH_MASK_W = 160;
const EARTH_MASK_H = 80;
const EARTH_MASK_B64 =
  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD8z/UHAAAAAAAAAAAAAAAAAAAA4PX4/38AgA8AAAAGAAAAAAAAAEBgHv7/fwCABgAAAEAAAAAAAAAA0LkfwP9/AAAAAASQ/wfgAgAAAAAeST+A/z8AAAAAgbD/nwEAAAAEAPhj/wH+PwAAEADB/v///3+Awf//X8GNA/8PAID/gbj7//////9L/////4Uf/wECwH/zf////////wD/////DQc+wAHw+f7///////9/wP///z/wABwAAPj8/////////z4AD/z/P+AJAAAA/PD///////+bAQAI4P9/wB8AAGBw+P//////P8AAgADA///nPwAAUBD+//////8P4AAAAID//+9/AADQ/f////////8gAAAAAP7//z8AAAD+////////vwAAAAAA/v//xwAAwP////////8/AAAAAAD+//8PAACA/38+/////x8AAAAAAP7//wEAAICvH57/////jwEAAAAA/v//AQAA8EHevP////8DAAAAAAD+/38AAADwgPI/////H0EAAAAAAPz/PwAAAHBQ8D////8/YwAAAAAA/P8/AAAA4B9A/////x85AAAAAADw/w8AAADwPwL/////PwQAAAAAAND/DAAAAPD//v////8/AAAAAAAAoB8IAAAA+P//v////z8AAAAAAADAHwAAAAD8/38//v//HwAAAAAAAAAeAAAAAP7///7D//8vAAAAAAAAAB4hAAAA/////oN//gAAAAAAAAAAHAEBAAD+///9Az98AQAAAAAAAADwAQAAAP7///kAHvwgAAAAAAAAAIAHAAAA////OwAO8CAAAAAAAAAAAAYAAAD+//8HAA7gwQAAAAAAAAAAxA8AAPz//38ABACAAAAAAAAAAADgPwAA/P//PwAIEMAAAAAAAAAAAMD/AADw/P8/AAAgEAAAAAAAAAAAwP8BAADw/x8AACgMAAAAAAAAAADg/wMAAPD/DwAAMJ8AAAAAAAAAAPD/DQAA8P8HAAAgbhwAAAAAAAAA8P9/AADg/wMAAGAo+wgAAAAAAADw//8AAOD/AQAAAADgBQAAAAAAAOD//wEAwP8DAAAABuACAAAAAAAA4P//AADA/wMAAAAgAAQAAAAAAADA/38AAMD/AwAAAACMAAAAAAAAAMD/fwAA4P8jAAAAAI0AAAAAAAAAAP9/AADg/zEAAADAvwGAAAAAAAAA/j8AAMD/MAAAAMD/AQAAAAAAAAD+PwAAwP8YAAAA+P8DAgAAAAAAAP4PAADA/xgAAAD8/wcAAAAAAAAA/gMAAIB/AAAAAPz/DwAAAAAAAAD/AwAAgD8AAAAA+P8PAAAAAAAAAP8BAAAAPwAAAAD4/w8AAAAAAAAA/wEAAAAfAAAAAPjwDwAAAAAAAAC/AAAAAAAAAAAAEMAHAAAAAAAAgH8AAAAAAAAAAAAAwAcAAAAAAACADwAAAAAAAAAAAAAAAGAAAAAAAIAHAAAAAAAAAAAAAAADEAAAAAAAgAcAAAAAAAAAAAAAAAAYAAAAAACAAwAAAAAAAAAAAAAAAAwAAAAAAMADAAAAAAAAAAAAAAAAAAAAAAAAwAEAAAAAAAAAAAAAAAAAAAAAAACAAwAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";

// Real inhabited global tech/crypto hub coordinates [lat, lon] so every operator sits on real land
const GLOBAL_HUB_COORDS = [
  [51.51, -0.13], [40.71, -74.01], [37.77, -122.42], [25.76, -80.19], [35.68, 139.69],
  [37.57, 126.98], [1.35, 103.82], [50.11, 8.68], [47.37, 8.54], [52.37, 4.90],
  [48.86, 2.35], [30.27, -97.74], [43.65, -79.38], [-33.87, 151.21], [-37.81, 144.96],
  [-23.55, -46.63], [-34.60, -58.38], [25.20, 55.27], [19.08, 72.88], [12.97, 77.59],
  [6.52, 3.38], [-1.29, 36.82], [59.33, 18.07], [53.35, -6.26], [22.32, 114.17],
  [25.03, 121.57], [52.23, 21.01], [38.72, -9.14], [40.42, -3.70], [52.52, 13.40],
  [41.88, -87.63], [47.61, -122.33], [39.74, -104.99], [49.28, -123.12], [19.43, -99.13],
  [-33.92, 18.42], [-36.85, 174.76], [14.60, 120.98], [-6.21, 106.85], [13.76, 100.50],
  [45.46, 9.19], [48.21, 16.37], [50.08, 14.44], [60.17, 24.94], [34.05, -118.24],
  [33.75, -84.39], [-12.05, -77.04], [4.71, -74.07],
];

// Core UNL validator hubs [lat, lon] where consensus originates
const UNL_HUB_COORDS = [
  [37.77, -122.42], // SF
  [50.11, 8.68],    // Frankfurt
  [51.51, -0.13],   // London
  [35.68, 139.69],  // Tokyo
  [1.35, 103.82],   // Singapore
  [47.37, 8.54],    // Zurich
  [40.71, -74.01],  // NYC
  [-33.87, 151.21], // Sydney
];

function latLonToUnit(latDeg, lonDeg) {
  const phi = (latDeg * Math.PI) / 180;
  const lam = (lonDeg * Math.PI) / 180;
  const cosP = Math.cos(phi);
  return [cosP * Math.sin(lam), -Math.sin(phi), cosP * Math.cos(lam)];
}

const UNL_HUB_VECS = UNL_HUB_COORDS.map(([la, lo]) => latLonToUnit(la, lo));

function hashStr32(s) {
  let h = 2166136261 >>> 0;
  const str = String(s || "");
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h >>> 0;
}

const wallAnim = {
  raf: 0,
  w: 0,
  h: 0,
  dpr: 1,
  lastTs: 0,
  rotY: -0.35, // Starts facing Atlantic / Europe / Americas
  ambientAcc: 0,
  haloPulse: 0,
  themeKey: "",
  palette: {
    ok: [46, 232, 152],
    warn: [255, 178, 62],
    ink: [243, 239, 230],
    bg: [13, 12, 11],
    isLight: false,
  },
  landDots: [],
  graticule: [],
  beacons: [],
  arcs: [],
  ripples: [],
  geometryBuilt: false,
};

function buildGlobeGeometry() {
  if (wallAnim.geometryBuilt) return;
  wallAnim.geometryBuilt = true;
  let maskBytes;
  try {
    const bin = atob(EARTH_MASK_B64);
    maskBytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) maskBytes[i] = bin.charCodeAt(i);
  } catch {
    maskBytes = new Uint8Array((EARTH_MASK_W * EARTH_MASK_H) >> 3);
  }

  const isLand = (latDeg, lonDeg) => {
    const r = Math.min(
      EARTH_MASK_H - 1,
      Math.max(0, Math.floor(((90 - latDeg) / 180) * EARTH_MASK_H))
    );
    const c = Math.min(
      EARTH_MASK_W - 1,
      Math.max(0, Math.floor(((lonDeg + 180) / 360) * EARTH_MASK_W))
    );
    const bi = r * EARTH_MASK_W + c;
    return ((maskBytes[bi >> 3] >> (bi & 7)) & 1) === 1;
  };

  // Fibonacci sphere sampling -> ~2,500 uniform points -> ~780 crisp continent dots
  const N = 2500;
  const golden = Math.PI * (3 - Math.sqrt(5));
  const dots = [];
  for (let i = 0; i < N; i++) {
    const y = 1 - (i / (N - 1)) * 2;
    const latDeg = (Math.asin(Math.max(-1, Math.min(1, -y))) * 180) / Math.PI;
    if (latDeg < -60 || latDeg > 83) continue;
    const rad = Math.sqrt(Math.max(0, 1 - y * y));
    const theta = golden * i;
    const x = Math.sin(theta) * rad;
    const z = Math.cos(theta) * rad;
    const lonDeg = (Math.atan2(x, z) * 180) / Math.PI;
    if (isLand(latDeg, lonDeg)) {
      dots.push([x, y, z]);
    }
  }
  wallAnim.landDots = dots;

  // Subtle 30-degree graticule polylines for clean architectural 3D form
  const grat = [];
  for (const lat of [-30, 0, 30, 60]) {
    const ring = [];
    for (let lon = -180; lon <= 180; lon += 6) {
      ring.push(latLonToUnit(lat, lon));
    }
    grat.push(ring);
  }
  for (let lon = -150; lon <= 180; lon += 30) {
    const mer = [];
    for (let lat = -60; lat <= 75; lat += 6) {
      mer.push(latLonToUnit(lat, lon));
    }
    grat.push(mer);
  }
  wallAnim.graticule = grat;
}

function syncGlobeBeacons() {
  const rawEntries = Array.isArray(lbState.lastData?.entries) ? lbState.lastData.entries : [];
  const liveList = rawEntries.filter((e) => e && e.live);
  const beacons = [];
  let hasMe = false;

  const toBeacon = (cs, seedKey, plat, isMeFlag, rankNum) => {
    const h = hashStr32(seedKey || cs);
    const hub = GLOBAL_HUB_COORDS[h % GLOBAL_HUB_COORDS.length];
    const jLat = (((h >>> 8) & 0xff) / 255 - 0.5) * 3.4;
    const jLon = (((h >>> 16) & 0xff) / 255 - 0.5) * 4.6;
    const [ux, uy, uz] = latLonToUnit(hub[0] + jLat, hub[1] + jLon);
    const pShort = String(plat || "web")
      .toUpperCase()
      .replace("-CLI", "")
      .slice(0, 4);
    return {
      ux,
      uy,
      uz,
      callsign: String(cs || "Anon-Node").slice(0, 18),
      plat: pShort,
      isMe: Boolean(isMeFlag),
      rank: Number(rankNum) || 9999,
      flare: 0,
      phase: (h & 0x3ff) * 0.01,
    };
  };

  for (let i = 0; i < liveList.length && beacons.length < 110; i++) {
    const e = liveList[i];
    const me = isEntryMe(e);
    if (me) hasMe = true;
    beacons.push(
      toBeacon(
        e.callsign,
        e.public_id || e.callsign,
        e.platform,
        me,
        e.rank
      )
    );
  }

  if (!hasMe && lbState.callsign) {
    beacons.unshift(
      toBeacon(
        lbState.callsign,
        lbState.publicId || lbState.nodeId || lbState.callsign,
        lbState.platform,
        true,
        lbState.me?.rank || 1
      )
    );
  }

  wallAnim.beacons = beacons;
}

function parseCssRgb(raw, fallback) {
  const s = String(raw || "").trim();
  if (!s) return fallback;
  if (s.startsWith("#")) {
    const hex = s.slice(1);
    if (hex.length === 3) {
      return [
        parseInt(hex[0] + hex[0], 16),
        parseInt(hex[1] + hex[1], 16),
        parseInt(hex[2] + hex[2], 16),
      ];
    }
    if (hex.length >= 6) {
      return [
        parseInt(hex.slice(0, 2), 16),
        parseInt(hex.slice(2, 4), 16),
        parseInt(hex.slice(4, 6), 16),
      ];
    }
  }
  const m = s.match(/rgba?\(\s*(\d+)[\s,]+(\d+)[\s,]+(\d+)/i);
  if (m) return [Number(m[1]), Number(m[2]), Number(m[3])];
  return fallback;
}

function syncWallPalette(force = false) {
  const curTheme = document.documentElement.getAttribute("data-theme") || "default";
  if (!force && wallAnim.themeKey === curTheme) return;
  wallAnim.themeKey = curTheme;
  const cs = getComputedStyle(document.documentElement);
  const ok = parseCssRgb(cs.getPropertyValue("--ok-bright"), [46, 232, 152]);
  const warn = parseCssRgb(cs.getPropertyValue("--warn"), [255, 178, 62]);
  const ink = parseCssRgb(cs.getPropertyValue("--text"), [243, 239, 230]);
  const bg = parseCssRgb(cs.getPropertyValue("--bg"), [13, 12, 11]);
  const lum = (bg[0] * 299 + bg[1] * 587 + bg[2] * 114) / 1000;
  wallAnim.palette = { ok, warn, ink, bg, isLight: lum > 150 };
}

function resizeWallCanvas() {
  const cvs = el("desk-bg-canvas");
  if (!cvs) return;
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const w = window.innerWidth || 1280;
  const h = window.innerHeight || 800;
  if (wallAnim.w !== w || wallAnim.h !== h || wallAnim.dpr !== dpr) {
    wallAnim.w = w;
    wallAnim.h = h;
    wallAnim.dpr = dpr;
    cvs.width = Math.floor(w * dpr);
    cvs.height = Math.floor(h * dpr);
  }
}

function projectSphere(ux, uy, uz, cosY, sinY, cosX, sinX, cx, cy, R) {
  const x1 = ux * cosY + uz * sinY;
  const z1 = -ux * sinY + uz * cosY;
  const y2 = uy * cosX - z1 * sinX;
  const z2 = uy * sinX + z1 * cosX;
  const persp = 3.2 / (3.2 - z2 * 0.42);
  return [cx + x1 * R * persp, cy + y2 * R * persp, z2];
}

function spawnWallPacket(kind = "val") {
  const overlay = el("desk-mode-overlay");
  if (!overlay || !overlay.classList.contains("open")) return;
  if (wallAnim.arcs.length > 36) return;
  const h0 = UNL_HUB_VECS[Math.floor(Math.random() * UNL_HUB_VECS.length)];
  let targetVec;
  let targetBeacon = null;
  if (kind === "prop" || !wallAnim.beacons.length) {
    targetVec = UNL_HUB_VECS[Math.floor(Math.random() * UNL_HUB_VECS.length)];
  } else {
    targetBeacon = wallAnim.beacons[Math.floor(Math.random() * wallAnim.beacons.length)];
    targetVec = [targetBeacon.ux, targetBeacon.uy, targetBeacon.uz];
  }
  const dot = Math.max(-0.995, Math.min(0.995, h0[0] * targetVec[0] + h0[1] * targetVec[1] + h0[2] * targetVec[2]));
  const omega = Math.acos(dot);
  if (omega < 0.08) return;
  wallAnim.arcs.push({
    u0: h0,
    u1: targetVec,
    omega,
    sinO: Math.sin(omega),
    t: 0,
    speed: 0.72 + Math.random() * 0.36,
    arch: 0.07 + 0.16 * (omega / Math.PI),
    colorKey: kind === "prop" ? "warn" : "ok",
    beacon: targetBeacon,
    width: kind === "quorum" ? 1.85 : 1.25,
  });
}

function triggerWallQuorumBurst(seq = 0) {
  const overlay = el("desk-mode-overlay");
  if (!overlay || !overlay.classList.contains("open")) return;
  if (seq > 0 && wallAnim.lastBurstSeq === seq) return;
  if (seq > 0) wallAnim.lastBurstSeq = seq;
  wallAnim.haloPulse = 1.0;
  if (!wallAnim.beacons.length) syncGlobeBeacons();
  const bLen = wallAnim.beacons.length;
  const count = Math.min(18, Math.max(8, bLen));
  for (let i = 0; i < count; i++) {
    const b = bLen
      ? wallAnim.beacons[(i * 7) % bLen]
      : null;
    const h0 = UNL_HUB_VECS[i % UNL_HUB_VECS.length];
    const u1 = b ? [b.ux, b.uy, b.uz] : UNL_HUB_VECS[(i + 3) % UNL_HUB_VECS.length];
    const dot = Math.max(-0.995, Math.min(0.995, h0[0] * u1[0] + h0[1] * u1[1] + h0[2] * u1[2]));
    const omega = Math.acos(dot);
    if (omega < 0.05) continue;
    wallAnim.arcs.push({
      u0: h0,
      u1,
      omega,
      sinO: Math.sin(omega),
      t: -Math.random() * 0.18, // Slight natural fan-out stagger
      speed: 0.95 + Math.random() * 0.28,
      arch: 0.09 + 0.19 * (omega / Math.PI),
      colorKey: i % 6 === 0 ? "warn" : "ok",
      beacon: b,
      width: 1.8,
    });
  }
}

function slerpElevated(arc, s) {
  const a = Math.sin((1 - s) * arc.omega) / arc.sinO;
  const b = Math.sin(s * arc.omega) / arc.sinO;
  const lift = 1 + arc.arch * Math.sin(Math.PI * s);
  return [
    (a * arc.u0[0] + b * arc.u1[0]) * lift,
    (a * arc.u0[1] + b * arc.u1[1]) * lift,
    (a * arc.u0[2] + b * arc.u1[2]) * lift,
    lift,
  ];
}

function renderWallFrame(now) {
  const overlay = el("desk-mode-overlay");
  if (!overlay || !overlay.classList.contains("open")) {
    wallAnim.raf = 0;
    return;
  }
  const cvs = el("desk-bg-canvas");
  if (!cvs) {
    wallAnim.raf = 0;
    return;
  }
  buildGlobeGeometry();
  syncWallPalette(false);
  resizeWallCanvas();
  if (!wallAnim.beacons.length) syncGlobeBeacons();

  const ctx = cvs.getContext("2d");
  if (!ctx) return;

  const dt = Math.min(0.05, Math.max(0.001, (now - (wallAnim.lastTs || now)) / 1000));
  wallAnim.lastTs = now;
  wallAnim.rotY += dt * 0.072; // Calm, majestic planetary rotation (~87s / rev)
  if (wallAnim.haloPulse > 0) {
    wallAnim.haloPulse = Math.max(0, wallAnim.haloPulse - dt * 1.15);
  }

  // Calm inter-ledger consensus heartbeat (1.5 gentle validator arcs/sec between 3.5s quorum bursts)
  wallAnim.ambientAcc += dt * 1.6;
  while (wallAnim.ambientAcc >= 1) {
    wallAnim.ambientAcc -= 1;
    spawnWallPacket(Math.random() < 0.45 ? "prop" : "val");
  }

  const { w, h, dpr, palette } = wallAnim;
  const [or, og, ob] = palette.ok;
  const [wr, wg, wb] = palette.warn;
  const [ir, ig, ib] = palette.ink;
  const [br, bgc, bb] = palette.bg;
  const alphaBoost = palette.isLight ? 0.82 : 1.0;

  ctx.save();
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, w, h);

  const cx = w * 0.5;
  const cy = h * 0.48;
  const R = Math.min(w * 0.43, h * 0.43, 430);
  const cosY = Math.cos(wallAnim.rotY);
  const sinY = Math.sin(wallAnim.rotY);
  const tiltX = 0.24; // ~14 deg axial tilt
  const cosX = Math.cos(tiltX);
  const sinX = Math.sin(tiltX);

  // 1. Atmospheric Limb Rim Halo + Quorum Lock Pulse Ring
  const limbRadius = R * 1.03;
  const haloA = (0.11 + wallAnim.haloPulse * 0.22) * alphaBoost;
  const haloGrad = ctx.createRadialGradient(cx, cy, R * 0.72, cx, cy, R * 1.24);
  haloGrad.addColorStop(0, `rgba(${or},${og},${ob},0)`);
  haloGrad.addColorStop(0.62, `rgba(${or},${og},${ob},${haloA.toFixed(3)})`);
  haloGrad.addColorStop(1, `rgba(${or},${og},${ob},0)`);
  ctx.fillStyle = haloGrad;
  ctx.beginPath();
  ctx.arc(cx, cy, R * 1.24, 0, Math.PI * 2);
  ctx.fill();

  // Crisp sphere horizon circle
  ctx.strokeStyle = `rgba(${or},${og},${ob},${((0.18 + wallAnim.haloPulse * 0.28) * alphaBoost).toFixed(3)})`;
  ctx.lineWidth = 1.15;
  ctx.beginPath();
  ctx.arc(cx, cy, limbRadius, 0, Math.PI * 2);
  ctx.stroke();

  // 2. Faint Architectural Graticule Lines (front hemisphere)
  ctx.lineWidth = 0.75;
  ctx.strokeStyle = `rgba(${ir},${ig},${ib},${(0.055 * alphaBoost).toFixed(3)})`;
  for (let g = 0; g < wallAnim.graticule.length; g++) {
    const poly = wallAnim.graticule[g];
    let penDown = false;
    ctx.beginPath();
    for (let k = 0; k < poly.length; k++) {
      const [sx, sy, sz] = projectSphere(poly[k][0], poly[k][1], poly[k][2], cosY, sinY, cosX, sinX, cx, cy, R);
      if (sz > 0.02) {
        if (!penDown) {
          ctx.moveTo(sx, sy);
          penDown = true;
        } else {
          ctx.lineTo(sx, sy);
        }
      } else {
        penDown = false;
      }
    }
    ctx.stroke();
  }

  // 3. Dot-Matrix Continents (back hemisphere ghosted subtly + front hemisphere crisp)
  const dots = wallAnim.landDots;
  const dotSizeFront = w < 640 ? 1.35 : 1.65;
  // Back-hemisphere subtle ghost continents for 3D glass-sphere depth
  ctx.fillStyle = `rgba(${ir},${ig},${ib},${(0.045 * alphaBoost).toFixed(3)})`;
  ctx.beginPath();
  for (let i = 0; i < dots.length; i++) {
    const d = dots[i];
    const [sx, sy, sz] = projectSphere(d[0], d[1], d[2], cosY, sinY, cosX, sinX, cx, cy, R);
    if (sz <= 0 && sz > -0.85) {
      ctx.rect(sx - 0.65, sy - 0.65, 1.3, 1.3);
    }
  }
  ctx.fill();

  // Front-hemisphere continent dots in two depth bands for spherical shading
  ctx.fillStyle = `rgba(${ir},${ig},${ib},${(0.18 * alphaBoost).toFixed(3)})`;
  ctx.beginPath();
  for (let i = 0; i < dots.length; i++) {
    const d = dots[i];
    const [sx, sy, sz] = projectSphere(d[0], d[1], d[2], cosY, sinY, cosX, sinX, cx, cy, R);
    if (sz > 0 && sz <= 0.45) {
      ctx.rect(sx - dotSizeFront * 0.45, sy - dotSizeFront * 0.45, dotSizeFront * 0.9, dotSizeFront * 0.9);
    }
  }
  ctx.fill();

  ctx.fillStyle = `rgba(${ir},${ig},${ib},${((0.34 + wallAnim.haloPulse * 0.14) * alphaBoost).toFixed(3)})`;
  ctx.beginPath();
  for (let i = 0; i < dots.length; i++) {
    const d = dots[i];
    const [sx, sy, sz] = projectSphere(d[0], d[1], d[2], cosY, sinY, cosX, sinX, cx, cy, R);
    if (sz > 0.45) {
      ctx.rect(sx - dotSizeFront * 0.5, sy - dotSizeFront * 0.5, dotSizeFront, dotSizeFront);
    }
  }
  ctx.fill();

  // 4. Live Leaderboard Operator Surface Beacons + Touchdown Ripples
  const visibleCallouts = [];
  for (let i = 0; i < wallAnim.beacons.length; i++) {
    const b = wallAnim.beacons[i];
    if (b.flare > 0) b.flare = Math.max(0, b.flare - dt * 1.4);
    const [sx, sy, sz] = projectSphere(b.ux, b.uy, b.uz, cosY, sinY, cosX, sinX, cx, cy, R);
    if (sz <= 0.04) continue;

    const depthFade = Math.min(1, sz * 1.5);
    const pulse = 0.55 + 0.45 * Math.sin(now * 0.003 + b.phase);
    const rDot = (b.isMe ? 3.4 : 2.2) + b.flare * 2.4;

    if (b.isMe || b.flare > 0.12) {
      const glowA = (b.isMe ? 0.32 : b.flare * 0.34) * depthFade * alphaBoost;
      ctx.fillStyle = b.isMe
        ? `rgba(${wr},${wg},${wb},${glowA.toFixed(3)})`
        : `rgba(${or},${og},${ob},${glowA.toFixed(3)})`;
      ctx.beginPath();
      ctx.arc(sx, sy, rDot * 3.0, 0, Math.PI * 2);
      ctx.fill();
    }

    const [cr, cg, cb] = b.isMe ? [wr, wg, wb] : [or, og, ob];
    ctx.fillStyle = `rgba(${cr},${cg},${cb},${(Math.min(1, (0.55 + pulse * 0.35 + b.flare * 0.4) * depthFade) * alphaBoost).toFixed(3)})`;
    ctx.beginPath();
    ctx.arc(sx, sy, rDot, 0, Math.PI * 2);
    ctx.fill();

    if (sz > 0.32) {
      visibleCallouts.push({ b, sx, sy, sz });
    }
  }

  // Surface touchdown ripple rings
  for (let i = wallAnim.ripples.length - 1; i >= 0; i--) {
    const rp = wallAnim.ripples[i];
    rp.t += dt * 1.35;
    if (rp.t >= 1) {
      wallAnim.ripples.splice(i, 1);
      continue;
    }
    const [sx, sy, sz] = projectSphere(rp.ux, rp.uy, rp.uz, cosY, sinY, cosX, sinX, cx, cy, R);
    if (sz > 0.05) {
      const a = (1 - rp.t) * 0.65 * Math.min(1, sz * 1.4) * alphaBoost;
      ctx.strokeStyle = `rgba(${or},${og},${ob},${a.toFixed(3)})`;
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      ctx.arc(sx, sy, 3 + rp.t * 18, 0, Math.PI * 2);
      ctx.stroke();
    }
  }

  // 5. Elevated 3D Great-Circle Consensus & Quorum Proof Arcs
  ctx.lineCap = "round";
  for (let i = wallAnim.arcs.length - 1; i >= 0; i--) {
    const arc = wallAnim.arcs[i];
    arc.t += arc.speed * dt;
    if (arc.t < 0) continue;
    if (arc.t >= 1.28) {
      if (arc.beacon && !arc.landed) {
        arc.beacon.flare = 1;
        wallAnim.ripples.push({ ux: arc.beacon.ux, uy: arc.beacon.uy, uz: arc.beacon.uz, t: 0 });
      }
      wallAnim.arcs.splice(i, 1);
      continue;
    }
    if (arc.t >= 1.0 && !arc.landed) {
      arc.landed = true;
      if (arc.beacon) {
        arc.beacon.flare = 1;
        if (wallAnim.ripples.length < 24) {
          wallAnim.ripples.push({ ux: arc.beacon.ux, uy: arc.beacon.uy, uz: arc.beacon.uz, t: 0 });
        }
      }
    }

    const headS = Math.min(1, arc.t);
    const tailS = Math.max(0, arc.t - 0.34);
    if (headS <= tailS) continue;

    const [cr, cg, cb] = arc.colorKey === "warn" ? [wr, wg, wb] : [or, og, ob];
    const steps = 12;
    let prevPt = null;
    for (let st = 0; st <= steps; st++) {
      const s = tailS + ((headS - tailS) * st) / steps;
      const [ex, ey, ez, lift] = slerpElevated(arc, s);
      const [sx, sy, sz] = projectSphere(ex, ey, ez, cosY, sinY, cosX, sinX, cx, cy, R);
      const visible = sz > -0.06 || lift > 1.05;
      if (visible && prevPt) {
        const segFade = (st / steps) * (arc.t > 1 ? Math.max(0, 1 - (arc.t - 1) / 0.28) : 1);
        ctx.strokeStyle = `rgba(${cr},${cg},${cb},${(segFade * 0.78 * alphaBoost).toFixed(3)})`;
        ctx.lineWidth = arc.width * (0.45 + 0.55 * (st / steps));
        ctx.beginPath();
        ctx.moveTo(prevPt[0], prevPt[1]);
        ctx.lineTo(sx, sy);
        ctx.stroke();
      }
      prevPt = visible ? [sx, sy, sz] : null;
    }

    if (arc.t <= 1.0 && prevPt) {
      ctx.fillStyle = `rgba(${cr},${cg},${cb},${(0.95 * alphaBoost).toFixed(3)})`;
      ctx.beginPath();
      ctx.arc(prevPt[0], prevPt[1], arc.width * 1.25, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  // 6. Floating Monospace Callsign Telemetry Tags for Real Live Operators (prioritizing YOU!)
  visibleCallouts.sort((a, b) => {
    if (a.b.isMe !== b.b.isMe) return a.b.isMe ? -1 : 1;
    if (a.b.flare !== b.b.flare) return b.b.flare - a.b.flare;
    return a.b.rank - b.b.rank;
  });

  const placedBoxes = [];
  const maxLabels = w < 640 ? 4 : 7;
  ctx.font = "500 10px 'IBM Plex Mono', ui-monospace, monospace";
  ctx.textBaseline = "middle";

  for (let i = 0; i < visibleCallouts.length && placedBoxes.length < maxLabels; i++) {
    const { b, sx, sy, sz } = visibleCallouts[i];
    // Keep center text readout zone uncluttered unless it is YOU near outer edge
    if (!b.isMe && Math.abs(sx - cx) < R * 0.48 && Math.abs(sy - cy) < R * 0.34) continue;

    const dirX = sx >= cx ? 1 : -1;
    const lx = sx + dirX * 12;
    const ly = sy - 8;
    const tag = b.isMe ? `★ ${b.callsign} · YOU` : `${b.callsign} · ${b.plat}`;
    const tw = ctx.measureText(tag).width + 10;
    const bx = dirX > 0 ? lx : lx - tw;
    const by = ly - 9;

    if (bx < 10 || bx + tw > w - 10 || by < 48 || by + 18 > h - 80) continue;
    let collides = false;
    for (let p = 0; p < placedBoxes.length; p++) {
      const pb = placedBoxes[p];
      if (bx < pb.x + pb.w + 8 && bx + tw + 8 > pb.x && by < pb.y + pb.h + 6 && by + 18 + 6 > pb.y) {
        collides = true;
        break;
      }
    }
    if (collides) continue;
    placedBoxes.push({ x: bx, y: by, w: tw, h: 18 });

    const edgeAlpha = Math.min(1, (sz - 0.32) / 0.28) * (b.isMe ? 0.95 : 0.72 + b.flare * 0.25) * alphaBoost;
    const [cr, cg, cb] = b.isMe ? [wr, wg, wb] : [or, og, ob];

    // Diagonal telemetry leader tick
    ctx.strokeStyle = `rgba(${cr},${cg},${cb},${(edgeAlpha * 0.65).toFixed(3)})`;
    ctx.lineWidth = 0.9;
    ctx.beginPath();
    ctx.moveTo(sx, sy);
    ctx.lineTo(lx, ly);
    ctx.stroke();

    // Subtle pill backing
    ctx.fillStyle = `rgba(${br},${bgc},${bb},${(edgeAlpha * 0.76).toFixed(3)})`;
    ctx.fillRect(bx, by, tw, 17);
    ctx.strokeStyle = `rgba(${cr},${cg},${cb},${(edgeAlpha * (b.isMe ? 0.55 : 0.28)).toFixed(3)})`;
    ctx.strokeRect(bx, by, tw, 17);

    ctx.fillStyle = b.isMe
      ? `rgba(${wr},${wg},${wb},${edgeAlpha.toFixed(3)})`
      : `rgba(${ir},${ig},${ib},${(edgeAlpha * 0.92).toFixed(3)})`;
    ctx.fillText(tag, bx + 5, ly);
  }

  // 7. Soft Central Readability Vignette so giant foreground odometers stay 100% razor-sharp
  const vig = ctx.createRadialGradient(cx, cy, R * 0.08, cx, cy, R * 0.72);
  vig.addColorStop(0, `rgba(${br},${bgc},${bb},0.52)`);
  vig.addColorStop(0.65, `rgba(${br},${bgc},${bb},0.22)`);
  vig.addColorStop(1, `rgba(${br},${bgc},${bb},0)`);
  ctx.fillStyle = vig;
  ctx.beginPath();
  ctx.arc(cx, cy, R * 0.72, 0, Math.PI * 2);
  ctx.fill();

  ctx.restore();
  wallAnim.raf = requestAnimationFrame(renderWallFrame);
}

/* ---------- Live Quorum-Closed Ledger Chain Tape (#desk-chain-tape) ---------- */
const chainTape = {
  blocks: [],
};

function renderChainTape(animateNewest = false) {
  const track = el("desk-chain-tape");
  if (!track) return;
  const list = chainTape.blocks;
  if (!list.length) {
    track.innerHTML = `<span class="desk-chain-block"><span class="cb-hash">Waiting for 80% UNL ledger lock…</span></span>`;
    return;
  }
  const parts = [];
  for (let i = 0; i < list.length; i++) {
    const b = list[i];
    const isLast = i === list.length - 1;
    if (i > 0) {
      parts.push(`<span class="desk-chain-link" aria-hidden="true">──▶</span>`);
    }
    const cls = `desk-chain-block${isLast ? " is-latest" : ""}${isLast && animateNewest ? " enter" : ""}`;
    parts.push(
      `<span class="${cls}"><span class="cb-seq">#${Number(b.seq).toLocaleString()}</span><span class="cb-hash">${escapeHtml(b.hashShort)}</span><span class="cb-q">${escapeHtml(b.quorum)} ✓</span></span>`
    );
  }
  track.innerHTML = parts.join("");
}

function pushChainTapeBlock(seq, ledgerHash, accountHash, quorumOverride = "") {
  const s = Math.floor(Number(seq) || 0);
  if (s <= 0) return;
  const hRaw = String(accountHash || ledgerHash || "").toUpperCase();
  const hashShort = hRaw.length >= 6 ? `${hRaw.slice(0, 6)}…` : "LWR\\0";
  const existing = chainTape.blocks.find((b) => b.seq === s);
  if (existing) {
    if (accountHash && hRaw.length >= 6 && existing.hashShort !== hashShort) {
      existing.hashShort = hashShort;
      renderChainTape(false);
    }
    return;
  }
  const unlTotal = state.unlCount || 35;
  const qReq = state.quorumRequired || Math.ceil(unlTotal * 0.8);
  const quorum = quorumOverride || state.lastQuorumRatio || `${qReq}/${unlTotal}`;
  chainTape.blocks.push({
    seq: s,
    hashShort,
    quorum,
  });
  if (chainTape.blocks.length > 7) {
    chainTape.blocks.splice(0, chainTape.blocks.length - 7);
  }
  renderChainTape(true);
}

function startWallCanvas() {
  const reduced = Boolean(
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
  syncGlobeBeacons();
  if (!chainTape.blocks.length && Array.isArray(state.recentLedgers) && state.recentLedgers.length) {
    const seed = state.recentLedgers.slice(0, 6).reverse();
    for (const r of seed) {
      const qTxt = String(r.quorum || "").replace(/\s*✓$/, "");
      const hRaw = String(r.hash || "").toUpperCase();
      chainTape.blocks.push({
        seq: r.seq,
        hashShort: hRaw.length >= 6 ? `${hRaw.slice(0, 6)}…` : "LWR\\0",
        quorum: qTxt || `${state.quorumRequired || 28}/${state.unlCount || 35}`,
      });
    }
    renderChainTape(false);
  } else if (!chainTape.blocks.length && (state.latestQuorumHeaderSeq || state.latestQuorumSeq)) {
    pushChainTapeBlock(
      state.latestQuorumHeaderSeq || state.latestQuorumSeq,
      state.latestQuorumHash,
      state.latestAccountHash
    );
  } else {
    renderChainTape(false);
  }
  if (reduced) return;
  buildGlobeGeometry();
  syncWallPalette(true);
  resizeWallCanvas();
  if (!wallAnim.raf) {
    wallAnim.lastTs = performance.now();
    wallAnim.raf = requestAnimationFrame(renderWallFrame);
  }
}

function stopWallCanvas() {
  if (wallAnim.raf) {
    cancelAnimationFrame(wallAnim.raf);
    wallAnim.raf = 0;
  }
  wallAnim.arcs.length = 0;
  wallAnim.ripples.length = 0;
}

window.addEventListener("resize", () => {
  if (el("desk-mode-overlay")?.classList.contains("open")) resizeWallCanvas();
});

function setDeskViewMode(mode) {
  const overlay = el("desk-mode-overlay");
  const isWall = mode === "wall";
  if (overlay) overlay.classList.toggle("wall-mode", isWall);
  document.querySelectorAll("[data-desk-view]").forEach((b) => {
    b.classList.toggle("active", b.dataset.deskView === (isWall ? "wall" : "node"));
  });
}

document.querySelectorAll("[data-desk-view]").forEach((btn) => {
  btn.addEventListener("click", () => {
    setDeskViewMode(btn.dataset.deskView === "wall" ? "wall" : "node");
  });
});

function updateDeskModeDisplay() {
  const overlay = el("desk-mode-overlay");
  if (!overlay || !overlay.classList.contains("open")) return;
  const seq = state.latestQuorumHeaderSeq || state.latestQuorumSeq || 0;
  if (el("desk-ledger")) {
    renderOdometer(el("desk-ledger"), seq > 0 ? `#${Number(seq).toLocaleString()}` : "#—", false);
  }
  if (el("desk-callsign")) {
    el("desk-callsign").textContent = `${lbState.callsign || "CHALLENGER LIGHT"} · MAINNET`;
  }
  const unlTotal = state.unlCount || 35;
  const qReq = state.quorumRequired || Math.ceil(unlTotal * 0.8);
  if (el("desk-quorum")) {
    el("desk-quorum").textContent = seq > 0
      ? `UNL ${qReq}/${unlTotal} VAL\\0 · ZERO-TRUST WASM`
      : "Syncing UNL quorum…";
  }
  const me = lbState.me;
  const rankNum = Math.max(0, Math.floor(Number(me?.rank) || 0));
  const score = Number(me?.score_s) || Number(me?.uptime_s) || 0;
  const streak = Number(me?.streak_s) || 0;
  if (el("desk-rank")) el("desk-rank").textContent = rankNum > 0 ? `#${rankNum}` : "—";
  if (el("desk-score")) el("desk-score").textContent = fmtDuration(score);
  if (el("desk-streak")) el("desk-streak").textContent = fmtDuration(streak);
  if (el("desk-clock")) {
    const d = new Date();
    el("desk-clock").textContent = d.toTimeString().slice(0, 5);
  }
}

function enterDeskMode(viewMode = "node") {
  const overlay = el("desk-mode-overlay");
  if (!overlay) return;
  setDeskViewMode(viewMode);
  overlay.classList.add("open");
  // Ensure fleet odometers inside Desk Mode immediately reflect current values
  for (const k of ["live", "total", "ledgers"]) {
    if (fleetCounter.hasValue[k]) {
      const txt = fleetCounter.displayed[k].toLocaleString();
      document.querySelectorAll(FLEET_SELECTORS[k]).forEach((n) => renderOdometer(n, txt, false));
    }
  }
  updateDeskModeDisplay();
  startWallCanvas();
  triggerWallQuorumBurst();
  acquireDeskWakeLock();
  if (deskTickTimer) clearInterval(deskTickTimer);
  deskShiftTick = 0;
  deskTickTimer = setInterval(() => {
    updateDeskModeDisplay();
    deskShiftTick += 1;
    if (deskShiftTick % 60 === 0 && el("desk-center")) {
      const dx = Math.round((Math.random() - 0.5) * 12);
      const dy = Math.round((Math.random() - 0.5) * 12);
      el("desk-center").style.transform = `translate(${dx}px, ${dy}px)`;
    }
  }, 1000);
}

function exitDeskMode() {
  const overlay = el("desk-mode-overlay");
  if (overlay) overlay.classList.remove("open");
  stopWallCanvas();
  if (deskTickTimer) {
    clearInterval(deskTickTimer);
    deskTickTimer = 0;
  }
  if (el("desk-center")) el("desk-center").style.transform = "";
  releaseDeskWakeLock();
}

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && el("desk-mode-overlay")?.classList.contains("open")) {
    acquireDeskWakeLock();
    updateDeskModeDisplay();
  }
});

document.querySelectorAll("[data-desk-mode]").forEach((btn) => {
  btn.addEventListener("click", () => enterDeskMode());
});
if (el("desk-exit-btn")) {
  el("desk-exit-btn").addEventListener("click", () => exitDeskMode());
}
if (el("mobile-move-desktop-btn")) {
  el("mobile-move-desktop-btn").addEventListener("click", () => {
    switchTab("leaderboard");
    const box = el("lb-sync-box");
    if (box) box.open = true;
    setSyncPanel("move");
    setTimeout(() => {
      box?.scrollIntoView({ behavior: "smooth", block: "center" });
    }, 80);
  });
}

function setSyncPanel(tab) {
  document.querySelectorAll("[data-sync-tab]").forEach((b) => {
    b.classList.toggle("active", b.dataset.syncTab === tab);
  });
  el("lb-sync-panel-move")?.classList.toggle("active", tab === "move");
  el("lb-sync-panel-import")?.classList.toggle("active", tab === "import");
}

function setPairDest(dest) {
  document.querySelectorAll("[data-pair-dest]").forEach((b) => {
    b.classList.toggle("active", b.dataset.pairDest === dest);
  });
  if (el("lb-pair-dest-pwa")) el("lb-pair-dest-pwa").style.display = dest === "pwa" ? "flex" : "none";
  if (el("lb-pair-dest-cli")) el("lb-pair-dest-cli").style.display = dest === "cli" ? "flex" : "none";
}

document.querySelectorAll("[data-sync-tab]").forEach((b) => {
  b.addEventListener("click", () => setSyncPanel(b.dataset.syncTab));
});
document.querySelectorAll("[data-pair-dest]").forEach((b) => {
  b.addEventListener("click", () => setPairDest(b.dataset.pairDest));
});

/* ---------- Cross-Device Identity Sync (One-Time Pairing Code) ---------- */
let pairCountdownTimer = 0;
let currentPairCode = "";
let currentPairRawCode = "";

function setPairStatus(msg, kind = "") {
  const node = el("lb-pair-status");
  if (!node) return;
  node.textContent = msg;
  node.className = `lb-sync-status${kind ? " " + kind : ""}`;
}

function applyImportedIdentity(data) {
  const nid = String(data.node_id || "").trim().toLowerCase();
  const tok = String(data.auth_token || "").trim().toLowerCase();
  const cs = String(data.callsign || "").trim();
  const pub = String(data.public_id || "").trim().toLowerCase();
  const rc = String(data.ref_code || "").trim().toLowerCase();
  const refBy = String(data.referred_by || "").trim().toLowerCase();
  if (!/^[0-9a-f]{8,32}$/.test(nid) || !/^[0-9a-f]{32,128}$/.test(tok)) {
    throw new Error("Invalid identity payload");
  }

  // Preserve a local backup of any prior distinct identity before switching
  if (lbState.nodeId && lbState.nodeId !== nid && lbState.authToken) {
    try {
      localStorage.setItem(
        "challenger_light_prev_identity",
        JSON.stringify({
          node_id: lbState.nodeId,
          auth_token: lbState.authToken,
          callsign: lbState.callsign,
          public_id: lbState.publicId,
          ref_code: lbState.refCode,
          saved_at: Date.now(),
        })
      );
    } catch {}
  }

  lbState.nodeId = nid;
  lbState.authToken = tok;
  if (cs) lbState.callsign = cs;
  if (pub) lbState.publicId = pub;
  if (rc) lbState.refCode = rc;
  if (refBy) lbState.referredBy = refBy;
  lbState.lastBeatAt = 0;
  lbState.checkedInitialMe = false;
  lbState.me = null;

  try {
    localStorage.setItem("challenger_light_node_id", nid);
    localStorage.setItem("challenger_light_auth_token", tok);
    if (cs) localStorage.setItem("challenger_light_callsign", cs);
    if (pub) localStorage.setItem("challenger_light_public_id", pub);
    if (rc) localStorage.setItem("challenger_light_ref_code", rc);
    if (refBy) localStorage.setItem("challenger_light_referred_by", refBy);
  } catch {}

  renderMyIdentityCard();
  sendLightHeartbeat(true).then(() => refreshLeaderboard());
  if (typeof syncPushSubscriptionIfActive === "function") {
    syncPushSubscriptionIfActive();
  }
}

async function createDevicePairCode() {
  const btn = el("lb-pair-create-btn");
  if (btn) btn.disabled = true;
  setPairStatus("Generating one-time sync code…");
  try {
    const resp = await fetch(`${LB_API_BASE}/api/light/pair/create`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: lbState.nodeId,
        auth_token: lbState.authToken,
        callsign: lbState.callsign,
        referred_by: lbState.referredBy || undefined,
      }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    currentPairCode = data.code;
    currentPairRawCode = data.raw_code || data.code.replace(/[^A-Za-z0-9]/g, "");
    if (el("lb-pair-code")) el("lb-pair-code").textContent = currentPairCode;
    if (el("lb-pair-cli-cmd")) {
      el("lb-pair-cli-cmd").textContent = `curl -fsSL https://raw.githubusercontent.com/LJ-XRPL/challenger/main/scripts/install-light.sh | sh && challenger-light --pair ${currentPairCode}`;
    }
    el("lb-pair-result")?.classList.add("open");
    setPairStatus("Sync code ready — enter it on your desktop within 10 minutes.", "ok");

    let remaining = Number(data.expires_in) || 600;
    if (pairCountdownTimer) clearInterval(pairCountdownTimer);
    const tickExp = () => {
      if (!el("lb-pair-expiry")) return;
      if (remaining <= 0) {
        clearInterval(pairCountdownTimer);
        el("lb-pair-expiry").textContent = "Expired — generate a new code";
        return;
      }
      const m = Math.floor(remaining / 60);
      const s = remaining % 60;
      el("lb-pair-expiry").textContent = `Expires in ${m}:${String(s).padStart(2, "0")}`;
      remaining -= 1;
    };
    tickExp();
    pairCountdownTimer = setInterval(tickExp, 1000);
  } catch (err) {
    setPairStatus(`Could not create sync code: ${err.message || err}`, "err");
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function claimDevicePairCode(rawInput) {
  const cleaned = String(rawInput || "").replace(/[^A-Za-z0-9]/g, "").toUpperCase();
  if (cleaned.length !== 6) {
    setPairStatus("Enter a valid 6-character sync code (e.g. ABC-123).", "err");
    return;
  }
  const btn = el("lb-pair-claim-btn");
  if (btn) btn.disabled = true;
  setPairStatus("Importing node identity…");
  try {
    const resp = await fetch(`${LB_API_BASE}/api/light/pair/claim`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: cleaned }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    applyImportedIdentity(data);
    if (el("lb-pair-input")) el("lb-pair-input").value = "";
    setPairStatus(`Imported ${data.callsign || "your node"}! Your rank, streak & recruits are now active here.`, "ok");
    pushFeed(`Synced node identity: ${data.callsign || data.node_id.slice(0, 8)}`);
  } catch (err) {
    setPairStatus(`Import failed: ${err.message || err}`, "err");
  } finally {
    if (btn) btn.disabled = false;
  }
}

if (el("lb-pair-create-btn")) {
  el("lb-pair-create-btn").addEventListener("click", createDevicePairCode);
}
if (el("lb-pair-copy-code")) {
  el("lb-pair-copy-code").addEventListener("click", () => {
    if (!currentPairCode) return;
    navigator.clipboard?.writeText(currentPairCode).then(() => {
      setPairStatus(`Copied sync code ${currentPairCode}`, "ok");
    }).catch(() => {});
  });
}
if (el("lb-pair-copy-link")) {
  el("lb-pair-copy-link").addEventListener("click", () => {
    if (!currentPairRawCode) return;
    const link = `https://light.challenger.sh/#pair=${encodeURIComponent(currentPairRawCode)}`;
    navigator.clipboard?.writeText(link).then(() => {
      setPairStatus("Copied 1-click sync link — open it on your desktop browser.", "ok");
    }).catch(() => {});
  });
}
if (el("lb-pair-copy-cli")) {
  el("lb-pair-copy-cli").addEventListener("click", () => {
    if (!currentPairCode) return;
    const cmd = `curl -fsSL https://raw.githubusercontent.com/LJ-XRPL/challenger/main/scripts/install-light.sh | sh && challenger-light --pair ${currentPairCode}`;
    navigator.clipboard?.writeText(cmd).then(() => {
      setPairStatus("Copied 1-paste Terminal command — paste on Mac/Linux to run 24/7.", "ok");
    }).catch(() => {});
  });
}
if (el("lb-pair-claim-btn")) {
  el("lb-pair-claim-btn").addEventListener("click", () => {
    claimDevicePairCode(el("lb-pair-input")?.value || "");
  });
}
if (el("lb-pair-input")) {
  el("lb-pair-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      claimDevicePairCode(el("lb-pair-input").value);
    }
  });
}

// Auto-claim #pair=XXXXXX fragment on load (fragment never hits server logs)
(function checkUrlPairHash() {
  try {
    const hash = location.hash || "";
    const m = hash.match(/^#pair=([A-Za-z0-9-]{6,7})$/);
    if (!m) return;
    const code = m[1];
    history.replaceState(null, "", `${location.pathname}${location.search}`);
    switchTab("leaderboard");
    if (el("lb-sync-box")) el("lb-sync-box").open = true;
    setSyncPanel("import");
    const hasEstablished =
      Number(lbState.me?.uptime_s || 0) >= 60 ||
      Boolean(localStorage.getItem("challenger_light_ref_code") && localStorage.getItem("challenger_light_intro_seen") === "1");
    if (hasEstablished) {
      const ok = window.confirm(
        `Import synced Challenger Light node (${code}) onto this browser?\n\nYour current node on this device will be backed up in local storage before switching.`
      );
      if (!ok) {
        setPairStatus("Sync link cancelled — your existing node was kept.", "");
        return;
      }
    }
    claimDevicePairCode(code);
  } catch {}
})();

/* ---------- 1-Click Shareable 1200x675 Pitwall Operator Card (PNG) ---------- */
async function generateOperatorCardBlob() {
  const W = 1200;
  const H = 675;
  const canvas = document.createElement("canvas");
  canvas.width = W;
  canvas.height = H;
  const ctx = canvas.getContext("2d");

  // Background: Pure Asphalt + subtle emerald/amber radial accents
  ctx.fillStyle = "#0A0B0D";
  ctx.fillRect(0, 0, W, H);

  const g1 = ctx.createRadialGradient(180, 120, 20, 180, 120, 480);
  g1.addColorStop(0, "rgba(46, 232, 152, 0.14)");
  g1.addColorStop(1, "rgba(46, 232, 152, 0)");
  ctx.fillStyle = g1;
  ctx.fillRect(0, 0, W, H);

  const g2 = ctx.createRadialGradient(1040, 560, 20, 1040, 560, 420);
  g2.addColorStop(0, "rgba(255, 178, 62, 0.11)");
  g2.addColorStop(1, "rgba(255, 178, 62, 0)");
  ctx.fillStyle = g2;
  ctx.fillRect(0, 0, W, H);

  // Subtle Pitwall grid lines
  ctx.strokeStyle = "rgba(255,255,255,0.035)";
  ctx.lineWidth = 1;
  for (let x = 60; x < W; x += 60) {
    ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke();
  }
  for (let y = 60; y < H; y += 60) {
    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke();
  }

  // Outer card frame
  ctx.strokeStyle = "rgba(255,255,255,0.12)";
  ctx.lineWidth = 2;
  ctx.strokeRect(36, 36, W - 72, H - 72);

  // Top header bar
  ctx.fillStyle = "#2EE898";
  ctx.beginPath();
  ctx.arc(82, 86, 7, 0, Math.PI * 2);
  ctx.fill();

  ctx.font = "700 22px 'IBM Plex Mono', monospace";
  ctx.fillStyle = "#E8ECF2";
  ctx.fillText("CHALLENGER LIGHT · ZERO-TRUST XRPL NODE", 104, 94);

  const seq = state.latestQuorumHeaderSeq || state.latestQuorumSeq || 0;
  ctx.font = "600 18px 'IBM Plex Mono', monospace";
  ctx.fillStyle = "#2EE898";
  const tipTxt = seq > 0 ? `VERIFIED #${Number(seq).toLocaleString()}` : "MAINNET · RUST/WASM";
  const tipW = ctx.measureText(tipTxt).width;
  ctx.fillText(tipTxt, W - 76 - tipW, 93);

  // Divider
  ctx.strokeStyle = "rgba(255,255,255,0.08)";
  ctx.beginPath(); ctx.moveTo(72, 124); ctx.lineTo(W - 72, 124); ctx.stroke();

  // Draw deterministic SHAMap SVG avatar
  const svgStr = renderNodeAvatarSvg(myAvatarSeed(), 144);
  try {
    const svgBlob = new Blob([svgStr], { type: "image/svg+xml;charset=utf-8" });
    const svgUrl = URL.createObjectURL(svgBlob);
    await new Promise((resolve) => {
      const img = new Image();
      img.onload = () => {
        ctx.drawImage(img, 76, 158, 144, 144);
        URL.revokeObjectURL(svgUrl);
        resolve();
      };
      img.onerror = () => { URL.revokeObjectURL(svgUrl); resolve(); };
      img.src = svgUrl;
    });
  } catch {}
  ctx.strokeStyle = "rgba(46, 232, 152, 0.45)";
  ctx.lineWidth = 2;
  ctx.strokeRect(76, 158, 144, 144);

  // Operator identity
  const me = lbState.me || {};
  const callsign = (lbState.callsign || "Challenger-Node").slice(0, 26);
  const tier = me.tier || "Spark";
  const rankStr = me.rank ? `#${me.rank}` : "LIVE";
  const boostX = Number(me.boost_x || 1.0);
  const boostStr = `${boostX.toFixed(boostX % 1 === 0 ? 1 : 2)}x SPEED`;
  const scoreStr = fmtDuration(Number(me.score_s ?? me.uptime_s ?? 0));
  const streakStr = fmtDuration(Number(me.streak_s || 0));
  const ledgersStr = Math.max(0, Math.floor(Number(me.ledgers_verified || 0))).toLocaleString();
  const daysStr = `${Math.max(1, Math.floor(Number(me.daily_streak || 1)))}d`;

  ctx.font = "700 56px 'Barlow Condensed', 'Instrument Sans', sans-serif";
  ctx.fillStyle = "#F5F7FA";
  ctx.fillText(callsign, 248, 214);

  // Tier + Boost pills
  ctx.font = "600 18px 'IBM Plex Mono', monospace";
  const pill1 = `${tier.toUpperCase()} TIER`;
  const p1w = ctx.measureText(pill1).width + 28;
  ctx.fillStyle = "rgba(46, 232, 152, 0.14)";
  ctx.fillRect(248, 236, p1w, 34);
  ctx.strokeStyle = "rgba(46, 232, 152, 0.5)";
  ctx.strokeRect(248, 236, p1w, 34);
  ctx.fillStyle = "#2EE898";
  ctx.fillText(pill1, 262, 259);

  const p2x = 248 + p1w + 14;
  const p2w = ctx.measureText(boostStr).width + 28;
  ctx.fillStyle = "rgba(255, 178, 62, 0.14)";
  ctx.fillRect(p2x, 236, p2w, 34);
  ctx.strokeStyle = "rgba(255, 178, 62, 0.5)";
  ctx.strokeRect(p2x, 236, p2w, 34);
  ctx.fillStyle = "#FFB23E";
  ctx.fillText(boostStr, p2x + 14, 259);

  // Badges row on canvas
  const badges = Array.isArray(me.badges) ? me.badges.slice(0, 4) : [];
  let bx = 248;
  ctx.font = "600 15px 'IBM Plex Mono', monospace";
  for (const b of badges) {
    const label = `${b.icon || "★"} ${b.label || ""}`;
    const bw = ctx.measureText(label).width + 22;
    if (bx + bw > W - 76) break;
    ctx.fillStyle = "rgba(255,255,255,0.06)";
    ctx.fillRect(bx, 282, bw, 28);
    ctx.strokeStyle = "rgba(255,255,255,0.18)";
    ctx.strokeRect(bx, 282, bw, 28);
    ctx.fillStyle = "#E2E8F0";
    ctx.fillText(label, bx + 11, 301);
    bx += bw + 10;
  }

  // 4 KPI boxes
  const kpis = [
    { lbl: "MAINNET RANK", val: rankStr, col: "#2EE898" },
    { lbl: "BOOSTED SCORE", val: scoreStr, col: "#F5F7FA" },
    { lbl: "LEDGERS VERIFIED", val: ledgersStr, col: "#F5F7FA" },
    { lbl: "STREAK / DAYS", val: `${streakStr} · ${daysStr}`, col: "#FFB23E" },
  ];
  const boxW = (W - 144 - 36) / 4;
  kpis.forEach((k, i) => {
    const x = 72 + i * (boxW + 12);
    const y = 356;
    ctx.fillStyle = "rgba(255,255,255,0.03)";
    ctx.fillRect(x, y, boxW, 134);
    ctx.strokeStyle = "rgba(255,255,255,0.10)";
    ctx.strokeRect(x, y, boxW, 134);
    ctx.font = "600 15px 'IBM Plex Mono', monospace";
    ctx.fillStyle = "#7D8590";
    ctx.fillText(k.lbl, x + 22, y + 40);
    ctx.font = "700 40px 'Barlow Condensed', 'Instrument Sans', sans-serif";
    ctx.fillStyle = k.col;
    ctx.fillText(k.val, x + 22, y + 98);
  });

  // Bottom CTA bar with personal referral URL
  ctx.fillStyle = "rgba(46, 232, 152, 0.08)";
  ctx.fillRect(72, 526, W - 144, 78);
  ctx.strokeStyle = "rgba(46, 232, 152, 0.35)";
  ctx.strokeRect(72, 526, W - 144, 78);

  ctx.font = "600 16px 'IBM Plex Mono', monospace";
  ctx.fillStyle = "#9AA4B2";
  ctx.fillText("RUN A ZERO-TRUST XRPL LIGHT NODE (+15M HEADSTART):", 96, 558);
  ctx.font = "700 22px 'IBM Plex Mono', monospace";
  ctx.fillStyle = "#2EE898";
  ctx.fillText(myInviteUrl(), 96, 588);

  return new Promise((resolve) => canvas.toBlob((b) => resolve(b), "image/png"));
}

if (el("lb-share-card-btn")) {
  el("lb-share-card-btn").addEventListener("click", async () => {
    const btn = el("lb-share-card-btn");
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Rendering…";
    try {
      const blob = await generateOperatorCardBlob();
      if (!blob) throw new Error("Canvas export failed");
      const slug = (lbState.callsign || "operator").replace(/[^a-zA-Z0-9_-]+/g, "-").toLowerCase();
      const fileName = `challenger-${slug}.png`;
      const file = new File([blob], fileName, { type: "image/png" });
      // On mobile browsers supporting Web Share with files, open native Share Sheet
      if (navigator.canShare && navigator.canShare({ files: [file] })) {
        try {
          await navigator.share({
            files: [file],
            title: `${lbState.callsign} — Challenger Light`,
            text: buildProofText(),
          });
          btn.textContent = "Shared ✓";
          setTimeout(() => { btn.textContent = orig; }, 1800);
          return;
        } catch {}
      }
      // Download PNG + best-effort copy to clipboard on desktop
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fileName;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1500);
      if (navigator.clipboard && window.ClipboardItem) {
        try {
          await navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]);
          btn.textContent = "Saved + Copied ✓";
          setTimeout(() => { btn.textContent = orig; }, 2200);
          return;
        } catch {}
      }
      btn.textContent = "Saved PNG ✓";
      setTimeout(() => { btn.textContent = orig; }, 2000);
    } catch {
      btn.textContent = "Card Error";
      setTimeout(() => { btn.textContent = orig; }, 1800);
    } finally {
      btn.disabled = false;
    }
  });
}

/* ---------- Web Push Notifications & Deep-Link Verification ---------- */
const PUSH_PREFS_KEY = "challenger_push_prefs_v1";
const PUSH_WATCHED_KEY = "challenger_push_watched_v1";
const XRPL_CLASSIC_RE = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;

const pushState = {
  vapidKey: "",
  subscription: null,
  busy: false,
  prefs: {
    node_offline: true,
    milestones: true,
    watched_accounts: true,
    network_fleet: true,
  },
  watchedAccounts: [],
};

function loadPushLocalState() {
  try {
    const rawPrefs = localStorage.getItem(PUSH_PREFS_KEY);
    if (rawPrefs) {
      const parsed = JSON.parse(rawPrefs);
      if (parsed && typeof parsed === "object") {
        pushState.prefs = {
          node_offline: parsed.node_offline !== false,
          milestones: parsed.milestones !== false,
          watched_accounts: parsed.watched_accounts !== false,
          network_fleet: parsed.network_fleet !== false,
        };
      }
    }
    const rawWatched = localStorage.getItem(PUSH_WATCHED_KEY);
    if (rawWatched) {
      const arr = JSON.parse(rawWatched);
      if (Array.isArray(arr)) {
        pushState.watchedAccounts = arr.filter((a) => typeof a === "string" && XRPL_CLASSIC_RE.test(a)).slice(0, 5);
      }
    }
  } catch {}
}

function savePushLocalState() {
  try {
    localStorage.setItem(PUSH_PREFS_KEY, JSON.stringify(pushState.prefs));
    localStorage.setItem(PUSH_WATCHED_KEY, JSON.stringify(pushState.watchedAccounts));
  } catch {}
}

function setPushFeedback(msg, tone = "") {
  const box = el("push-feedback");
  if (!box) return;
  box.textContent = msg || "";
  box.style.color = tone === "ok" ? "var(--ok-bright)" : tone === "err" ? "var(--warn)" : "var(--mute)";
}

function urlBase64ToUint8Array(base64String) {
  const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(base64);
  const output = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) output[i] = raw.charCodeAt(i);
  return output;
}

function renderPushWatchedList() {
  const listEl = el("push-watched-list");
  if (!listEl) return;
  if (!pushState.watchedAccounts.length) {
    listEl.innerHTML = `<span class="mono muted" style="font-size:0.7rem;">No watched addresses yet.</span>`;
    return;
  }
  listEl.innerHTML = pushState.watchedAccounts
    .map(
      (addr) => `
      <span class="chip mono" style="display:inline-flex;align-items:center;gap:0.4rem;padding:0.28rem 0.55rem;font-size:0.7rem;">
        <button type="button" data-push-verify="${esc(addr)}" style="background:none;border:0;color:var(--text);font:inherit;cursor:pointer;padding:0;" title="Verify ${esc(addr)} locally">${esc(addr.slice(0, 8))}…${esc(addr.slice(-5))}</button>
        <button type="button" data-push-unwatch="${esc(addr)}" style="background:none;border:0;color:var(--mute);font:inherit;cursor:pointer;padding:0 0.1rem;" aria-label="Remove ${esc(addr)}">×</button>
      </span>`
    )
    .join("");
  listEl.querySelectorAll("[data-push-verify]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const addr = btn.dataset.pushVerify;
      switchTab("verify");
      if (el("addr-input")) el("addr-input").value = addr;
      requestAccountProof(addr);
    });
  });
  listEl.querySelectorAll("[data-push-unwatch]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const addr = btn.dataset.pushUnwatch;
      pushState.watchedAccounts = pushState.watchedAccounts.filter((a) => a !== addr);
      savePushLocalState();
      renderPushWatchedList();
      syncPushSubscriptionIfActive();
    });
  });
}

function renderPushUI() {
  const pill = el("push-status-pill");
  const desc = el("push-state-desc");
  const toggleBtn = el("push-toggle-btn");
  const testBtn = el("push-test-btn");
  if (!pill || !toggleBtn) return;

  if (el("push-pref-offline")) el("push-pref-offline").checked = pushState.prefs.node_offline;
  if (el("push-pref-milestones")) el("push-pref-milestones").checked = pushState.prefs.milestones;
  if (el("push-pref-accounts")) el("push-pref-accounts").checked = pushState.prefs.watched_accounts;
  if (el("push-pref-network")) el("push-pref-network").checked = pushState.prefs.network_fleet;
  renderPushWatchedList();

  const supported = "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
  if (isIos && !isStandalone) {
    pill.textContent = "Install First (iOS)";
    pill.classList.remove("ok");
    if (desc) desc.textContent = "iOS requires installing Challenger Light to your Home Screen (Share → Add to Home Screen) before enabling push notifications.";
    toggleBtn.textContent = "Install to Home Screen";
    toggleBtn.disabled = false;
    if (testBtn) testBtn.style.display = "none";
    return;
  }

  if (!supported) {
    pill.textContent = "Unsupported";
    pill.classList.remove("ok");
    if (desc) desc.textContent = "This browser does not support Web Push notifications.";
    toggleBtn.textContent = "Push Unavailable";
    toggleBtn.disabled = true;
    if (testBtn) testBtn.style.display = "none";
    return;
  }

  if (Notification.permission === "denied") {
    pill.textContent = "Blocked";
    pill.classList.remove("ok");
    if (desc) desc.textContent = "Notifications are blocked in your browser/OS settings. Re-enable them for this site to receive alerts.";
    toggleBtn.textContent = "Notifications Blocked";
    toggleBtn.disabled = true;
    if (testBtn) testBtn.style.display = "none";
    return;
  }

  if (pushState.subscription) {
    pill.textContent = "Armed";
    pill.classList.add("ok");
    if (desc) desc.textContent = "Push alerts are active for this device. Toggle individual triggers or watched XRPL addresses below.";
    toggleBtn.textContent = pushState.busy ? "Updating…" : "Disable Push Alerts";
    toggleBtn.disabled = pushState.busy;
    if (testBtn) {
      testBtn.style.display = "inline-flex";
      testBtn.disabled = pushState.busy;
    }
  } else {
    pill.textContent = "Off";
    pill.classList.remove("ok");
    if (desc) desc.textContent = "Zero-PII Web Push alerts tied to your local node identity. Tap any alert to jump straight into local SHAMap verification.";
    toggleBtn.textContent = pushState.busy ? "Enabling…" : "Enable Push Alerts";
    toggleBtn.disabled = pushState.busy;
    if (testBtn) testBtn.style.display = "none";
  }
}

async function fetchVapidPublicKey() {
  if (pushState.vapidKey) return pushState.vapidKey;
  const resp = await fetch(`${LB_API_BASE}/api/light/push/vapid-key`);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.public_key) {
    throw new Error(data.error || "Could not load VAPID public key");
  }
  pushState.vapidKey = data.public_key;
  return pushState.vapidKey;
}

async function syncPushSubscriptionToServer(sub) {
  const subJson = typeof sub.toJSON === "function" ? sub.toJSON() : sub;
  const resp = await fetch(`${LB_API_BASE}/api/light/push/subscribe`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      node_id: lbState.nodeId,
      auth_token: lbState.authToken,
      subscription: {
        endpoint: subJson.endpoint,
        keys: subJson.keys,
      },
      prefs: pushState.prefs,
      watched_accounts: pushState.watchedAccounts,
    }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.ok) {
    throw new Error(data.error || `HTTP ${resp.status}`);
  }
  return data;
}

async function syncPushSubscriptionIfActive() {
  if (!pushState.subscription) return;
  try {
    await syncPushSubscriptionToServer(pushState.subscription);
    setPushFeedback("Notification preferences synced ✓", "ok");
  } catch (err) {
    setPushFeedback(`Sync failed: ${err.message}`, "err");
  }
}

async function enablePushNotifications() {
  if (isIos && !isStandalone) {
    triggerInstall();
    return;
  }
  pushState.busy = true;
  renderPushUI();
  setPushFeedback("Requesting permission…");
  try {
    const perm = await Notification.requestPermission();
    if (perm !== "granted") {
      setPushFeedback("Notification permission not granted.", "err");
      return;
    }
    const reg = await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (!sub) {
      const vapidPub = await fetchVapidPublicKey();
      sub = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(vapidPub),
      });
    }
    await syncPushSubscriptionToServer(sub);
    pushState.subscription = sub;
    setPushFeedback("Push notifications armed ✓", "ok");
  } catch (err) {
    setPushFeedback(`Could not enable push: ${err.message}`, "err");
  } finally {
    pushState.busy = false;
    renderPushUI();
  }
}

async function disablePushNotifications() {
  pushState.busy = true;
  renderPushUI();
  setPushFeedback("Disabling push alerts…");
  try {
    const sub = pushState.subscription;
    if (sub) {
      try {
        await fetch(`${LB_API_BASE}/api/light/push/unsubscribe`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            node_id: lbState.nodeId,
            auth_token: lbState.authToken,
            endpoint: sub.endpoint,
          }),
        });
      } catch {}
      try {
        await sub.unsubscribe();
      } catch {}
    }
    pushState.subscription = null;
    setPushFeedback("Push notifications disabled.", "");
  } finally {
    pushState.busy = false;
    renderPushUI();
  }
}

async function sendTestPushNotification() {
  if (!pushState.subscription) return;
  const btn = el("push-test-btn");
  if (btn) btn.disabled = true;
  pushState.awaitingTestAck = true;
  if (pushState.testAckTimer) clearTimeout(pushState.testAckTimer);
  setPushFeedback("Sending encrypted Web Push…");
  try {
    const resp = await fetch(`${LB_API_BASE}/api/light/push/test`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: lbState.nodeId,
        auth_token: lbState.authToken,
        endpoint: pushState.subscription.endpoint,
      }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data.ok) {
      pushState.awaitingTestAck = false;
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    setPushFeedback(`Push accepted by relay (HTTP ${data.status || 201}) — waiting for device…`, "ok");
    pushState.testAckTimer = setTimeout(() => {
      if (!pushState.awaitingTestAck) return;
      pushState.awaitingTestAck = false;
      if (!otaState.version) {
        setPushFeedback("Push sent (HTTP 201) but older Service Worker may be active — tap Check for Update above, then retry.", "err");
      } else {
        setPushFeedback(`Push sent (HTTP 201) to ${otaState.version} — check Notification Center / Focus mode if no banner appeared.`, "ok");
      }
    }, 6000);
  } catch (err) {
    pushState.awaitingTestAck = false;
    setPushFeedback(`Test failed: ${err.message}`, "err");
  } finally {
    if (btn) btn.disabled = false;
  }
}

function handlePushDeepLink(urlStr) {
  try {
    const u = new URL(urlStr, location.href);
    const tab = (u.searchParams.get("tab") || "").trim().toLowerCase();
    const acct = (u.searchParams.get("account") || "").trim();
    if (tab && ["overview", "verify", "ledger", "squads", "leaderboard", "settings"].includes(tab)) {
      switchTab(tab);
    }
    if (acct && XRPL_CLASSIC_RE.test(acct)) {
      switchTab("verify");
      if (el("addr-input")) el("addr-input").value = acct;
      const tryVerify = () => {
        if (state.client) {
          requestAccountProof(acct);
        } else {
          setTimeout(tryVerify, 600);
        }
      };
      tryVerify();
    }
  } catch {}
}

async function initPushNotifications() {
  loadPushLocalState();
  renderPushUI();

  if (el("push-toggle-btn")) {
    el("push-toggle-btn").addEventListener("click", () => {
      if (pushState.subscription) {
        disablePushNotifications();
      } else {
        enablePushNotifications();
      }
    });
  }
  if (el("push-test-btn")) {
    el("push-test-btn").addEventListener("click", sendTestPushNotification);
  }

  const prefMap = [
    ["push-pref-offline", "node_offline"],
    ["push-pref-milestones", "milestones"],
    ["push-pref-accounts", "watched_accounts"],
    ["push-pref-network", "network_fleet"],
  ];
  prefMap.forEach(([id, key]) => {
    const cb = el(id);
    if (!cb) return;
    cb.addEventListener("change", () => {
      pushState.prefs[key] = cb.checked;
      savePushLocalState();
      syncPushSubscriptionIfActive();
    });
  });

  if (el("push-watch-form")) {
    el("push-watch-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const inp = el("push-watch-input");
      const addr = (inp?.value || "").trim();
      if (!XRPL_CLASSIC_RE.test(addr)) {
        setPushFeedback("Enter a valid classic XRPL r... address.", "err");
        return;
      }
      if (pushState.watchedAccounts.includes(addr)) {
        setPushFeedback("Address is already watched.", "");
        return;
      }
      if (pushState.watchedAccounts.length >= 5) {
        setPushFeedback("Maximum 5 watched addresses per device.", "err");
        return;
      }
      pushState.watchedAccounts.push(addr);
      savePushLocalState();
      if (inp) inp.value = "";
      renderPushWatchedList();
      if (pushState.subscription) {
        syncPushSubscriptionIfActive();
      } else {
        setPushFeedback("Saved locally — enable Push Alerts above to receive pings.", "ok");
      }
    });
  }

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.addEventListener("message", (ev) => {
      if (!ev.data) return;
      if (ev.data.type === "push_navigate" && ev.data.url) {
        handlePushDeepLink(ev.data.url);
      } else if (ev.data.type === "push_received") {
        pushState.awaitingTestAck = false;
        if (pushState.testAckTimer) clearTimeout(pushState.testAckTimer);
        setPushFeedback(`Received by device (${ev.data.version || "SW"}) ✓ — if no banner popped up, check iOS/macOS Notification settings or Focus mode.`, "ok");
      } else if (ev.data.type === "push_error") {
        pushState.awaitingTestAck = false;
        if (pushState.testAckTimer) clearTimeout(pushState.testAckTimer);
        setPushFeedback(`Device received push but showNotification failed: ${ev.data.error || "unknown error"}`, "err");
      }
    });
    if ("PushManager" in window) {
      try {
        const reg = await navigator.serviceWorker.ready;
        const existing = await reg.pushManager.getSubscription();
        if (existing) {
          pushState.subscription = existing;
          renderPushUI();
        }
      } catch {}
    }
  }

  if (location.search.includes("tab=") || location.search.includes("account=")) {
    handlePushDeepLink(location.href);
  }
}

initPushNotifications();

/* ---------- Squad Wars (Community Clans on the Weekly Sprint) ---------- */
const sqState = {
  data: null,
  mySquad: null,
  searchQ: "",
  pendingInviteTag: "",
  busy: false,
};

function renderSquadEmblemSvg(tag, size = 56) {
  const s = String(tag || "SQ").toUpperCase();
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  const palettes = [
    ["#2EE898", "#10B981"],
    ["#FFB23E", "#F59E0B"],
    ["#38BDF8", "#0284C7"],
    ["#F472B6", "#DB2777"],
    ["#A78BFA", "#7C3AED"],
    ["#FB7185", "#E11D48"],
  ];
  const [c1, c2] = palettes[Math.abs(h) % palettes.length];
  const initials = s.replace(/[^A-Z0-9]/g, "").slice(0, 3) || "SQ";
  return `<svg viewBox="0 0 64 64" width="${size}" height="${size}" aria-hidden="true">
    <path d="M32 4 L56 14 V32 C56 46 45 55 32 60 C19 55 8 46 8 32 V14 Z" fill="#111110" stroke="${c1}" stroke-width="2.5"/>
    <path d="M32 10 L50 18 V32 C50 42 42 50 32 54 C22 50 14 42 14 32 V18 Z" fill="${c2}" fill-opacity="0.16"/>
    <text x="32" y="38" text-anchor="middle" fill="${c1}" font-family="Barlow Condensed, sans-serif" font-weight="700" font-size="18" letter-spacing="1">${esc(initials)}</text>
  </svg>`;
}

function mySquadInviteUrl(tag) {
  const base = `${location.origin}${location.pathname}`;
  const ref = lbState.refCode ? `&ref=${encodeURIComponent(lbState.refCode)}` : "";
  return `${base}?squad=${encodeURIComponent(tag)}${ref}`;
}

function setSqFeedback(id, msg, tone = "") {
  const box = el(id);
  if (!box) return;
  box.textContent = msg || "";
  box.style.color = tone === "ok" ? "var(--ok-bright)" : tone === "err" ? "var(--warn)" : "var(--mute)";
}

function fmtResetCountdown(secs) {
  const s = Math.max(0, Math.floor(Number(secs) || 0));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `Resets in ${d}d ${h}h`;
  if (h > 0) return `Resets in ${h}h ${m}m`;
  return `Resets in ${m}m`;
}

function renderSquadsView() {
  const data = sqState.data;
  if (!data) return;

  if (el("sq-sprint-title")) el("sq-sprint-title").textContent = `Squad Wars · ${data.sprint_label || "Weekly Sprint"}`;
  if (el("sq-sprint-countdown")) el("sq-sprint-countdown").textContent = fmtResetCountdown(data.sprint_resets_in_s);
  if (el("sq-stat-total")) el("sq-stat-total").textContent = String(data.total_squads || 0);
  if (el("sq-stat-live")) el("sq-stat-live").textContent = String(data.total_live || 0);
  if (el("sq-stat-members")) el("sq-stat-members").textContent = String(data.total_members || 0);

  const mine = data.my_squad || null;
  sqState.mySquad = mine;

  const sideBadge = el("side-squad-badge");
  if (sideBadge) {
    sideBadge.textContent = mine ? mine.tag.slice(0, 8) : "NEW";
  }

  const warRoom = el("sq-war-room");
  const onboard = el("sq-onboard-grid");
  if (mine) {
    warRoom?.classList.remove("hidden");
    onboard?.classList.add("hidden");
    if (el("sq-my-emblem")) el("sq-my-emblem").innerHTML = renderSquadEmblemSvg(mine.tag, 56);
    if (el("sq-my-tag")) el("sq-my-tag").textContent = `[${mine.tag}]`;
    if (el("sq-my-name")) el("sq-my-name").textContent = mine.name;
    if (el("sq-my-motto")) el("sq-my-motto").textContent = mine.motto || "Zero-trust Mainnet squad.";
    if (el("sq-my-trophies")) {
      const tr = Array.isArray(mine.trophies) ? mine.trophies : [];
      el("sq-my-trophies").innerHTML = tr
        .map((w) => `<span class="pill ok" style="font-size:0.62rem;">🏆 ${esc(w)}</span>`)
        .join("");
    }
    if (el("sq-my-rank")) el("sq-my-rank").textContent = `#${mine.rank}`;
    if (el("sq-my-live")) el("sq-my-live").textContent = `${mine.live_count} / ${mine.member_count}`;
    if (el("sq-my-score")) el("sq-my-score").textContent = fmtDuration(mine.sprint_score_s || 0);
    if (el("sq-my-mvp")) el("sq-my-mvp").textContent = mine.mvp_callsign || "—";

    const tgtEl = el("sq-next-target");
    if (tgtEl) {
      if (mine.rank === 1) {
        tgtEl.innerHTML = `<strong>🏆 Holding #1 in ${esc(data.sprint_label || "Weekly Sprint")}!</strong> Keep nodes online to defend the crown.`;
      } else if (mine.next_target) {
        const nt = mine.next_target;
        const est = nt.est_close_s > 0 ? ` · closing in ~${esc(fmtDuration(nt.est_close_s))}` : "";
        tgtEl.innerHTML = `🎯 <strong>${esc(fmtDuration(nt.gap_s))}</strong> behind <strong>#${nt.rank} [${esc(nt.tag)}]</strong>${est}`;
      } else {
        tgtEl.textContent = "Recruit operators to climb the Weekly Sprint standings.";
      }
    }

    const rosterEl = el("sq-roster-list");
    if (rosterEl) {
      const roster = Array.isArray(mine.roster) ? mine.roster : [];
      if (!roster.length) {
        rosterEl.innerHTML = `<div class="mono muted" style="padding:0.75rem;font-size:0.74rem;">No active roster data yet.</div>`;
      } else {
        rosterEl.innerHTML = roster
          .map(
            (m, i) => `
            <div class="sq-roster-row" style="${m.is_me ? "background:rgba(46,232,152,0.06);" : ""}">
              <div style="display:flex;align-items:center;gap:0.5rem;min-width:0;">
                <span class="mono muted" style="width:18px;font-size:0.68rem;">${i + 1}</span>
                <span style="width:7px;height:7px;border-radius:50%;background:${m.live ? "var(--ok-bright)" : "var(--mute)"};opacity:${m.live ? "1" : "0.35"};flex-shrink:0;"></span>
                <span style="font-weight:${m.is_me ? "700" : "500"};color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(m.callsign)}${m.is_me ? " (you)" : ""}</span>
                ${m.qualified ? "" : `<span class="mono muted" style="font-size:0.64rem;">warming up</span>`}
              </div>
              <div class="mono" style="font-size:0.72rem;color:var(--ok-bright);flex-shrink:0;">${esc(fmtDuration(m.sprint_score_s || 0))}</div>
            </div>`
          )
          .join("");
      }
    }
  } else {
    warRoom?.classList.add("hidden");
    onboard?.classList.remove("hidden");
  }

  // Pending ?squad= invite banner
  const invBanner = el("sq-invite-banner");
  if (invBanner) {
    if (sqState.pendingInviteTag && (!mine || mine.tag !== sqState.pendingInviteTag)) {
      const targetSq = (data.squads || []).find((s) => s.tag === sqState.pendingInviteTag);
      const invBtn = el("sq-invite-join-btn");
      if (targetSq) {
        if (el("sq-invite-text")) {
          el("sq-invite-text").innerHTML = `You were invited to join Squad <strong>[${esc(sqState.pendingInviteTag)}]</strong> · Rank #${targetSq.rank} · ${targetSq.live_count} live.`;
        }
        if (invBtn) invBtn.textContent = `Join [${sqState.pendingInviteTag}]`;
      } else {
        if (el("sq-invite-text")) {
          el("sq-invite-text").innerHTML = `Squad <strong>[${esc(sqState.pendingInviteTag)}]</strong> hasn't been launched yet — claim it as Captain!`;
        }
        if (invBtn) invBtn.textContent = `Launch [${sqState.pendingInviteTag}]`;
      }
      invBanner.classList.remove("hidden");
    } else {
      invBanner.classList.add("hidden");
    }
  }

  // Helpful copy in Join card when 0 squads exist yet
  const joinDesc = el("sq-join-desc");
  if (joinDesc) {
    if ((data.total_squads || 0) === 0) {
      joinDesc.innerHTML = `No squads exist yet — <strong>launch the first squad</strong> to claim #1, or enter a tag once a friend shares one.`;
    } else {
      joinDesc.innerHTML = `Got a tag from X or Telegram? Enter it below or tap <strong>Join</strong> on any squad in the live standings.`;
    }
  }

  // Standings list
  const listEl = el("sq-standings-list");
  if (!listEl) return;
  const rows = Array.isArray(data.squads) ? data.squads : [];
  if (!rows.length) {
    listEl.innerHTML = `<div class="mono muted" style="padding:1rem;font-size:0.76rem;">No squads yet — be the first to launch one above!</div>`;
    return;
  }
  listEl.innerHTML = rows
    .map((s) => {
      const isMine = mine && mine.tag === s.tag;
      const medal = s.rank === 1 ? "🥇" : s.rank === 2 ? "🥈" : s.rank === 3 ? "🥉" : `#${s.rank}`;
      const actionHtml = isMine
        ? `<span class="pill ok" style="font-size:0.65rem;">YOUR SQUAD</span>`
        : `<button type="button" class="btn-secondary" data-sq-join="${esc(s.tag)}" style="min-height:30px;padding:0 0.65rem;font-size:0.72rem;">Join</button>`;
      return `
        <div class="sq-row ${isMine ? "mine" : ""}">
          <div class="mono" style="font-weight:700;font-size:0.86rem;color:${s.rank <= 3 ? "var(--ok-bright)" : "var(--mute)"};">${medal}</div>
          <div style="display:flex;align-items:center;gap:0.65rem;min-width:0;">
            ${renderSquadEmblemSvg(s.tag, 34)}
            <div style="min-width:0;">
              <div style="display:flex;align-items:center;gap:0.4rem;flex-wrap:wrap;">
                <span class="sq-tag-badge">[${esc(s.tag)}]</span>
                <strong style="font-size:0.86rem;color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(s.name)}</strong>
              </div>
              <div class="mono muted" style="font-size:0.68rem;margin-top:0.15rem;">
                <span class="sq-live-pill">● ${s.live_count} live</span> · ${s.member_count} ${s.member_count === 1 ? "node" : "nodes"}<span class="sq-show-sm"> · ${esc(fmtDuration(s.sprint_score_s || 0))}</span><span class="sq-hide-sm"> · MVP ${esc(s.mvp_callsign || "—")}</span>
              </div>
            </div>
          </div>
          <div class="mono sq-hide-sm" style="font-size:0.76rem;color:var(--text);text-align:right;">
            <div>${esc(fmtDuration(s.sprint_score_s || 0))}</div>
            <div class="muted" style="font-size:0.64rem;">sprint</div>
          </div>
          <div class="mono sq-hide-sm" style="font-size:0.72rem;color:var(--mute);text-align:right;">
            <div>${Number(s.total_ledgers || 0).toLocaleString()}</div>
            <div style="font-size:0.64rem;">ledgers</div>
          </div>
          <div style="text-align:right;">${actionHtml}</div>
        </div>`;
    })
    .join("");

  listEl.querySelectorAll("[data-sq-join]").forEach((btn) => {
    btn.addEventListener("click", () => joinSquadByTag(btn.dataset.sqJoin));
  });
}

async function refreshSquads() {
  try {
    const params = new URLSearchParams();
    if (lbState.nodeId) params.set("node_id", lbState.nodeId);
    if (sqState.searchQ) params.set("q", sqState.searchQ);
    const resp = await fetch(`${LB_API_BASE}/api/light/squads?${params.toString()}`);
    const data = await resp.json().catch(() => ({}));
    if (resp.ok && data.ok) {
      sqState.data = data;
      renderSquadsView();
    }
  } catch {}
}

async function createSquad(tag, name, motto) {
  if (sqState.busy) return;
  const cleanTag = String(tag || "").trim().toUpperCase().replace(/[^A-Z0-9\-]/g, "");
  if (cleanTag.length < 3 || cleanTag.length > 14) {
    setSqFeedback("sq-create-feedback", "Enter a Squad TAG (3–14 chars: A–Z, 0–9, or hyphen).", "err");
    return;
  }
  sqState.busy = true;
  setSqFeedback("sq-create-feedback", `Launching [${cleanTag}]…`);
  try {
    const resp = await fetch(`${LB_API_BASE}/api/light/squad/create`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: lbState.nodeId,
        auth_token: lbState.authToken,
        tag: cleanTag,
        name: String(name || "").trim() || cleanTag,
        motto: String(motto || "").trim(),
      }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    setSqFeedback("sq-create-feedback", `Squad [${data.tag}] launched ✓`, "ok");
    sqState.pendingInviteTag = "";
    await refreshSquads();
  } catch (err) {
    setSqFeedback("sq-create-feedback", err.message, "err");
  } finally {
    sqState.busy = false;
  }
}

async function joinSquadByTag(rawTag) {
  if (sqState.busy) return;
  const tag = String(rawTag || "").trim().toUpperCase().replace(/[^A-Z0-9\-]/g, "");
  if (!tag) {
    setSqFeedback("sq-join-feedback", "Enter a valid squad tag.", "err");
    return;
  }
  sqState.busy = true;
  setSqFeedback("sq-join-feedback", `Joining [${tag}]…`);
  setSqFeedback("sq-war-feedback", `Switching to [${tag}]…`);
  try {
    const resp = await fetch(`${LB_API_BASE}/api/light/squad/join`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: lbState.nodeId,
        auth_token: lbState.authToken,
        tag,
      }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    sqState.pendingInviteTag = "";
    setSqFeedback("sq-join-feedback", `Joined [${data.tag}] ✓`, "ok");
    await refreshSquads();
    setSqFeedback("sq-war-feedback", `Joined [${data.tag}] ✓ — share your invite link to rally teammates.`, "ok");
  } catch (err) {
    setSqFeedback("sq-join-feedback", err.message, "err");
    setSqFeedback("sq-war-feedback", err.message, "err");
  } finally {
    sqState.busy = false;
  }
}

async function leaveCurrentSquad() {
  if (sqState.busy || !sqState.mySquad) return;
  const leaveBtn = el("sq-leave-btn");
  if (!sqState.confirmLeaveUntil || Date.now() > sqState.confirmLeaveUntil) {
    sqState.confirmLeaveUntil = Date.now() + 4500;
    if (leaveBtn) leaveBtn.textContent = "Confirm Leave?";
    setSqFeedback("sq-war-feedback", "Tap Confirm Leave again within 4s to leave your squad.", "err");
    setTimeout(() => {
      if (sqState.confirmLeaveUntil && Date.now() >= sqState.confirmLeaveUntil) {
        sqState.confirmLeaveUntil = 0;
        if (leaveBtn) leaveBtn.textContent = "Leave";
      }
    }, 4600);
    return;
  }
  sqState.confirmLeaveUntil = 0;
  if (leaveBtn) leaveBtn.textContent = "Leave";
  sqState.busy = true;
  setSqFeedback("sq-war-feedback", "Leaving squad…");
  try {
    const resp = await fetch(`${LB_API_BASE}/api/light/squad/leave`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: lbState.nodeId,
        auth_token: lbState.authToken,
      }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    await refreshSquads();
  } catch (err) {
    setSqFeedback("sq-war-feedback", err.message, "err");
  } finally {
    sqState.busy = false;
  }
}

async function generateSquadCardBlob() {
  const mine = sqState.mySquad;
  const data = sqState.data;
  if (!mine) return null;
  const W = 1200, H = 630;
  const canvas = document.createElement("canvas");
  canvas.width = W;
  canvas.height = H;
  const ctx = canvas.getContext("2d");

  ctx.fillStyle = "#0D0C0B";
  ctx.fillRect(0, 0, W, H);
  ctx.strokeStyle = "rgba(46, 232, 152, 0.28)";
  ctx.lineWidth = 2;
  ctx.strokeRect(24, 24, W - 48, H - 48);

  ctx.font = "600 16px 'IBM Plex Mono', monospace";
  ctx.fillStyle = "#2EE898";
  ctx.fillText(`CHALLENGER LIGHT · SQUAD WARS · ${(data?.sprint_label || "WEEKLY SPRINT").toUpperCase()}`, 68, 86);

  ctx.font = "700 68px 'Barlow Condensed', 'Instrument Sans', sans-serif";
  ctx.fillStyle = "#F3EFE6";
  ctx.fillText(`[${mine.tag}]  ${mine.name}`, 68, 168);

  ctx.font = "500 22px 'Instrument Sans', sans-serif";
  ctx.fillStyle = "#9C948A";
  const subLine = mine.rank === 1
    ? "Holding #1 on the Mainnet Light Weekly Sprint"
    : mine.next_target
      ? `${fmtDuration(mine.next_target.gap_s)} behind #${mine.next_target.rank} [${mine.next_target.tag}] — Join the sprint`
      : (mine.motto || "Zero-trust XRPL Mainnet light node squad");
  ctx.fillText(subLine, 68, 214);

  const kpis = [
    { lbl: "SQUAD RANK", val: `#${mine.rank}`, col: "#2EE898" },
    { lbl: "LIVE FIGHTERS", val: `${mine.live_count} LIVE`, col: "#F3EFE6" },
    { lbl: "SPRINT UPTIME", val: fmtDuration(mine.sprint_score_s || 0), col: "#F3EFE6" },
    { lbl: "WEEKLY MVP", val: (mine.mvp_callsign || "—").slice(0, 12), col: "#FFB23E" },
  ];
  const boxW = (W - 136 - 36) / 4;
  kpis.forEach((k, i) => {
    const x = 68 + i * (boxW + 12);
    const y = 276;
    ctx.fillStyle = "rgba(255,255,255,0.03)";
    ctx.fillRect(x, y, boxW, 148);
    ctx.strokeStyle = "rgba(243,239,230,0.14)";
    ctx.strokeRect(x, y, boxW, 148);
    ctx.font = "600 15px 'IBM Plex Mono', monospace";
    ctx.fillStyle = "#9C948A";
    ctx.fillText(k.lbl, x + 22, y + 42);
    ctx.font = "700 42px 'Barlow Condensed', 'Instrument Sans', sans-serif";
    ctx.fillStyle = k.col;
    ctx.fillText(k.val, x + 22, y + 106);
  });

  ctx.fillStyle = "rgba(46, 232, 152, 0.08)";
  ctx.fillRect(68, 474, W - 136, 92);
  ctx.strokeStyle = "rgba(46, 232, 152, 0.36)";
  ctx.strokeRect(68, 474, W - 136, 92);
  ctx.font = "600 16px 'IBM Plex Mono', monospace";
  ctx.fillStyle = "#CBC5B9";
  ctx.fillText("JOIN OUR ZERO-TRUST XRPL SQUAD (1 TAP · NO WALLET · +15M BOOST):", 92, 508);
  ctx.font = "700 22px 'IBM Plex Mono', monospace";
  ctx.fillStyle = "#2EE898";
  ctx.fillText(mySquadInviteUrl(mine.tag), 92, 544);

  return new Promise((resolve) => canvas.toBlob((b) => resolve(b), "image/png"));
}

function initSquadWars() {
  if (el("sq-create-form")) {
    el("sq-create-form").addEventListener("submit", (e) => {
      e.preventDefault();
      createSquad(
        el("sq-create-tag")?.value || "",
        el("sq-create-name")?.value || "",
        el("sq-create-motto")?.value || ""
      );
    });
  }
  if (el("sq-join-form")) {
    el("sq-join-form").addEventListener("submit", (e) => {
      e.preventDefault();
      joinSquadByTag(el("sq-join-tag")?.value || "");
    });
  }
  if (el("sq-invite-join-btn")) {
    el("sq-invite-join-btn").addEventListener("click", () => {
      if (!sqState.pendingInviteTag) return;
      const targetSq = (sqState.data?.squads || []).find((s) => s.tag === sqState.pendingInviteTag);
      if (targetSq) {
        joinSquadByTag(sqState.pendingInviteTag);
      } else {
        createSquad(sqState.pendingInviteTag, sqState.pendingInviteTag, "");
      }
    });
  }
  document.querySelectorAll("[data-sq-preset]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const tag = chip.dataset.sqPreset || "";
      if (el("sq-create-tag")) el("sq-create-tag").value = tag;
      if (el("sq-create-name") && !el("sq-create-name").value.trim()) {
        el("sq-create-name").value = tag.replace(/-/g, " ");
      }
      el("sq-create-tag")?.focus();
    });
  });
  if (el("sq-create-tag")) {
    el("sq-create-tag").addEventListener("input", (e) => {
      e.target.value = e.target.value.toUpperCase().replace(/[^A-Z0-9\-]/g, "");
    });
  }
  if (el("sq-join-tag")) {
    el("sq-join-tag").addEventListener("input", (e) => {
      e.target.value = e.target.value.toUpperCase().replace(/[^A-Z0-9\-]/g, "");
    });
  }
  if (el("sq-leave-btn")) {
    el("sq-leave-btn").addEventListener("click", leaveCurrentSquad);
  }
  if (el("sq-refresh-btn")) {
    el("sq-refresh-btn").addEventListener("click", refreshSquads);
  }
  if (el("sq-search-input")) {
    let timer = 0;
    el("sq-search-input").addEventListener("input", (e) => {
      sqState.searchQ = e.target.value.trim();
      clearTimeout(timer);
      timer = setTimeout(refreshSquads, 220);
    });
  }
  if (el("sq-copy-invite-btn")) {
    el("sq-copy-invite-btn").addEventListener("click", async () => {
      if (!sqState.mySquad) return;
      const btn = el("sq-copy-invite-btn");
      const orig = btn.textContent;
      const url = mySquadInviteUrl(sqState.mySquad.tag);
      let copied = false;
      try {
        await navigator.clipboard.writeText(url);
        copied = true;
      } catch {
        try {
          const ta = document.createElement("textarea");
          ta.value = url;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          copied = document.execCommand("copy");
          ta.remove();
        } catch {}
      }
      btn.textContent = copied ? "Copied ✓" : "Link Shown";
      setTimeout(() => { btn.textContent = orig; }, 1800);
      setSqFeedback("sq-war-feedback", copied ? `Copied invite link (${url}) ✓` : url, "ok");
    });
  }
  if (el("sq-share-card-btn")) {
    el("sq-share-card-btn").addEventListener("click", async () => {
      if (!sqState.mySquad) return;
      const btn = el("sq-share-card-btn");
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Rendering…";
      try {
        const blob = await generateSquadCardBlob();
        if (!blob) throw new Error("Card render failed");
        const fileName = `challenger-squad-${sqState.mySquad.tag.toLowerCase()}.png`;
        const file = new File([blob], fileName, { type: "image/png" });
        const shareText = `Join [${sqState.mySquad.tag}] in Challenger Light Squad Wars — we're #${sqState.mySquad.rank} with ${sqState.mySquad.live_count} live XRPL light nodes! ${mySquadInviteUrl(sqState.mySquad.tag)}`;
        if (navigator.canShare && navigator.canShare({ files: [file] })) {
          await navigator.share({ files: [file], title: `[${sqState.mySquad.tag}] · Challenger Squad Wars`, text: shareText });
          btn.textContent = "Shared ✓";
          setTimeout(() => { btn.textContent = orig; }, 1800);
          return;
        }
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = fileName;
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1500);
        setSqFeedback("sq-war-feedback", "Saved Squad War Card PNG ✓", "ok");
      } catch {
        setSqFeedback("sq-war-feedback", "Could not render Squad Card.", "err");
      } finally {
        btn.disabled = false;
        if (btn.textContent === "Rendering…") btn.textContent = orig;
      }
    });
  }

  // Handle ?squad=TAG deep-link
  const sqParam = (new URLSearchParams(location.search).get("squad") || "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9\-]/g, "");
  if (sqParam && sqParam.length >= 3) {
    sqState.pendingInviteTag = sqParam;
    switchTab("squads");
  }
  refreshSquads();
}

initSquadWars();

/* ---------- Experimental: Challenger Shield dVPN (Web Crypto X25519 + strict local .conf builder) ---------- */
(function initShieldVpn() {
  const P = (1n << 255n) - 19n;
  const A24 = 121665n;

  function mod(a) {
    const r = a % P;
    return r >= 0n ? r : r + P;
  }

  function modPow(base, exp) {
    let res = 1n;
    let b = mod(base);
    let e = exp;
    while (e > 0n) {
      if (e & 1n) res = (res * b) % P;
      b = (b * b) % P;
      e >>= 1n;
    }
    return res;
  }

  function decodeLittleEndian(bytes) {
    let n = 0n;
    for (let i = 31; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
    return n;
  }

  function encodeLittleEndian(n) {
    const out = new Uint8Array(32);
    let v = mod(n);
    for (let i = 0; i < 32; i++) {
      out[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    return out;
  }

  function x25519BaseFallback(scalarBytes) {
    const kBytes = new Uint8Array(scalarBytes);
    kBytes[0] &= 248;
    kBytes[31] &= 127;
    kBytes[31] |= 64;
    const k = decodeLittleEndian(kBytes);
    const x1 = 9n;
    let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n, swap = 0n;
    for (let t = 254; t >= 0; t--) {
      const kt = (k >> BigInt(t)) & 1n;
      swap ^= kt;
      if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
      swap = kt;
      const A = mod(x2 + z2);
      const AA = mod(A * A);
      const B = mod(x2 - z2);
      const BB = mod(B * B);
      const E = mod(AA - BB);
      const C = mod(x3 + z3);
      const D = mod(x3 - z3);
      const DA = mod(D * A);
      const CB = mod(C * B);
      x3 = mod((DA + CB) * (DA + CB));
      z3 = mod(x1 * mod((DA - CB) * (DA - CB)));
      x2 = mod(AA * BB);
      z2 = mod(E * mod(AA + A24 * E));
    }
    if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
    return encodeLittleEndian(mod(x2 * modPow(z2, P - 2n)));
  }

  function toB64(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }

  function b64UrlToStdBytes(b64u) {
    const std = b64u.replace(/-/g, "+").replace(/_/g, "/") + "==".slice(0, (4 - (b64u.length % 4)) % 4);
    const bin = atob(std);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  // Prefer native constant-time Web Crypto X25519 when available; fall back to RFC 7748 BigInt.
  async function genWgKeypair() {
    if (crypto.subtle) {
      try {
        const kp = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
        const jwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
        const pubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
        if (jwk && jwk.d && pubRaw.length === 32) {
          const privRaw = b64UrlToStdBytes(jwk.d);
          if (privRaw.length === 32) {
            const privB64 = toB64(privRaw);
            privRaw.fill(0);
            return { privB64, pubB64: toB64(pubRaw), nativeCrypto: true };
          }
        }
      } catch {
        // Older browsers without Web Crypto X25519 fall through below.
      }
    }
    const priv = new Uint8Array(32);
    crypto.getRandomValues(priv);
    priv[0] &= 248;
    priv[31] &= 127;
    priv[31] |= 64;
    const pub = x25519BaseFallback(priv);
    const privB64 = toB64(priv);
    priv.fill(0);
    return { privB64, pubB64: toB64(pub), nativeCrypto: false };
  }

  // Strict client-side validators (never trust raw server-supplied .conf text: H-05)
  const WG_KEY_RE = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/;
  const ASSIGNED_IP_RE = /^10\.66\.(\d{1,3})\.(\d{1,3})\/32$/;
  const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  const ENDPOINT_RE = /^[A-Za-z0-9.-]{1,253}:(\d{1,5})$/;

  function isValidWgKey(k) {
    return typeof k === "string" && WG_KEY_RE.test(k) && k !== "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
  }

  function isValidAssignedIp(s) {
    if (typeof s !== "string") return false;
    const m = ASSIGNED_IP_RE.exec(s);
    if (!m) return false;
    const o2 = Number(m[1]), o3 = Number(m[2]);
    return o2 <= 255 && o3 >= 2 && o3 <= 254;
  }

  function isValidDnsIp(s) {
    if (typeof s !== "string" || !IPV4_RE.test(s)) return false;
    return s.split(".").every((n) => Number(n) >= 0 && Number(n) <= 255);
  }

  function isValidEndpoint(s) {
    if (typeof s !== "string") return false;
    const m = ENDPOINT_RE.exec(s);
    if (!m) return false;
    const port = Number(m[1]);
    return port >= 1 && port <= 65535 && !s.startsWith("-");
  }

  function computeAllowedIps(fullTunnelIpv6, splitLan) {
    if (splitLan) {
      return "0.0.0.0/5, 8.0.0.0/7, 11.0.0.0/8, 12.0.0.0/6, 16.0.0.0/4, 32.0.0.0/3, 64.0.0.0/2, 128.0.0.0/3, 160.0.0.0/5, 168.0.0.0/6, 172.0.0.0/12, 172.32.0.0/11, 172.64.0.0/10, 172.128.0.0/9, 173.0.0.0/8, 174.0.0.0/7, 176.0.0.0/4, 192.0.0.0/9, 192.128.0.0/11, 192.160.0.0/13, 192.169.0.0/16, 192.170.0.0/15, 192.172.0.0/14, 192.176.0.0/12, 192.192.0.0/10, 193.0.0.0/8, 194.0.0.0/7, 196.0.0.0/6, 200.0.0.0/5, 208.0.0.0/4, ::/0";
    }
    return fullTunnelIpv6 ? "0.0.0.0/0, ::/0" : "0.0.0.0/0";
  }

  function buildLocalConf(sessionData, redactSecrets) {
    const privVal = redactSecrets ? "<REDACTED_UNTIL_EXPORT>" : localKeys.privB64;
    const pskVal = sessionData.preshared_key
      ? (redactSecrets ? "<REDACTED_UNTIL_EXPORT>" : sessionData.preshared_key)
      : null;
    const header = sessionData.preview
      ? "# Challenger Shield dVPN (Local Preview — connect to an enabled --enable-vpn-exit host for a live peer)\n"
      : "# Challenger Shield dVPN (Constructed locally from validated exit fields)\n";
    return (
      header +
      `[Interface]\nPrivateKey = ${privVal}\nAddress = ${sessionData.assigned_ip}\nDNS = ${sessionData.dns}\nMTU = 1420\n\n` +
      `[Peer]\nPublicKey = ${sessionData.server_wg_pubkey}\n` +
      (pskVal ? `PresharedKey = ${pskVal}\n` : "") +
      `Endpoint = ${sessionData.endpoint}\nAllowedIPs = ${sessionData.allowed_ips}\nPersistentKeepalive = 25\n`
    );
  }

  let localKeys = null;
  let lastInfo = null;
  let lastProbedBase = null;
  let activeSession = null;
  let stateGen = 0;
  let pqWasmPromise = null;

  async function loadPqWasm() {
    if (!pqWasmPromise) {
      pqWasmPromise = import("./pkg/xrpl_light_wasm.js").then(async (mod) => {
        await mod.default();
        return mod;
      });
    }
    return pqWasmPromise;
  }

  const urlInput = el("vpn-exit-url");
  const statusPill = el("vpn-status-pill");
  const nodeMeta = el("vpn-node-meta");
  const pubInput = el("vpn-client-pubkey");
  const confPre = el("vpn-conf-preview");
  const provStatus = el("vpn-provision-status");
  const copyBtn = el("vpn-copy-conf-btn");
  const dlBtn = el("vpn-download-conf-btn");

  if (!urlInput || !pubInput) return;

  urlInput.value = location.origin;

  function clearExportState() {
    stateGen += 1;
    activeSession = null;
    confPre.textContent = "";
    confPre.classList.add("hidden");
    copyBtn.disabled = true;
    dlBtn.disabled = true;
  }

  async function initKeys() {
    clearExportState();
    localKeys = await genWgKeypair();
    pubInput.value = localKeys.pubB64;
  }

  function validatedBaseUrl() {
    const raw = (urlInput.value || location.origin).trim().replace(/\/+$/, "");
    let parsed;
    try {
      parsed = new URL(raw);
    } catch {
      return null;
    }
    const isLocal = parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1";
    if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLocal)) {
      return null;
    }
    return parsed.origin;
  }

  async function probeExit() {
    clearExportState();
    const base = validatedBaseUrl();
    if (!base) {
      lastInfo = null;
      lastProbedBase = null;
      statusPill.textContent = "Invalid URL";
      statusPill.className = "pill err";
      nodeMeta.textContent = "Remote exit nodes must use HTTPS (HTTP is only allowed for localhost).";
      return;
    }
    statusPill.textContent = "Probing…";
    statusPill.className = "pill";
    nodeMeta.textContent = `Querying ${base}/vpn/info …`;
    try {
      const res = await fetch(`${base}/vpn/info`, { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const info = await res.json();
      lastInfo = info;
      lastProbedBase = base;
      if (info.enabled) {
        statusPill.textContent = `Exit Ready · ${info.region || "mesh"}`;
        statusPill.className = "pill ok";
        const xrpPerGb = ((info.price_drops_per_gb || 0) / 1_000_000).toFixed(4);
        nodeMeta.textContent = `Endpoint: ${info.endpoint || "unconfigured"} · Admission: ${info.admission_mode || "gated"} · Sessions: ${info.active_sessions}/${info.max_sessions} · Price: ${xrpPerGb} XRP/GB · DNS: ${info.dns} · Ledger #${(info.validated_ledger_seq || 0).toLocaleString()}`;
      } else {
        statusPill.textContent = "XRPL Relay Only";
        statusPill.className = "pill";
        nodeMeta.textContent = `Connected node is running in pure XRPL relay mode (--enable-vpn-exit is OFF to protect core Hetzner relay IPs). Point the URL above at a dedicated HTTPS --enable-vpn-exit host, or click Generate below to inspect a redacted preview .conf.`;
      }
    } catch (err) {
      lastInfo = null;
      lastProbedBase = null;
      statusPill.textContent = "Unavailable";
      statusPill.className = "pill err";
      nodeMeta.textContent = `Could not reach ${base}/vpn/info (${err.message || err}). Ensure the target node is running the latest xrpl-light-relay build.`;
    }
  }

  urlInput.addEventListener("change", clearExportState);
  el("vpn-probe-btn")?.addEventListener("click", probeExit);

  el("vpn-regen-key-btn")?.addEventListener("click", async () => {
    await initKeys();
    provStatus.textContent = `Generated fresh local Curve25519 keypair (${localKeys.nativeCrypto ? "Web Crypto X25519" : "RFC 7748 fallback"}). Previous config cleared.`;
    provStatus.style.color = "var(--ok)";
  });

  el("vpn-provision-btn")?.addEventListener("click", async () => {
    if (!localKeys) await initKeys();
    const myGen = stateGen;
    const base = validatedBaseUrl();
    if (!base) {
      provStatus.textContent = "Remote exit nodes must use HTTPS.";
      provStatus.style.color = "var(--err)";
      return;
    }

    const pqPsk = Boolean(el("vpn-opt-pq")?.checked);
    const dnsAdblock = Boolean(el("vpn-opt-dns")?.checked);
    const fullTunnelIpv6 = Boolean(el("vpn-opt-killswitch")?.checked);
    const splitLan = Boolean(el("vpn-opt-split")?.checked);
    const bearer = (el("vpn-bearer-token")?.value || "").trim();
    const allowedIps = computeAllowedIps(fullTunnelIpv6, splitLan);

    provStatus.textContent = "Requesting WireGuard tunnel session…";
    provStatus.style.color = "var(--text-2)";

    if (lastInfo && lastInfo.enabled && lastProbedBase === base) {
      let kemSession = null;
      try {
        let clientMlkemEk = null;
        if (pqPsk) {
          provStatus.textContent = "Generating ephemeral NIST FIPS 203 ML-KEM-1024 keypair in WASM…";
          const wasmMod = await loadPqWasm();
          kemSession = new wasmMod.MlKem1024Session();
          clientMlkemEk = kemSession.encapsulation_key_b64();
        }

        const headers = { "Content-Type": "application/json" };
        if (bearer) headers["Authorization"] = `Bearer ${bearer}`;
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 15000);
        let res;
        try {
          res = await fetch(`${base}/vpn/session`, {
            method: "POST",
            headers,
            signal: ctrl.signal,
            body: JSON.stringify({
              client_wg_pubkey: localKeys.pubB64,
              client_mlkem_ek: clientMlkemEk,
              dns_adblock: dnsAdblock,
              full_tunnel_ipv6: fullTunnelIpv6,
              pq_psk: pqPsk,
              split_lan: splitLan,
            }),
          });
        } finally {
          clearTimeout(timer);
        }
        const data = await res.json();
        if (myGen !== stateGen) return; // Discard stale response if keys/exit changed
        if (!res.ok) throw new Error(data.error || data.code || `HTTP ${res.status}`);

        // Strictly validate every field returned by exit before constructing local .conf (H-05)
        if (!isValidAssignedIp(data.assigned_ip)) throw new Error("Exit returned invalid assigned_ip");
        if (!isValidWgKey(data.server_wg_pubkey)) throw new Error("Exit returned invalid server_wg_pubkey");
        if (lastInfo.wg_pubkey && data.server_wg_pubkey !== lastInfo.wg_pubkey) {
          throw new Error("Exit server_wg_pubkey mismatch vs probed /vpn/info");
        }
        if (!isValidEndpoint(data.endpoint)) throw new Error("Exit returned invalid endpoint");
        if (!isValidDnsIp(data.dns)) throw new Error("Exit returned invalid DNS IP");

        let resolvedPsk = null;
        if (pqPsk) {
          // Fail closed: require ML-KEM-1024 ciphertext AND reject any plaintext preshared_key (M-01).
          if (data.preshared_key != null) {
            throw new Error("Exit returned plaintext preshared_key in PQ mode (refusing downgrade)");
          }
          if (data.pq_kem_alg !== "ML-KEM-1024" || typeof data.mlkem_ciphertext !== "string") {
            throw new Error("Exit did not complete ML-KEM-1024 encapsulation (refusing downgrade)");
          }
          resolvedPsk = kemSession.decapsulate_b64(data.mlkem_ciphertext);
          if (!isValidWgKey(resolvedPsk)) {
            throw new Error("ML-KEM-1024 decapsulation produced invalid PSK");
          }
        }

        activeSession = {
          preview: false,
          assigned_ip: data.assigned_ip,
          server_wg_pubkey: data.server_wg_pubkey,
          endpoint: data.endpoint,
          dns: data.dns,
          preshared_key: resolvedPsk,
          allowed_ips: allowedIps,
        };
        confPre.textContent = buildLocalConf(activeSession, true);
        confPre.classList.remove("hidden");
        copyBtn.disabled = false;
        dlBtn.disabled = false;
        const pqBadge = pqPsk ? "ML-KEM-1024 PSK derived, handshake pending" : "X25519 only";
        provStatus.textContent = `Session active (${data.assigned_ip}, ${pqBadge}, WG ${data.wg_provisioned ? "live on exit" : "brokered"}). Secrets are redacted in preview and injected only on Copy/Download.`;
        provStatus.style.color = "var(--ok)";
        return;
      } catch (err) {
        if (myGen !== stateGen) return;
        provStatus.textContent = `Exit session error: ${err.message || err}`;
        provStatus.style.color = "var(--err)";
        return;
      } finally {
        if (kemSession) {
          try { kemSession.free(); } catch {}
        }
      }
    }

    // Local redacted preview mode when connected to a pure XRPL relay
    const previewPsk = pqPsk ? toB64(crypto.getRandomValues(new Uint8Array(32))) : null;
    activeSession = {
      preview: true,
      assigned_ip: "10.66.0.2/32",
      server_wg_pubkey: "<EXIT_NODE_WG_PUBKEY>",
      endpoint: "<EXIT_NODE_HOST>:51820",
      dns: dnsAdblock ? "10.66.0.1" : "1.1.1.1",
      preshared_key: previewPsk,
      allowed_ips: allowedIps,
    };
    confPre.textContent = buildLocalConf(activeSession, true);
    confPre.classList.remove("hidden");
    copyBtn.disabled = false;
    dlBtn.disabled = false;
    provStatus.textContent = "Generated redacted preview .conf (current node is XRPL relay-only). Secrets are injected only during explicit Copy/Download.";
    provStatus.style.color = "var(--warn)";
  });

  copyBtn?.addEventListener("click", async () => {
    if (!activeSession || !localKeys) return;
    try {
      const fullConf = buildLocalConf(activeSession, false);
      await navigator.clipboard.writeText(fullConf);
      const orig = copyBtn.textContent;
      copyBtn.textContent = "Copied (contains key) ✓";
      setTimeout(() => { copyBtn.textContent = orig; }, 1800);
    } catch {}
  });

  dlBtn?.addEventListener("click", () => {
    if (!activeSession || !localKeys) return;
    const fullConf = buildLocalConf(activeSession, false);
    const blob = new Blob([fullConf], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "challenger-shield.conf";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  });

  window.addEventListener("pagehide", () => {
    clearExportState();
    localKeys = null;
  });

  initKeys().then(probeExit);
})();
