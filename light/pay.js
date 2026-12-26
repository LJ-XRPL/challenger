/**
 * Challenger Pay — Closed Peer-to-Peer Pure-XRP Payments Network
 *
 * Security invariants:
 * 1. Non-custodial local wallet: Ed25519 seed generated in Rust/WASM, encrypted at rest
 *    with WebCrypto PBKDF2-SHA256 (150k iters) + AES-256-GCM using the user's PIN.
 *    Private keys NEVER leave the browser.
 * 2. Hard-locked to pure native XRP Payments: Rust/WASM `pay_build_and_sign_xrp_payment`
 *    can ONLY construct `TransactionType: Payment`, `Flags: 0`, native XRP drops,
 *    `Destination != Account`, and `Fee <= 2 XRP`.
 * 3. Closed network lock: Senders can ONLY pay registered `@handle` members whose
 *    Ed25519 `@handle -> rAddress` claim signature verifies locally in WASM AND whose
 *    destination account is verified on-chain via SHAMap `account_info` proof.
 * 4. OutcomeUnknown-safe finality: Verifies `tx` inclusion via SHAMap proof and refuses
 *    to declare definite failure unless verified `account_info.Sequence` at a ledger
 *    above `LastLedgerSequence` proves non-consumption.
 */

import { renderQrSvg } from "./qr.js?v=60";

const VAULT_KEY = "challenger_pay_vault_v1";
const HANDLE_KEY = "challenger_pay_handle_v1";
const RECEIPTS_KEY = "challenger_pay_receipts_v1";
const TOFU_PINS_KEY = "challenger_pay_tofu_pins_v1";
const PAY_TOS_KEY = "challenger_pay_tos_v1";
const FEE_SETTINGS_KEYLET = "4BC50C9B0D8515D3EAAE1E74B29A95804346C491EE1A95BF25E4AAB854A6A651";
const MAX_FEE_DROPS = 2_000_000n;
const DEFAULT_FALLBACK_FEE_DROPS = 15n;

let _client = null;
let _getClient = null;
let _apiBase = "";

function activeClient() {
  const c = (typeof _getClient === "function" ? _getClient() : null) || _client;
  if (!c) throw new Error("Challenger Light client is not initialized");
  return c;
}
let _pushFeed = () => {};
let _onSendComplete = null;
let _unlockedSeedHex = null;
let _wallet = null; // { address, pub_key_hex }
let _myHandle = null; // string without '@'
let _selectedRecipient = null; // { handle, address, pub_key_hex, timestamp, sig_hex, sigVerified, acctVerified, funded }
let _pendingConfirm = null; // frozen { handle, address, amountDrops, feeDrops, memo, funded }
let _lookupSeq = 0;
let _sendInFlight = false;
let _pendingAccountRefresh = false;
let _refreshInFlight = false;
let _directoryCache = [];
let _dirTimer = null;
let _lastAcctState = null; // { funded, balanceDrops, sequence, ownerCount, ledgerIndex }
let _autoLockTimer = null;
let _seedHideTimer = null;
let _resetConfirmUntil = 0;
let _activePayPanel = "send";
const AUTO_LOCK_MS = 15 * 60 * 1000;

function loadTofuPins() {
  try {
    const raw = localStorage.getItem(TOFU_PINS_KEY);
    const obj = raw ? JSON.parse(raw) : {};
    return obj && typeof obj === "object" ? obj : {};
  } catch {
    return {};
  }
}

function checkAndPinTofuHandle(handle, address) {
  const pins = loadTofuPins();
  if (pins[handle] && pins[handle] !== address) {
    return { ok: false, expected: pins[handle] };
  }
  if (!pins[handle]) {
    pins[handle] = address;
    try {
      localStorage.setItem(TOFU_PINS_KEY, JSON.stringify(pins));
    } catch {
      // ignore storage quota
    }
  }
  return { ok: true };
}

function updateTofuPin(handle, address) {
  const pins = loadTofuPins();
  pins[handle] = address;
  try {
    localStorage.setItem(TOFU_PINS_KEY, JSON.stringify(pins));
  } catch {
    // ignore storage quota
  }
}

function formatDropsPlain(dropsVal) {
  try {
    const d = BigInt(String(dropsVal || "0"));
    const whole = d / 1_000_000n;
    const frac = String(d % 1_000_000n).padStart(6, "0").replace(/0+$/, "");
    return frac ? `${whole.toString()}.${frac}` : whole.toString();
  } catch {
    return "0";
  }
}

function invalidateConfirm() {
  _pendingConfirm = null;
  $("pay-confirm-box")?.classList.add("hidden");
}

function touchAutoLock() {
  if (_autoLockTimer) clearTimeout(_autoLockTimer);
  if (!_unlockedSeedHex) return;
  _autoLockTimer = setTimeout(() => {
    lockWallet();
  }, AUTO_LOCK_MS);
}

function lockWallet() {
  if (_autoLockTimer) clearTimeout(_autoLockTimer);
  if (_seedHideTimer) clearTimeout(_seedHideTimer);
  _unlockedSeedHex = null;
  _wallet = null;
  _selectedRecipient = null;
  _lastAcctState = null;
  const drawer = $("pay-backup-drawer");
  if (drawer) drawer.classList.add("hidden");
  if ($("pay-backup-box")) $("pay-backup-box").textContent = "";
  if ($("pay-confirm-box")) $("pay-confirm-box").classList.add("hidden");
  renderPayHeader();
}

async function copyTextSafe(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      return ok;
    } catch {
      return false;
    }
  }
}

function fmtRelTime(ts) {
  const s = Math.max(0, Math.floor((Date.now() - Number(ts || 0)) / 1000));
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

function switchPayPanel(panel) {
  _activePayPanel = panel;
  document.querySelectorAll("[data-pay-panel]").forEach((b) => {
    b.classList.toggle("active", b.dataset.payPanel === panel);
  });
  ["send", "receive", "activity"].forEach((p) => {
    const node = $(`pay-panel-${p}`);
    if (node) node.classList.toggle("hidden", p !== panel);
  });
  if (panel === "receive") updateShareLink();
  if (panel === "activity") renderReceipts();
}

function setProgressStep(stepNum) {
  const box = $("pay-progress-steps");
  if (!box) return;
  if (!stepNum) {
    box.classList.add("hidden");
    return;
  }
  box.classList.remove("hidden");
  box.querySelectorAll("[data-pay-step]").forEach((el) => {
    const n = Number(el.dataset.payStep || 0);
    el.classList.toggle("done", n < stepNum || stepNum === 5);
    el.classList.toggle("active", n === stepNum && stepNum <= 4);
  });
}

function $(id) {
  return document.getElementById(id);
}

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatDrops(dropsVal) {
  try {
    const d = BigInt(String(dropsVal || "0"));
    const whole = d / 1_000_000n;
    const frac = String(d % 1_000_000n).padStart(6, "0").replace(/0+$/, "");
    return frac ? `${whole.toLocaleString()}.${frac}` : whole.toLocaleString();
  } catch {
    return "0";
  }
}

function parseXrpToDrops(input) {
  const s = String(input || "").trim();
  if (!/^\d+(\.\d{1,6})?$/.test(s)) {
    throw new Error("Enter a valid XRP amount (up to 6 decimal places)");
  }
  const [whole, frac = ""] = s.split(".");
  const drops = BigInt(whole) * 1_000_000n + BigInt(frac.padEnd(6, "0"));
  if (drops <= 0n) throw new Error("Amount must be greater than 0 XRP");
  return drops;
}

function b64Encode(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function b64Decode(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function deriveAesKey(pin, saltBytes, iterations = 150000) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(String(pin)),
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function saveEncryptedVault(seedHex, address, pubKeyHex, pin, { backedUp = true } = {}) {
  if (!pin || String(pin).length < 6) {
    throw new Error("Passphrase/PIN must be at least 6 characters");
  }
  const iterations = 300000;
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(pin, salt, iterations);
  const pt = new TextEncoder().encode(seedHex);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, pt));
  const record = {
    v: 1,
    iters: iterations,
    backedUp: Boolean(backedUp),
    address,
    pub_key_hex: pubKeyHex,
    salt: b64Encode(salt),
    iv: b64Encode(iv),
    ct: b64Encode(ct),
  };
  localStorage.setItem(VAULT_KEY, JSON.stringify(record));
}

function markVaultBackedUp() {
  const rec = loadVaultRecord();
  if (!rec) return;
  rec.backedUp = true;
  try {
    localStorage.setItem(VAULT_KEY, JSON.stringify(rec));
  } catch {
    // ignore storage quota
  }
}

function loadVaultRecord() {
  try {
    const raw = localStorage.getItem(VAULT_KEY);
    if (!raw) return null;
    const rec = JSON.parse(raw);
    if (rec && rec.v === 1 && rec.address && rec.ct) return rec;
  } catch {
    // ignore corrupt
  }
  return null;
}

async function unlockVault(pin) {
  const rec = loadVaultRecord();
  if (!rec) throw new Error("No local wallet found");
  const key = await deriveAesKey(pin, b64Decode(rec.salt), Number(rec.iters) || 150000);
  let pt;
  try {
    pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64Decode(rec.iv) },
      key,
      b64Decode(rec.ct)
    );
  } catch {
    throw new Error("Incorrect PIN");
  }
  const seedHex = new TextDecoder().decode(pt);
  const derived = await activeClient().payWalletFromSeed(seedHex);
  if (derived.address !== rec.address) {
    throw new Error("Derived address mismatch");
  }
  _unlockedSeedHex = seedHex;
  _wallet = derived;
  return derived;
}

function loadReceipts() {
  try {
    const raw = localStorage.getItem(RECEIPTS_KEY);
    const arr = raw ? JSON.parse(raw) : [];
    return Array.isArray(arr) ? arr : [];
  } catch {
    return [];
  }
}

function saveReceipt(entry) {
  const list = loadReceipts();
  list.unshift(entry);
  localStorage.setItem(RECEIPTS_KEY, JSON.stringify(list.slice(0, 50)));
  renderReceipts();
}

function setStatus(id, msg, kind = "muted") {
  const node = $(id);
  if (!node) return;
  const color =
    kind === "ok"
      ? "var(--ok)"
      : kind === "err"
        ? "var(--err)"
        : kind === "warn"
          ? "var(--warn)"
          : "var(--mute)";
  node.innerHTML = msg
    ? `<div class="mono" style="font-size:0.74rem;color:${color};margin-top:0.5rem;">${esc(msg)}</div>`
    : "";
}

let _cachedFeeDrops = null;
let _cachedFeeAt = 0;
const FEE_CACHE_MS = 5 * 60 * 1000;

async function resolveVerifiedFeeDrops() {
  if (_cachedFeeDrops !== null && Date.now() - _cachedFeeAt < FEE_CACHE_MS) {
    return _cachedFeeDrops;
  }
  try {
    const res = await activeClient().request({
      command: "ledger_entry",
      index: FEE_SETTINGS_KEYLET,
    });
    const node = res?.result?.node;
    if (node) {
      let base = DEFAULT_FALLBACK_FEE_DROPS;
      if (node.BaseFeeDrops != null && /^\d+$/.test(String(node.BaseFeeDrops))) {
        base = BigInt(node.BaseFeeDrops);
      } else if (node.BaseFee != null) {
        base = BigInt("0x" + String(node.BaseFee));
      }
      const padded = (base * 12n + 9n) / 10n;
      const clamped = padded > MAX_FEE_DROPS ? MAX_FEE_DROPS : padded < 10n ? 10n : padded;
      _cachedFeeDrops = clamped;
      _cachedFeeAt = Date.now();
      return clamped;
    }
  } catch {
    // Fall back to safe 15-drop constant if FeeSettings proof is momentarily unavailable
  }
  return DEFAULT_FALLBACK_FEE_DROPS;
}

async function refreshMyAccountState() {
  const balEl = $("pay-balance-xrp");
  const subEl = $("pay-balance-sub");
  const spendEl = $("pay-spendable-line");
  if (!_wallet || !balEl) return null;
  _refreshInFlight = true;
  try {
    const res = await activeClient().request({
      command: "account_info",
      account: _wallet.address,
    });
    if (res?.result?.account_data) {
      const drops = BigInt(String(res.result.account_data.Balance || "0"));
      const seq = Number(res.result.account_data.Sequence || 0);
      const ownerCount = Number(res.result.account_data.OwnerCount || 0);
      const lgr = res.result.ledger_index || 0;
      const reserveDrops = 1_000_000n + BigInt(Math.max(0, ownerCount)) * 200_000n;
      balEl.textContent = `${formatDrops(drops)} XRP`;
      if (subEl) {
        subEl.textContent = `✓ SHAMap Verified · #${Number(lgr).toLocaleString()} · Seq ${seq}`;
        subEl.style.color = "var(--ok-bright)";
      }
      if (spendEl) {
        const spendable = drops > reserveDrops ? drops - reserveDrops : 0n;
        spendEl.textContent = `Available: ${formatDrops(spendable)} XRP · Reserve: ${formatDrops(reserveDrops)} XRP`;
      }
      _lastAcctState = { funded: true, balanceDrops: drops, sequence: seq, ownerCount, ledgerIndex: lgr };
      _pendingAccountRefresh = false;
      return _lastAcctState;
    }
    balEl.textContent = "0 XRP";
    if (subEl) {
      subEl.textContent = "Unfunded Mainnet account";
      subEl.style.color = "var(--warn)";
    }
    if (spendEl) {
      spendEl.textContent = "Send ≥ 1 XRP to your r-Address (Receive tab) to activate";
    }
    _lastAcctState = { funded: false, balanceDrops: 0n, sequence: 0, ledgerIndex: 0 };
    _pendingAccountRefresh = false;
    return _lastAcctState;
  } catch (err) {
    if (subEl) {
      subEl.textContent = `Waiting for quorum proof (${err.message || "syncing"})`;
      subEl.style.color = "var(--mute)";
    }
    return null;
  } finally {
    _refreshInFlight = false;
  }
}

async function syncMyHandleFromServer() {
  if (!_wallet) return;
  try {
    const resp = await fetch(
      `${_apiBase}/api/light/pay/resolve?address=${encodeURIComponent(_wallet.address)}`
    );
    if (!resp.ok) return;
    const data = await resp.json();
    if (data?.ok && data.found && data.account && data.account.address === _wallet.address) {
      const valid = await activeClient().payVerifyHandleClaim(data.account);
      if (valid) {
        _myHandle = data.account.handle;
        localStorage.setItem(HANDLE_KEY, _myHandle);
      }
    }
  } catch {
    // ignore transient network errors
  }
  renderPayHeader();
}

function renderPayHeader() {
  const rec = loadVaultRecord();
  const setupCard = $("pay-setup-card");
  const unlockCard = $("pay-unlock-card");
  const activeArea = $("pay-active-area");
  if (!setupCard || !unlockCard || !activeArea) return;

  if (!rec) {
    setupCard.style.display = "block";
    unlockCard.style.display = "none";
    activeArea.style.display = "none";
    return;
  }
  if (!_unlockedSeedHex) {
    setupCard.style.display = "none";
    unlockCard.style.display = "block";
    activeArea.style.display = "none";
    if ($("pay-locked-addr")) $("pay-locked-addr").textContent = rec.address;
    if ($("pay-locked-handle-line")) {
      $("pay-locked-handle-line").textContent = _myHandle
        ? `@${_myHandle} · Encrypted local Ed25519 vault`
        : "Encrypted local Ed25519 vault";
    }
    return;
  }
  setupCard.style.display = "none";
  unlockCard.style.display = "none";
  activeArea.style.display = "block";
  touchAutoLock();

  if ($("pay-my-address")) $("pay-my-address").textContent = _wallet.address;
  const addrQrEl = $("pay-addr-qr");
  if (addrQrEl && _wallet.address) {
    try {
      const pfpSeed = _myHandle || _wallet.address;
      const shortAddr = `${_wallet.address.slice(0, 8)}…${_wallet.address.slice(-6)}`;
      addrQrEl.innerHTML =
        renderQrSvg(_wallet.address, 204, { pfpSeed }) +
        `<div class="pay-qr-caption">${esc(_myHandle ? `@${_myHandle} · ` : "")}${esc(shortAddr)}</div>`;
      addrQrEl.style.display = "inline-flex";
    } catch {
      addrQrEl.style.display = "none";
    }
  }
  const handleBadge = $("pay-my-handle-badge");
  const claimRow = $("pay-claim-row");
  if (_myHandle) {
    if (handleBadge) {
      handleBadge.textContent = `@${_myHandle}`;
      handleBadge.style.display = "inline-flex";
    }
    if ($("pay-handle-input") && !$("pay-handle-input").value) {
      $("pay-handle-input").value = _myHandle;
    }
    if (claimRow) claimRow.style.display = "none";
    updateShareLink();
  } else {
    if (handleBadge) handleBadge.style.display = "none";
    if (claimRow) claimRow.style.display = "block";
  }
}

function updateShareLink() {
  const linkEl = $("pay-share-link");
  const qrEl = $("pay-link-qr");
  if (!linkEl || !_myHandle) {
    if (qrEl) qrEl.style.display = "none";
    return;
  }
  const amt = ($("pay-req-amount")?.value || "").trim();
  const memo = ($("pay-req-memo")?.value || "").trim();
  const url = new URL(location.href);
  url.search = "";
  url.hash = "";
  url.searchParams.set("pay", `@${_myHandle}`);
  if (amt) url.searchParams.set("amount", amt);
  if (memo) url.searchParams.set("memo", memo);
  const fullUrl = url.toString();
  linkEl.textContent = fullUrl;
  if (qrEl) {
    try {
      const cap = amt ? `@${_myHandle} · ${amt} XRP` : `@${_myHandle} · Challenger Pay`;
      qrEl.innerHTML =
        renderQrSvg(fullUrl, 204, { pfpSeed: _myHandle }) +
        `<div class="pay-qr-caption">${esc(cap)}</div>`;
      qrEl.style.display = "inline-flex";
    } catch {
      qrEl.style.display = "none";
    }
  }
}

function renderReceipts() {
  const host = $("pay-receipts-list");
  const list = loadReceipts();
  if ($("pay-activity-count")) {
    $("pay-activity-count").textContent = list.length ? `(${list.length})` : "";
  }
  if (!host) return;
  if (!list.length) {
    host.innerHTML = `<div class="mono muted" style="font-size:0.74rem;padding:0.4rem 0;">No payments sent from this device yet.</div>`;
    return;
  }
  host.innerHTML = list
    .map((r) => {
      const pillColor =
        r.status === "verified"
          ? "var(--ok-bright)"
          : r.status === "unknown"
            ? "var(--warn)"
            : "var(--err)";
      const label =
        r.status === "verified"
          ? `✓ #${Number(r.ledgerIndex || 0).toLocaleString()}`
          : r.status === "unknown"
            ? "OutcomeUnknown"
            : r.status || "Failed";
      const txShort = r.txHash ? `${r.txHash.slice(0, 10)}…${r.txHash.slice(-6)}` : "";
      return `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.6rem;padding:0.65rem 0;border-bottom:1px solid var(--border);">
          <div style="min-width:0;flex:1;">
            <div style="display:flex;align-items:center;gap:0.45rem;flex-wrap:wrap;">
              <span style="font-size:0.86rem;font-weight:600;color:var(--text);">↑ @${esc(r.toHandle)}</span>
              <span class="mono" style="font-size:0.78rem;font-weight:600;color:var(--ok-bright);">${esc(formatDrops(r.amountDrops))} XRP</span>
              <span class="mono muted" style="font-size:0.66rem;">${esc(fmtRelTime(r.ts))}</span>
            </div>
            <div class="mono muted" style="font-size:0.68rem;margin-top:0.2rem;display:flex;align-items:center;gap:0.5rem;flex-wrap:wrap;">
              ${r.txHash ? `<button type="button" data-copy-tx="${esc(r.txHash)}" style="background:none;border:0;padding:0;color:var(--mute);font:inherit;cursor:pointer;text-decoration:underline;">${esc(txShort)}</button>` : ""}
              ${r.memo ? `<span>· ${esc(r.memo)}</span>` : ""}
            </div>
          </div>
          <span class="pill" style="color:${pillColor};flex:0 0 auto;font-size:0.66rem;">${esc(label)}</span>
        </div>
      `;
    })
    .join("");

  host.querySelectorAll("[data-copy-tx]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const h = btn.getAttribute("data-copy-tx") || "";
      const orig = btn.textContent;
      if (await copyTextSafe(h)) {
        btn.textContent = "Copied tx ✓";
        setTimeout(() => { btn.textContent = orig; }, 1400);
      }
    });
  });
}

async function fetchDirectory(query = "") {
  const listEl = $("pay-directory-list");
  if (!listEl) return;
  try {
    const resp = await fetch(
      `${_apiBase}/api/light/pay/directory?q=${encodeURIComponent(query)}&limit=15`
    );
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    _directoryCache = Array.isArray(data?.accounts) ? data.accounts : [];
    const totalEl = $("pay-network-count");
    if (totalEl) totalEl.textContent = `${Number(data?.total || _directoryCache.length)} verified accounts`;
    if (!_directoryCache.length) {
      listEl.innerHTML = `<div class="mono muted" style="font-size:0.72rem;">No matching @handles in the network yet.</div>`;
      return;
    }
    listEl.innerHTML = _directoryCache
      .filter((a) => !_wallet || a.address !== _wallet.address)
      .map(
        (a) => `
        <button type="button" class="pay-dir-pill${_selectedRecipient && _selectedRecipient.handle === a.handle ? " selected" : ""}" data-pick-handle="${esc(a.handle)}">
          <span>@${esc(a.handle)}</span>
          <span class="mono muted" style="font-size:0.64rem;">${esc(a.address.slice(0, 5))}…</span>
        </button>`
      )
      .join("") || `<span class="mono muted" style="font-size:0.7rem;">No other @handles yet — share your Receive link to invite friends.</span>`;

    listEl.querySelectorAll("[data-pick-handle]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const h = btn.getAttribute("data-pick-handle");
        if ($("pay-to-input")) $("pay-to-input").value = `@${h}`;
        verifyRecipientHandle(h);
      });
    });
  } catch (err) {
    listEl.innerHTML = `<div class="mono" style="font-size:0.72rem;color:var(--err);">Directory unavailable: ${esc(err.message)}</div>`;
  }
}

async function verifyRecipientHandle(rawHandle) {
  const mySeq = ++_lookupSeq;
  _selectedRecipient = null;
  invalidateConfirm();
  const badge = $("pay-recipient-status");
  const reviewBtn = $("pay-review-btn");
  if (reviewBtn) reviewBtn.disabled = true;

  const clean = String(rawHandle || "").trim().replace(/^@/, "").toLowerCase();
  if (!clean || clean.length < 3) {
    if (badge) badge.innerHTML = "";
    return null;
  }
  if (badge) {
    badge.innerHTML = `<div class="mono muted" style="font-size:0.72rem;margin-top:0.4rem;">Verifying @${esc(clean)} Ed25519 signature &amp; XRPL SHAMap account proof…</div>`;
  }

  try {
    const resp = await fetch(
      `${_apiBase}/api/light/pay/resolve?handle=${encodeURIComponent(clean)}`
    );
    if (mySeq !== _lookupSeq || _sendInFlight) return null;
    if (!resp.ok) throw new Error(`Directory error (${resp.status})`);
    const data = await resp.json();
    if (mySeq !== _lookupSeq || _sendInFlight) return null;
    if (!data?.ok || !data.found || !data.account) {
      throw new Error(`@${clean} is not a registered account on this P2P network`);
    }
    const acct = data.account;
    const returnedHandle = String(acct.handle || "").trim().replace(/^@/, "").toLowerCase();
    const currentInput = String($("pay-to-input")?.value || "").trim().replace(/^@/, "").toLowerCase();
    if (returnedHandle !== clean || (currentInput && currentInput !== clean)) {
      throw new Error(`SECURITY ALERT: Directory returned @${returnedHandle || "unknown"} instead of @${clean}`);
    }
    if (_wallet && acct.address === _wallet.address) {
      throw new Error("Self-payments are disabled");
    }
    const sigOk = await activeClient().payVerifyHandleClaim(acct);
    if (mySeq !== _lookupSeq || _sendInFlight) return null;
    if (!sigOk) {
      throw new Error(`SECURITY ALERT: Invalid Ed25519 signature for @${clean} — payment blocked`);
    }
    const tofu = checkAndPinTofuHandle(returnedHandle, acct.address);
    if (!tofu.ok) {
      if (badge) {
        badge.innerHTML =
          `<div class="mono" style="font-size:0.72rem;color:var(--err);margin-top:0.4rem;line-height:1.45;">` +
          `✗ SECURITY ALERT: @${esc(returnedHandle)} previously resolved to ${esc(tofu.expected)} but directory now returned ${esc(acct.address)} — payment blocked.` +
          `<div style="margin-top:0.4rem;"><button type="button" class="btn-secondary" id="pay-tofu-repin-btn" style="min-height:28px;padding:0 0.6rem;font-size:0.68rem;">Trust New Address &amp; Re-pin</button></div>` +
          `</div>`;
        $("pay-tofu-repin-btn")?.addEventListener("click", () => {
          updateTofuPin(returnedHandle, acct.address);
          verifyRecipientHandle(returnedHandle);
        });
      }
      return null;
    }
    let funded = false;
    try {
      const info = await activeClient().request({ command: "account_info", account: acct.address });
      funded = Boolean(info?.result?.account_data);
    } catch {
      funded = false;
    }
    if (mySeq !== _lookupSeq || _sendInFlight) return null;
    const latestInput = String($("pay-to-input")?.value || "").trim().replace(/^@/, "").toLowerCase();
    if (latestInput && latestInput !== clean) return null;

    _selectedRecipient = { ...acct, handle: returnedHandle, sigVerified: true, funded };
    if (badge) {
      const fundNote = funded
        ? "Funded on Mainnet"
        : "Not yet funded (first payment >= 1 XRP activates it)";
      badge.innerHTML = `<div class="mono" style="font-size:0.72rem;color:var(--ok);margin-top:0.4rem;">✓ @${esc(returnedHandle)} → ${esc(acct.address)} · Ed25519 claim + TOFU pin verified · ${esc(fundNote)}</div>`;
    }
    if (reviewBtn && !_sendInFlight) reviewBtn.disabled = false;
    document.querySelectorAll("[data-pick-handle]").forEach((b) => {
      b.classList.toggle("selected", b.getAttribute("data-pick-handle") === returnedHandle);
    });
    return _selectedRecipient;
  } catch (err) {
    if (mySeq !== _lookupSeq) return null;
    if (badge) {
      badge.innerHTML = `<div class="mono" style="font-size:0.72rem;color:var(--err);margin-top:0.4rem;">✗ ${esc(err.message)}</div>`;
    }
    return null;
  }
}

async function handleSendPayment() {
  if (_sendInFlight) return;
  if (!_unlockedSeedHex || !_wallet) {
    setStatus("pay-send-status", "Unlock your wallet first", "err");
    return;
  }
  const senderAddress = _wallet.address;
  const snap = _pendingConfirm;
  if (!snap || !snap.address || !snap.handle || !snap.amountDrops || !snap.feeDrops) {
    setStatus("pay-send-status", "Click Review Payment first to confirm recipient and amount.", "err");
    invalidateConfirm();
    return;
  }
  const { handle: recHandle, address: recAddress, amountDrops, feeDrops, memo, funded: recFunded } = snap;
  if (!recFunded && amountDrops < 1_000_000n) {
    setStatus("pay-send-status", "Unfunded XRPL accounts require at least 1 XRP to activate.", "err");
    return;
  }

  _sendInFlight = true;
  invalidateConfirm();
  const btn = $("pay-send-btn");
  const reviewBtn = $("pay-review-btn");
  if (btn) btn.disabled = true;
  if (reviewBtn) reviewBtn.disabled = true;
  touchAutoLock();

  try {
    setProgressStep(1);
    setStatus("pay-send-status", "1/4 Verifying sender Sequence & balance via SHAMap proof…");
    const acctState = await refreshMyAccountState();
    if (!acctState || !acctState.funded) {
      throw new Error("Your wallet is not funded on XRPL Mainnet yet");
    }
    const reserveDrops = 1_000_000n + BigInt(Math.max(0, acctState.ownerCount || 0)) * 200_000n;
    if (acctState.balanceDrops < amountDrops + feeDrops + reserveDrops) {
      throw new Error(
        `Insufficient spendable XRP (balance ${formatDrops(acctState.balanceDrops)} XRP; ${formatDrops(reserveDrops)} XRP reserve required)`
      );
    }
    const ledgerRes = await activeClient().request({ command: "ledger", ledger_index: "validated" });
    const currentSeq = Number(ledgerRes?.result?.ledger_index || acctState.ledgerIndex || 0);
    if (!Number.isInteger(currentSeq) || currentSeq <= 0) {
      throw new Error("Waiting for fresh quorum-validated ledger header");
    }
    const lastLedgerSeq = currentSeq + 20;

    if (!_unlockedSeedHex || !_wallet || _wallet.address !== senderAddress) {
      throw new Error("Wallet was locked or changed during payment preparation — please retry");
    }
    setProgressStep(2);
    setStatus(
      "pay-send-status",
      `2/4 Signing locked pure-XRP Payment in WASM (fee ${feeDrops.toString()} drops)…`
    );
    const signed = await activeClient().payBuildAndSignXrpPayment({
      seedHex: _unlockedSeedHex,
      destination: recAddress,
      amountDrops: amountDrops.toString(),
      sequence: acctState.sequence,
      feeDrops: feeDrops.toString(),
      lastLedgerSeq,
      memo: memo || null,
    });

    setProgressStep(3);
    setStatus("pay-send-status", "3/4 Broadcasting across all connected Challenger relays…");
    let submitErr = null;
    try {
      await activeClient().request({ command: "submit", tx_blob: signed.tx_blob });
    } catch (err) {
      submitErr = err?.message || String(err);
    }

    setProgressStep(4);
    setStatus(
      "pay-send-status",
      submitErr
        ? `4/4 Broadcast uncertain (${submitErr}) — verifying SHAMap inclusion & Sequence finality (tx ${signed.tx_hash.slice(0, 12)}…)…`
        : `4/4 Waiting for quorum-verified SHAMap inclusion (tx ${signed.tx_hash.slice(0, 12)}…)…`
    );

    let confirmed = null;
    const pollDeadline = Date.now() + 120_000;
    while (true) {
      await new Promise((r) => setTimeout(r, 2000));
      try {
        const txRes = await activeClient().request({ command: "tx", transaction: signed.tx_hash });
        if (txRes?.result?.validated === true && txRes?.result?.verified === true) {
          confirmed = txRes.result;
          break;
        }
      } catch {
        // Not yet included or transient proof miss
      }
      const tip = await activeClient().request({ command: "ledger", ledger_index: "validated" }).catch(() => null);
      const tipSeq = Number(tip?.result?.ledger_index || 0);
      const timedOut = Date.now() >= pollDeadline;
      if (tipSeq > lastLedgerSeq || timedOut) {
        const scanEnd = tipSeq > 0 ? Math.min(lastLedgerSeq, tipSeq) : lastLedgerSeq;
        for (let seq = currentSeq; seq <= scanEnd && !confirmed; seq += 5) {
          const batch = [];
          for (let s = seq; s < seq + 5 && s <= scanEnd; s++) {
            batch.push(
              activeClient().request({
                command: "tx",
                transaction: signed.tx_hash,
                ledger_index: s,
              })
            );
          }
          const settled = await Promise.allSettled(batch);
          for (const item of settled) {
            if (
              item.status === "fulfilled" &&
              item.value?.result?.validated === true &&
              item.value?.result?.verified === true
            ) {
              confirmed = item.value.result;
              break;
            }
          }
        }
        if (confirmed) break;

        const checkAcct = await activeClient()
          .request({ command: "account_info", account: senderAddress })
          .catch(() => null);
        const acctProofVerified =
          checkAcct?.result?.challenger_proof?.verified === true ||
          checkAcct?.result?.verified === true;
        const postSeq = Number(checkAcct?.result?.account_data?.Sequence || 0);
        const postLgr = Number(checkAcct?.result?.ledger_index || 0);
        if (
          acctProofVerified &&
          postLgr > lastLedgerSeq &&
          postSeq > 0 &&
          postSeq <= acctState.sequence
        ) {
          saveReceipt({
            toHandle: recHandle,
            amountDrops: amountDrops.toString(),
            txHash: signed.tx_hash,
            memo,
            status: "expired",
            ts: Date.now(),
          });
          const submitNote = submitErr ? `; submit error: ${submitErr}` : "";
          throw new Error(
            `Payment expired before ledger #${lastLedgerSeq} (verified Sequence ${postSeq} unchanged — safe to retry${submitNote})`
          );
        }
        saveReceipt({
          toHandle: recHandle,
          amountDrops: amountDrops.toString(),
          txHash: signed.tx_hash,
          memo,
          status: "unknown",
          ts: Date.now(),
        });
        const submitNote = submitErr ? ` (submit error: ${submitErr})` : "";
        throw new Error(
          postSeq > acctState.sequence
            ? `OutcomeUnknown: Sequence ${acctState.sequence} was consumed (do NOT retry; refresh balance to confirm)${submitNote}`
            : timedOut && tipSeq <= lastLedgerSeq
              ? `OutcomeUnknown: Finality polling timed out after 120s (tip #${tipSeq || "?"} vs LastLedgerSequence #${lastLedgerSeq}); check balance before retrying${submitNote}`
              : `OutcomeUnknown: Ledger passed #${lastLedgerSeq} without a confirmed tx proof; check balance before retrying${submitNote}`
        );
      }
    }

    const txResult = confirmed?.meta?.TransactionResult || confirmed?.challenger_proof?.tx_result || "UNKNOWN";
    const ok = txResult === "tesSUCCESS";
    saveReceipt({
      toHandle: recHandle,
      amountDrops: amountDrops.toString(),
      txHash: signed.tx_hash,
      ledgerIndex: confirmed.ledger_index,
      memo,
      status: ok ? "verified" : txResult,
      ts: Date.now(),
    });
    _pushFeed(
      `PAY @${recHandle} ${formatDrops(amountDrops)} XRP -> ${txResult} in #${confirmed.ledger_index}`
    );
    if (ok) {
      setProgressStep(5);
      setStatus(
        "pay-send-status",
        `✓ Paid @${recHandle} ${formatDrops(amountDrops)} XRP · Cryptographically verified in ledger #${Number(confirmed.ledger_index).toLocaleString()}`,
        "ok"
      );
      if ($("pay-amount-input")) $("pay-amount-input").value = "";
      if ($("pay-memo-input")) $("pay-memo-input").value = "";
    } else {
      setProgressStep(0);
      setStatus("pay-send-status", `Ledger result: ${txResult} (0 XRP delivered)`, "err");
    }
    _pendingAccountRefresh = true;
    await refreshMyAccountState();
  } catch (err) {
    setProgressStep(0);
    setStatus("pay-send-status", err.message || String(err), "err");
  } finally {
    _sendInFlight = false;
    if (btn) btn.disabled = false;
    if (reviewBtn) reviewBtn.disabled = !_selectedRecipient;
    if (_onSendComplete) {
      try {
        _onSendComplete();
      } catch {}
    }
  }
}

export function initChallengerPay({ client, getClient, apiBase, pushFeed, onSwitchToPay, onSendComplete }) {
  _client = client || null;
  _getClient = typeof getClient === "function" ? getClient : null;
  _apiBase = apiBase || "";
  _pushFeed = pushFeed || (() => {});
  _onSendComplete = typeof onSendComplete === "function" ? onSendComplete : null;
  _myHandle = localStorage.getItem(HANDLE_KEY) || null;

  renderPayHeader();
  renderReceipts();

  // Setup mode segmented toggle (New Wallet | Import Seed)
  document.querySelectorAll("[data-pay-setup-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const mode = btn.dataset.paySetupMode;
      document.querySelectorAll("[data-pay-setup-mode]").forEach((b) => {
        b.classList.toggle("active", b.dataset.paySetupMode === mode);
      });
      $("pay-setup-create-pane")?.classList.toggle("hidden", mode !== "create");
      $("pay-setup-import-pane")?.classList.toggle("hidden", mode !== "import");
      setStatus("pay-setup-status", "");
    });
  });

  // 3-panel Action Dock (Send | Receive | Activity)
  document.querySelectorAll("[data-pay-panel]").forEach((btn) => {
    btn.addEventListener("click", () => {
      touchAutoLock();
      switchPayPanel(btn.dataset.payPanel);
    });
  });

  // Receive mode segmented toggle (@handle Link | Raw r-Address)
  document.querySelectorAll("[data-pay-recv-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const mode = btn.dataset.payRecvMode;
      document.querySelectorAll("[data-pay-recv-mode]").forEach((b) => {
        b.classList.toggle("active", b.dataset.payRecvMode === mode);
      });
      $("pay-recv-link-pane")?.classList.toggle("hidden", mode !== "link");
      $("pay-recv-addr-pane")?.classList.toggle("hidden", mode !== "address");
    });
  });

  // Quick Amount Pills (1, 5, 10, 25, MAX)
  document.querySelectorAll("[data-pay-amt]").forEach((chip) => {
    chip.addEventListener("click", async () => {
      touchAutoLock();
      const val = chip.dataset.payAmt;
      const inp = $("pay-amount-input");
      if (!inp) return;
      if (val === "MAX") {
        const st = _lastAcctState || (await refreshMyAccountState());
        const reserveDrops = 1_000_000n + BigInt(Math.max(0, st?.ownerCount || 0)) * 200_000n;
        if (!st || !st.funded || st.balanceDrops <= reserveDrops + 50n) {
          setStatus("pay-send-status", `No spendable XRP above your ${formatDrops(reserveDrops)} XRP reserve.`, "warn");
          return;
        }
        const fee = await resolveVerifiedFeeDrops();
        const maxDrops = st.balanceDrops - reserveDrops - fee;
        inp.value = formatDropsPlain(maxDrops > 0n ? maxDrops : 0n);
      } else {
        inp.value = val;
      }
      invalidateConfirm();
    });
  });

  // Click @handle pill to copy
  $("pay-my-handle-badge")?.addEventListener("click", async () => {
    if (!_myHandle) return;
    const badge = $("pay-my-handle-badge");
    const orig = badge.textContent;
    if (await copyTextSafe(`@${_myHandle}`)) {
      badge.textContent = "Copied ✓";
      setTimeout(() => { badge.textContent = orig; }, 1400);
    }
  });

  // Create new non-custodial wallet
  const doCreate = async () => {
    const tosBox = $("pay-tos-accept");
    if (tosBox && !tosBox.checked) {
      setStatus("pay-setup-status", "Please accept the Challenger Pay Terms of Use & key-backup responsibility first.", "err");
      return;
    }
    const pin = $("pay-setup-pin")?.value || "";
    try {
      setStatus("pay-setup-status", "Generating Ed25519 keypair locally in WASM…");
      const generated = await activeClient().payGenerateWallet();
      await saveEncryptedVault(generated.seed_hex, generated.address, generated.pub_key_hex, pin, { backedUp: false });
      try { localStorage.setItem(PAY_TOS_KEY, JSON.stringify({ v: 1, acceptedAt: Date.now() })); } catch {}
      _unlockedSeedHex = generated.seed_hex;
      _wallet = { address: generated.address, pub_key_hex: generated.pub_key_hex };
      if ($("pay-setup-pin")) $("pay-setup-pin").value = "";
      setStatus("pay-setup-status", "");
      renderPayHeader();
      // Open mandatory seed backup confirmation immediately for brand-new wallets
      const drawer = $("pay-backup-drawer");
      const box = $("pay-backup-box");
      const confirmBtn = $("pay-backup-confirm-btn");
      if (drawer && box) {
        box.textContent = _unlockedSeedHex;
        drawer.classList.remove("hidden");
        confirmBtn?.classList.remove("hidden");
        if (_seedHideTimer) clearTimeout(_seedHideTimer);
      }
      refreshMyAccountState();
      fetchDirectory();
    } catch (err) {
      setStatus("pay-setup-status", err.message || String(err), "err");
    }
  };
  $("pay-create-btn")?.addEventListener("click", doCreate);
  $("pay-setup-pin")?.addEventListener("keydown", (e) => { if (e.key === "Enter") doCreate(); });

  // Import existing 64-hex Ed25519 seed
  $("pay-import-btn")?.addEventListener("click", async () => {
    const tosBox = $("pay-tos-accept");
    if (tosBox && !tosBox.checked) {
      setStatus("pay-setup-status", "Please accept the Challenger Pay Terms of Use & key-backup responsibility first.", "err");
      return;
    }
    const seedHex = ($("pay-import-seed")?.value || "").trim();
    const pin = $("pay-import-pin")?.value || $("pay-setup-pin")?.value || "";
    try {
      setStatus("pay-setup-status", "Deriving Ed25519 keypair locally in WASM…");
      const derived = await activeClient().payWalletFromSeed(seedHex);
      await saveEncryptedVault(seedHex, derived.address, derived.pub_key_hex, pin);
      try { localStorage.setItem(PAY_TOS_KEY, JSON.stringify({ v: 1, acceptedAt: Date.now() })); } catch {}
      _unlockedSeedHex = seedHex;
      _wallet = derived;
      if ($("pay-import-seed")) $("pay-import-seed").value = "";
      if ($("pay-import-pin")) $("pay-import-pin").value = "";
      setStatus("pay-setup-status", "");
      renderPayHeader();
      Promise.allSettled([syncMyHandleFromServer(), refreshMyAccountState(), fetchDirectory()]);
    } catch (err) {
      setStatus("pay-setup-status", err.message || String(err), "err");
    }
  });

  // Unlock existing vault (supports Enter key via form submit)
  $("pay-unlock-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const pin = $("pay-unlock-pin")?.value || "";
    try {
      await unlockVault(pin);
      if ($("pay-unlock-pin")) $("pay-unlock-pin").value = "";
      setStatus("pay-unlock-status", "");
      renderPayHeader();
      Promise.allSettled([syncMyHandleFromServer(), refreshMyAccountState(), fetchDirectory()]);
    } catch (err) {
      setStatus("pay-unlock-status", err.message || String(err), "err");
    }
  });

  // 2-tap Reset Vault on locked screen
  $("pay-reset-vault-btn")?.addEventListener("click", () => {
    const btn = $("pay-reset-vault-btn");
    if (!_resetConfirmUntil || Date.now() > _resetConfirmUntil) {
      _resetConfirmUntil = Date.now() + 4500;
      if (btn) btn.textContent = "Confirm Wipe?";
      setStatus("pay-unlock-status", "Tap Confirm Wipe again within 4s to remove local encrypted vault.", "warn");
      setTimeout(() => {
        if (_resetConfirmUntil && Date.now() >= _resetConfirmUntil) {
          _resetConfirmUntil = 0;
          if (btn) btn.textContent = "Reset Vault";
        }
      }, 4600);
      return;
    }
    _resetConfirmUntil = 0;
    localStorage.removeItem(VAULT_KEY);
    localStorage.removeItem(HANDLE_KEY);
    _myHandle = null;
    if (btn) btn.textContent = "Reset Vault";
    setStatus("pay-unlock-status", "");
    lockWallet();
  });

  // Lock wallet
  $("pay-lock-btn")?.addEventListener("click", lockWallet);

  // Backup seed drawer toggle (auto-hides after 30s)
  $("pay-backup-btn")?.addEventListener("click", () => {
    const drawer = $("pay-backup-drawer");
    const box = $("pay-backup-box");
    if (!drawer || !box || !_unlockedSeedHex) return;
    touchAutoLock();
    const opening = drawer.classList.contains("hidden");
    if (!opening) {
      drawer.classList.add("hidden");
      box.textContent = "";
      if (_seedHideTimer) clearTimeout(_seedHideTimer);
    } else {
      box.textContent = _unlockedSeedHex;
      drawer.classList.remove("hidden");
      if (_seedHideTimer) clearTimeout(_seedHideTimer);
      _seedHideTimer = setTimeout(() => {
        drawer.classList.add("hidden");
        box.textContent = "";
      }, 30000);
    }
  });

  $("pay-backup-confirm-btn")?.addEventListener("click", () => {
    markVaultBackedUp();
    $("pay-backup-confirm-btn")?.classList.add("hidden");
    $("pay-backup-drawer")?.classList.add("hidden");
    if ($("pay-backup-box")) $("pay-backup-box").textContent = "";
    if (_seedHideTimer) clearTimeout(_seedHideTimer);
  });

  $("pay-copy-seed-btn")?.addEventListener("click", async () => {
    if (!_unlockedSeedHex) return;
    const btn = $("pay-copy-seed-btn");
    const orig = btn.textContent;
    if (await copyTextSafe(_unlockedSeedHex)) {
      btn.textContent = "Copied ✓";
      setTimeout(() => { btn.textContent = orig; }, 1600);
    }
  });

  // Claim @handle (signed in WASM, supports Enter key via form submit)
  $("pay-claim-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const raw = ($("pay-handle-input")?.value || "").trim();
    try {
      setStatus("pay-claim-status", "Signing @handle claim with your Ed25519 key in WASM…");
      const claim = await activeClient().paySignHandleClaim(_unlockedSeedHex, raw);
      const resp = await fetch(`${_apiBase}/api/light/pay/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(claim),
      });
      const data = await resp.json();
      if (!resp.ok || !data?.ok) {
        throw new Error(data?.error || `Registration failed (HTTP ${resp.status})`);
      }
      _myHandle = data.account.handle;
      localStorage.setItem(HANDLE_KEY, _myHandle);
      setStatus("pay-claim-status", `✓ Registered @${_myHandle}`, "ok");
      renderPayHeader();
      fetchDirectory();
    } catch (err) {
      setStatus("pay-claim-status", err.message || String(err), "err");
    }
  });

  // Two-step Review Payment -> Inline Confirmation Sheet (freezes snapshot for H1/M1)
  $("pay-amount-input")?.addEventListener("input", invalidateConfirm);
  $("pay-memo-input")?.addEventListener("input", invalidateConfirm);

  $("pay-review-btn")?.addEventListener("click", async () => {
    if (_sendInFlight) return;
    touchAutoLock();
    setStatus("pay-send-status", "");
    const toVal = $("pay-to-input")?.value || "";
    const rec = _selectedRecipient || (await verifyRecipientHandle(toVal));
    if (!rec || !rec.sigVerified) {
      setStatus("pay-send-status", "Select a verified @handle recipient first.", "err");
      return;
    }
    let amountDrops;
    try {
      amountDrops = parseXrpToDrops($("pay-amount-input")?.value || "");
    } catch (err) {
      setStatus("pay-send-status", err.message, "err");
      return;
    }
    const memo = ($("pay-memo-input")?.value || "").trim();
    const feeDrops = await resolveVerifiedFeeDrops();
    _pendingConfirm = {
      handle: rec.handle,
      address: rec.address,
      amountDrops,
      feeDrops,
      memo,
      funded: rec.funded,
    };
    if ($("pay-cf-to")) $("pay-cf-to").textContent = `@${rec.handle}`;
    if ($("pay-cf-addr")) $("pay-cf-addr").textContent = `${rec.address.slice(0, 10)}…${rec.address.slice(-6)}`;
    if ($("pay-cf-amt")) $("pay-cf-amt").textContent = `${formatDrops(amountDrops)} XRP`;
    if ($("pay-cf-fee")) $("pay-cf-fee").textContent = `${formatDrops(feeDrops)} XRP (${feeDrops.toString()} drops)`;
    $("pay-confirm-box")?.classList.remove("hidden");
  });

  $("pay-cancel-confirm-btn")?.addEventListener("click", () => {
    invalidateConfirm();
  });

  // Receive Copy & Share buttons
  $("pay-copy-link-btn")?.addEventListener("click", async () => {
    const txt = $("pay-share-link")?.textContent || "";
    if (!txt.startsWith("http")) {
      setStatus("pay-recv-status", "Claim your @handle first to generate a shareable link.", "warn");
      return;
    }
    const btn = $("pay-copy-link-btn");
    const orig = btn.textContent;
    if (await copyTextSafe(txt)) {
      btn.textContent = "Copied Link ✓";
      setTimeout(() => { btn.textContent = orig; }, 1600);
    }
  });

  $("pay-share-link-btn")?.addEventListener("click", async () => {
    const txt = $("pay-share-link")?.textContent || "";
    if (!txt.startsWith("http")) return;
    if (navigator.share) {
      try {
        await navigator.share({ title: `Pay @${_myHandle} on Challenger`, text: `Send me verified XRP on Challenger Light:`, url: txt });
        return;
      } catch {}
    }
    if (await copyTextSafe(txt)) {
      setStatus("pay-recv-status", "Payment link copied to clipboard ✓", "ok");
    }
  });

  $("pay-copy-addr-btn")?.addEventListener("click", async () => {
    if (!_wallet?.address) return;
    const btn = $("pay-copy-addr-btn");
    const orig = btn.textContent;
    if (await copyTextSafe(_wallet.address)) {
      btn.textContent = "Copied r-Address ✓";
      setTimeout(() => { btn.textContent = orig; }, 1600);
    }
  });

  // Recipient handle lookup + directory live search
  $("pay-to-input")?.addEventListener("input", (e) => {
    touchAutoLock();
    const val = e.target.value || "";
    invalidateConfirm();
    clearTimeout(_dirTimer);
    _dirTimer = setTimeout(() => {
      fetchDirectory(val);
      if (val.trim().replace(/^@/, "").length >= 3) {
        verifyRecipientHandle(val);
      } else {
        _selectedRecipient = null;
        if ($("pay-recipient-status")) $("pay-recipient-status").innerHTML = "";
        if ($("pay-review-btn")) $("pay-review-btn").disabled = true;
      }
    }, 250);
  });

  $("pay-send-btn")?.addEventListener("click", handleSendPayment);
  $("pay-refresh-btn")?.addEventListener("click", () => {
    touchAutoLock();
    refreshMyAccountState();
    fetchDirectory($("pay-to-input")?.value || "");
  });
  let _shareTimer = null;
  const debouncedShareLink = () => {
    clearTimeout(_shareTimer);
    _shareTimer = setTimeout(updateShareLink, 150);
  };
  $("pay-req-amount")?.addEventListener("input", debouncedShareLink);
  $("pay-req-memo")?.addEventListener("input", debouncedShareLink);

  // Handle deep-link ?pay=@handle&amount=...&memo=...
  const params = new URLSearchParams(location.search);
  const payParam = params.get("pay");
  if (payParam) {
    if ($("pay-to-input")) $("pay-to-input").value = payParam;
    if (params.get("amount") && $("pay-amount-input")) {
      $("pay-amount-input").value = params.get("amount");
    }
    if (params.get("memo") && $("pay-memo-input")) {
      $("pay-memo-input").value = params.get("memo");
    }
    if (typeof onSwitchToPay === "function") onSwitchToPay();
  }

  return {
    setClient(nextClient) {
      _client = nextClient || null;
      if (!_pendingAccountRefresh || !_client || !_wallet) return;
      const targetClient = _client;
      const trigger = () => {
        if (!_pendingAccountRefresh || _refreshInFlight || activeClient() !== targetClient) return;
        refreshMyAccountState();
      };
      if (typeof targetClient.on === "function") {
        targetClient.on("header", ({ res }) => {
          if (res?.quorum_validated) trigger();
        });
        targetClient.on("validation", ({ res }) => {
          if (res?.quorum_met) trigger();
        });
      }
      if (targetClient.headers?.size > 0) {
        trigger();
      }
    },
    isSendInFlight() {
      return _sendInFlight;
    },
    onTabOpened() {
      renderPayHeader();
      if (_unlockedSeedHex) {
        refreshMyAccountState();
        fetchDirectory($("pay-to-input")?.value || "");
        const preset = $("pay-to-input")?.value;
        if (preset && preset.trim().replace(/^@/, "").length >= 3 && !_selectedRecipient) {
          verifyRecipientHandle(preset);
        }
      }
    },
  };
}
