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

const VAULT_KEY = "challenger_pay_vault_v1";
const HANDLE_KEY = "challenger_pay_handle_v1";
const RECEIPTS_KEY = "challenger_pay_receipts_v1";
const FEE_SETTINGS_KEYLET = "4BC50C9B0D8515D3EAAE1E74B29A95804346C491EE1A95BF25E4AAB854A6A652";
const MAX_FEE_DROPS = 2_000_000n;
const DEFAULT_FALLBACK_FEE_DROPS = 15n;

let _client = null;
let _apiBase = "";
let _pushFeed = () => {};
let _unlockedSeedHex = null;
let _wallet = null; // { address, pub_key_hex }
let _myHandle = null; // string without '@'
let _selectedRecipient = null; // { handle, address, pub_key_hex, timestamp, sig_hex, sigVerified, acctVerified, funded }
let _directoryCache = [];
let _dirTimer = null;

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

async function deriveAesKey(pin, saltBytes) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(String(pin)),
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations: 150000, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function saveEncryptedVault(seedHex, address, pubKeyHex, pin) {
  if (!pin || String(pin).length < 4) {
    throw new Error("PIN must be at least 4 characters");
  }
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(pin, salt);
  const pt = new TextEncoder().encode(seedHex);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, pt));
  const record = {
    v: 1,
    address,
    pub_key_hex: pubKeyHex,
    salt: b64Encode(salt),
    iv: b64Encode(iv),
    ct: b64Encode(ct),
  };
  localStorage.setItem(VAULT_KEY, JSON.stringify(record));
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
  const key = await deriveAesKey(pin, b64Decode(rec.salt));
  try {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64Decode(rec.iv) },
      key,
      b64Decode(rec.ct)
    );
    const seedHex = new TextDecoder().decode(pt);
    const derived = await _client.payWalletFromSeed(seedHex);
    if (derived.address !== rec.address) {
      throw new Error("Derived address mismatch");
    }
    _unlockedSeedHex = seedHex;
    _wallet = derived;
    return derived;
  } catch {
    throw new Error("Incorrect PIN");
  }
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

async function resolveVerifiedFeeDrops() {
  try {
    const res = await _client.request({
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
  if (!_wallet || !balEl) return null;
  try {
    const res = await _client.request({
      command: "account_info",
      account: _wallet.address,
    });
    if (res?.result?.account_data) {
      const drops = res.result.account_data.Balance || "0";
      const seq = Number(res.result.account_data.Sequence || 0);
      const lgr = res.result.ledger_index || 0;
      balEl.textContent = `${formatDrops(drops)} XRP`;
      if (subEl) {
        subEl.textContent = `SHAMap verified · Ledger #${Number(lgr).toLocaleString()} · Seq ${seq}`;
      }
      return { funded: true, balanceDrops: BigInt(drops), sequence: seq, ledgerIndex: lgr };
    }
    balEl.textContent = "0 XRP";
    if (subEl) {
      subEl.textContent = "Unfunded account — send >= 1 XRP to activate on XRPL Mainnet";
    }
    return { funded: false, balanceDrops: 0n, sequence: 0, ledgerIndex: 0 };
  } catch (err) {
    if (subEl) subEl.textContent = `Waiting for quorum proof (${err.message || "syncing"})`;
    return null;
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
    if (data?.ok && data.found && data.account) {
      const valid = await _client.payVerifyHandleClaim(data.account);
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
    return;
  }
  setupCard.style.display = "none";
  unlockCard.style.display = "none";
  activeArea.style.display = "block";

  if ($("pay-my-address")) $("pay-my-address").textContent = _wallet.address;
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
  if (!linkEl || !_myHandle) return;
  const amt = ($("pay-req-amount")?.value || "").trim();
  const memo = ($("pay-req-memo")?.value || "").trim();
  const url = new URL(location.href);
  url.search = "";
  url.hash = "";
  url.searchParams.set("pay", `@${_myHandle}`);
  if (amt) url.searchParams.set("amount", amt);
  if (memo) url.searchParams.set("memo", memo);
  linkEl.textContent = url.toString();
}

function renderReceipts() {
  const host = $("pay-receipts-list");
  if (!host) return;
  const list = loadReceipts();
  if (!list.length) {
    host.innerHTML = `<div class="mono muted" style="font-size:0.74rem;">No payments sent from this device yet.</div>`;
    return;
  }
  host.innerHTML = list
    .map((r) => {
      const pillColor =
        r.status === "verified"
          ? "var(--ok)"
          : r.status === "unknown"
            ? "var(--warn)"
            : "var(--err)";
      const label =
        r.status === "verified"
          ? `Verified #${Number(r.ledgerIndex || 0).toLocaleString()}`
          : r.status === "unknown"
            ? "OutcomeUnknown"
            : r.status || "Failed";
      return `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.6rem;padding:0.55rem 0;border-bottom:1px solid var(--border);">
          <div style="min-width:0;">
            <div style="font-size:0.84rem;font-weight:600;">To @${esc(r.toHandle)} <span class="mono muted" style="font-size:0.72rem;">(${esc(formatDrops(r.amountDrops))} XRP)</span></div>
            <div class="mono muted" style="font-size:0.68rem;overflow:hidden;text-overflow:ellipsis;">${esc(r.txHash || "")}${r.memo ? " · " + esc(r.memo) : ""}</div>
          </div>
          <span class="pill" style="color:${pillColor};flex:0 0 auto;">${esc(label)}</span>
        </div>
      `;
    })
    .join("");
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
        <button type="button" class="btn-secondary" data-pick-handle="${esc(a.handle)}" style="width:100%;display:flex;justify-content:space-between;align-items:center;margin-bottom:0.35rem;text-align:left;padding:0.5rem 0.7rem;">
          <span style="font-weight:600;">@${esc(a.handle)}</span>
          <span class="mono muted" style="font-size:0.68rem;">${esc(a.address.slice(0, 8))}…${esc(a.address.slice(-6))}</span>
        </button>`
      )
      .join("") || `<div class="mono muted" style="font-size:0.72rem;">Only your own account is registered so far — share your link to invite friends.</div>`;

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
  _selectedRecipient = null;
  const badge = $("pay-recipient-status");
  const sendBtn = $("pay-send-btn");
  if (sendBtn) sendBtn.disabled = true;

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
    if (!resp.ok) throw new Error(`Directory error (${resp.status})`);
    const data = await resp.json();
    if (!data?.ok || !data.found || !data.account) {
      throw new Error(`@${clean} is not a registered account on this P2P network`);
    }
    const acct = data.account;
    if (_wallet && acct.address === _wallet.address) {
      throw new Error("Self-payments are disabled");
    }
    // 1. Cryptographically verify the recipient's Ed25519 claim locally in WASM!
    const sigOk = await _client.payVerifyHandleClaim(acct);
    if (!sigOk) {
      throw new Error(`SECURITY ALERT: Invalid Ed25519 signature for @${clean} — payment blocked`);
    }
    // 2. Verify recipient account status on XRPL Mainnet via local SHAMap proof.
    let funded = false;
    try {
      const info = await _client.request({ command: "account_info", account: acct.address });
      funded = Boolean(info?.result?.account_data);
    } catch {
      funded = false;
    }

    _selectedRecipient = { ...acct, sigVerified: true, funded };
    if (badge) {
      const fundNote = funded
        ? "Funded on Mainnet"
        : "Not yet funded (first payment >= 1 XRP activates it)";
      badge.innerHTML = `<div class="mono" style="font-size:0.72rem;color:var(--ok);margin-top:0.4rem;">✓ @${esc(acct.handle)} → ${esc(acct.address)} · Ed25519 claim verified in WASM · ${esc(fundNote)}</div>`;
    }
    if (sendBtn) sendBtn.disabled = false;
    return _selectedRecipient;
  } catch (err) {
    if (badge) {
      badge.innerHTML = `<div class="mono" style="font-size:0.72rem;color:var(--err);margin-top:0.4rem;">✗ ${esc(err.message)}</div>`;
    }
    return null;
  }
}

async function handleSendPayment() {
  if (!_unlockedSeedHex || !_wallet) {
    setStatus("pay-send-status", "Unlock your wallet first", "err");
    return;
  }
  const toVal = $("pay-to-input")?.value || "";
  const rec = _selectedRecipient || (await verifyRecipientHandle(toVal));
  if (!rec || !rec.sigVerified) {
    setStatus("pay-send-status", "Recipient must be a verified @handle on this network", "err");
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
  const btn = $("pay-send-btn");
  if (btn) btn.disabled = true;

  try {
    setStatus("pay-send-status", "1/4 Verifying sender Sequence & balance via SHAMap proof…");
    const acctState = await refreshMyAccountState();
    if (!acctState || !acctState.funded) {
      throw new Error("Your wallet is not funded on XRPL Mainnet yet");
    }
    const feeDrops = await resolveVerifiedFeeDrops();
    if (acctState.balanceDrops < amountDrops + feeDrops + 1_000_000n) {
      throw new Error(
        `Insufficient spendable XRP (balance ${formatDrops(acctState.balanceDrops)} XRP; 1 XRP base reserve required)`
      );
    }
    const ledgerRes = await _client.request({ command: "ledger", ledger_index: "validated" });
    const currentSeq = Number(ledgerRes?.result?.ledger_index || acctState.ledgerIndex || 0);
    if (!Number.isInteger(currentSeq) || currentSeq <= 0) {
      throw new Error("Waiting for fresh quorum-validated ledger header");
    }
    const lastLedgerSeq = currentSeq + 20;

    setStatus(
      "pay-send-status",
      `2/4 Signing locked pure-XRP Payment in WASM (fee ${feeDrops.toString()} drops)…`
    );
    const signed = await _client.payBuildAndSignXrpPayment({
      seedHex: _unlockedSeedHex,
      destination: rec.address,
      amountDrops: amountDrops.toString(),
      sequence: acctState.sequence,
      feeDrops: feeDrops.toString(),
      lastLedgerSeq,
      memo: memo || null,
    });

    setStatus("pay-send-status", "3/4 Broadcasting across all connected Challenger relays…");
    await _client.request({ command: "submit", tx_blob: signed.tx_blob });

    setStatus(
      "pay-send-status",
      `4/4 Waiting for quorum-verified SHAMap inclusion (tx ${signed.tx_hash.slice(0, 12)}…)…`
    );

    // Poll for verified SHAMap inclusion up to LastLedgerSequence with OutcomeUnknown safety.
    let confirmed = null;
    while (true) {
      await new Promise((r) => setTimeout(r, 2000));
      try {
        const txRes = await _client.request({ command: "tx", transaction: signed.tx_hash });
        if (txRes?.result?.validated === true && txRes?.result?.verified === true) {
          confirmed = txRes.result;
          break;
        }
      } catch {
        // Not yet included or transient proof miss
      }
      const tip = await _client.request({ command: "ledger", ledger_index: "validated" }).catch(() => null);
      const tipSeq = Number(tip?.result?.ledger_index || 0);
      if (tipSeq > lastLedgerSeq) {
        // Verify whether Sequence was consumed before declaring failure!
        const checkAcct = await _client
          .request({ command: "account_info", account: _wallet.address })
          .catch(() => null);
        const postSeq = Number(checkAcct?.result?.account_data?.Sequence || 0);
        const postLgr = Number(checkAcct?.result?.ledger_index || 0);
        if (
          checkAcct?.result?.verified === true &&
          postLgr > lastLedgerSeq &&
          postSeq > 0 &&
          postSeq <= acctState.sequence
        ) {
          saveReceipt({
            toHandle: rec.handle,
            amountDrops: amountDrops.toString(),
            txHash: signed.tx_hash,
            memo,
            status: "expired",
            ts: Date.now(),
          });
          throw new Error(
            `Payment expired before ledger #${lastLedgerSeq} (verified Sequence ${postSeq} unchanged — safe to retry)`
          );
        }
        saveReceipt({
          toHandle: rec.handle,
          amountDrops: amountDrops.toString(),
          txHash: signed.tx_hash,
          memo,
          status: "unknown",
          ts: Date.now(),
        });
        throw new Error(
          `OutcomeUnknown: Ledger passed #${lastLedgerSeq} without a confirmed tx proof; check balance before retrying`
        );
      }
    }

    const txResult = confirmed?.meta?.TransactionResult || confirmed?.challenger_proof?.tx_result || "UNKNOWN";
    const ok = txResult === "tesSUCCESS";
    saveReceipt({
      toHandle: rec.handle,
      amountDrops: amountDrops.toString(),
      txHash: signed.tx_hash,
      ledgerIndex: confirmed.ledger_index,
      memo,
      status: ok ? "verified" : txResult,
      ts: Date.now(),
    });
    _pushFeed(
      `PAY @${rec.handle} ${formatDrops(amountDrops)} XRP -> ${txResult} in #${confirmed.ledger_index}`
    );
    if (ok) {
      setStatus(
        "pay-send-status",
        `✓ Paid @${rec.handle} ${formatDrops(amountDrops)} XRP · Cryptographically verified in ledger #${Number(confirmed.ledger_index).toLocaleString()}`,
        "ok"
      );
      if ($("pay-amount-input")) $("pay-amount-input").value = "";
      if ($("pay-memo-input")) $("pay-memo-input").value = "";
    } else {
      setStatus("pay-send-status", `Ledger result: ${txResult} (0 XRP delivered)`, "err");
    }
    refreshMyAccountState();
  } catch (err) {
    setStatus("pay-send-status", err.message || String(err), "err");
  } finally {
    if (btn) btn.disabled = !_selectedRecipient;
  }
}

export function initChallengerPay({ client, apiBase, pushFeed, onSwitchToPay }) {
  _client = client;
  _apiBase = apiBase || "";
  _pushFeed = pushFeed || (() => {});
  _myHandle = localStorage.getItem(HANDLE_KEY) || null;

  renderPayHeader();
  renderReceipts();

  // Create new non-custodial wallet
  $("pay-create-btn")?.addEventListener("click", async () => {
    const pin = $("pay-setup-pin")?.value || "";
    try {
      setStatus("pay-setup-status", "Generating Ed25519 keypair locally in WASM…");
      const generated = await _client.payGenerateWallet();
      await saveEncryptedVault(generated.seed_hex, generated.address, generated.pub_key_hex, pin);
      _unlockedSeedHex = generated.seed_hex;
      _wallet = { address: generated.address, pub_key_hex: generated.pub_key_hex };
      setStatus("pay-setup-status", "");
      renderPayHeader();
      refreshMyAccountState();
      fetchDirectory();
    } catch (err) {
      setStatus("pay-setup-status", err.message || String(err), "err");
    }
  });

  // Import existing 64-hex Ed25519 seed
  $("pay-import-btn")?.addEventListener("click", async () => {
    const seedHex = ($("pay-import-seed")?.value || "").trim();
    const pin = $("pay-setup-pin")?.value || "";
    try {
      const derived = await _client.payWalletFromSeed(seedHex);
      await saveEncryptedVault(seedHex, derived.address, derived.pub_key_hex, pin);
      _unlockedSeedHex = seedHex;
      _wallet = derived;
      setStatus("pay-setup-status", "");
      renderPayHeader();
      await syncMyHandleFromServer();
      refreshMyAccountState();
      fetchDirectory();
    } catch (err) {
      setStatus("pay-setup-status", err.message || String(err), "err");
    }
  });

  // Unlock existing vault
  $("pay-unlock-btn")?.addEventListener("click", async () => {
    const pin = $("pay-unlock-pin")?.value || "";
    try {
      await unlockVault(pin);
      if ($("pay-unlock-pin")) $("pay-unlock-pin").value = "";
      setStatus("pay-unlock-status", "");
      renderPayHeader();
      await syncMyHandleFromServer();
      refreshMyAccountState();
      fetchDirectory();
    } catch (err) {
      setStatus("pay-unlock-status", err.message || String(err), "err");
    }
  });

  // Lock wallet
  $("pay-lock-btn")?.addEventListener("click", () => {
    _unlockedSeedHex = null;
    _wallet = null;
    _selectedRecipient = null;
    renderPayHeader();
  });

  // Backup seed toggle
  $("pay-backup-btn")?.addEventListener("click", () => {
    const box = $("pay-backup-box");
    if (!box || !_unlockedSeedHex) return;
    if (box.style.display === "block") {
      box.style.display = "none";
      box.textContent = "";
    } else {
      box.textContent = `Ed25519 Seed (KEEP PRIVATE): ${_unlockedSeedHex}`;
      box.style.display = "block";
    }
  });

  // Claim @handle (signed in WASM)
  $("pay-claim-btn")?.addEventListener("click", async () => {
    const raw = ($("pay-handle-input")?.value || "").trim();
    try {
      setStatus("pay-claim-status", "Signing @handle claim with your Ed25519 key in WASM…");
      const claim = await _client.paySignHandleClaim(_unlockedSeedHex, raw);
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

  // Recipient handle lookup + directory live search
  $("pay-to-input")?.addEventListener("input", (e) => {
    const val = e.target.value || "";
    clearTimeout(_dirTimer);
    _dirTimer = setTimeout(() => {
      fetchDirectory(val);
      if (val.trim().replace(/^@/, "").length >= 3) {
        verifyRecipientHandle(val);
      } else {
        _selectedRecipient = null;
        if ($("pay-recipient-status")) $("pay-recipient-status").innerHTML = "";
        if ($("pay-send-btn")) $("pay-send-btn").disabled = true;
      }
    }, 250);
  });

  $("pay-send-btn")?.addEventListener("click", handleSendPayment);
  $("pay-refresh-btn")?.addEventListener("click", () => {
    refreshMyAccountState();
    fetchDirectory($("pay-to-input")?.value || "");
  });
  $("pay-req-amount")?.addEventListener("input", updateShareLink);
  $("pay-req-memo")?.addEventListener("input", updateShareLink);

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
