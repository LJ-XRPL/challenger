// Challenger Mesh — live routing page + MI-01 verification sphere.
// Everything shown by default is live: network.json, the light leaderboard,
// and /ready + /health of the public relay. Simulated nodes only appear when
// switched on in the developer drawer, and are tagged as simulated everywhere.

const NETWORK_URL = "https://challenger.lukejudges.com/network.json";
const LEADERBOARD_URL = "https://challenger.lukejudges.com/api/light/leaderboard?window=all";
const WS_URL = "wss://light.lukejudges.com/ws";

// Used only if network.json cannot be fetched; it is the documented public relay.
const DEFAULT_RELAY = {
  id: "eu-relayer",
  url: "https://light.lukejudges.com",
  ws_url: WS_URL,
  ready_url: "https://light.lukejudges.com/health",
  health_url: "https://light.lukejudges.com/health",
  kind: "relay",
  region: "eu-central",
  tier: "free",
  capabilities: [],
  healthy: true,
};

const SIM_RELAYS = [
  { id: "sim-eu-frankfurt-x402", url: "https://fra-x402.mesh.example.org", kind: "relay", region: "eu-central", tier: "x402", peers: 16, clients: 410, simulated: true, simRtt: 26, lat: -12, lon: 96 },
  { id: "sim-us-east", url: "https://us-east.mesh.example.org", kind: "relay", region: "us-east", tier: "free", peers: 10, clients: 240, simulated: true, simRtt: 82, lat: 22, lon: -112 },
];
const SIM_LOCAL = { id: "sim-local-node", url: "ws://127.0.0.1:6006", kind: "wallet-ws", region: "localhost", tier: "local", peers: 2, clients: 1, simulated: true, simRtt: 1 };

const POLL = { health: 4000, rtt: 20000, fleet: 30000, manifest: 60000 };
const TOP_ROWS = 8;
const TAPE_SLOTS = 28;
const RTT_SLOTS = 30;

const S = {
  epMode: "ws",
  relays: [], // live, from network.json
  manifestOk: false,
  ranked: [], // probed pool (live + simulated)
  penalties: new Map(),
  pinned: null,
  simRelays: false,
  simLocal: false,
  rttHist: [], // primary live relay only; null = failed probe
  fleet: { live: 0, total: 0, ledgers: 0, loaded: false, error: false },
  nodes: [], // plotted leaderboard entries
  nodeById: new Map(),
  showAll: false,
  sel: null,
  hover: null,
  seq: 0,
  seqAt: 0,
  closes: [],
  net: { peers: null, clients: null, quorum: null, unl: null },
  healthOk: null,
};

let _root = document;
const $ = (id) => _root.getElementById(id);

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

function fmtNum(n) {
  n = Number(n || 0);
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 10_000) return `${(n / 1_000).toFixed(1)}k`;
  return n.toLocaleString("en-US");
}
const fmtInt = (n) => Number(n || 0).toLocaleString("en-US");

function fmtUptime(secs) {
  const s = Number(secs || 0);
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  return h > 0 ? `${h}h ${m}m` : `${m}m`;
}

function fmtAge(secs) {
  const s = Number(secs || 0);
  if (s < 90) return `${s}s`;
  if (s < 5400) return `${Math.round(s / 60)}m`;
  if (s < 129600) return `${Math.round(s / 3600)}h`;
  return `${Math.round(s / 86400)}d`;
}

function hostPath(url) {
  try {
    const u = new URL(url);
    return u.host + (u.pathname === "/" ? "" : u.pathname);
  } catch {
    return String(url || "");
  }
}

function showToast(text, warn = false) {
  const t = $("toast");
  t.textContent = text;
  t.className = `toast${warn ? " warn" : ""}`;
  t.hidden = false;
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => (t.hidden = true), 4200);
}

function log(msg, level = "ok") {
  const box = $("log-box");
  const line = el("div", "log-line");
  line.append(el("span", "log-ts", new Date().toTimeString().slice(0, 8)), el("span", `log-${level}`, msg));
  box.prepend(line);
  while (box.childElementCount > 160) box.lastElementChild.remove();
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = el("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.append(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    }
    ta.remove();
    return ok;
  }
}

async function fetchJson(url, timeoutMs = 8000) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const r = await fetch(url, { cache: "no-store", signal: ac.signal });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return await r.json();
  } finally {
    clearTimeout(timer);
  }
}

const isHttps = (u) => typeof u === "string" && u.startsWith("https://");

/* ───────────────────────── sphere geometry ───────────────────────── */

const TAU = Math.PI * 2;
const D2R = Math.PI / 180;
const clamp = (v, a, b) => Math.min(b, Math.max(a, v));

function ll(lat, lon) {
  const a = lat * D2R;
  const o = lon * D2R;
  return [Math.cos(a) * Math.sin(o), Math.sin(a), Math.cos(a) * Math.cos(o)];
}

function fnv(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  // final avalanche so short, similar ids spread evenly
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b);
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35);
  h ^= h >>> 16;
  return (h >>> 0) / 4294967296;
}

// Stable, uniform placement from an id. This is not geography.
function idVec(id) {
  const lon = fnv(`${id}:a`) * TAU;
  const y = fnv(`${id}:b`) * 2 - 1;
  const r = Math.sqrt(Math.max(0, 1 - y * y));
  return [r * Math.sin(lon), y, r * Math.cos(lon)];
}

const DEVICE_VEC = ll(6, -32);
const PRIMARY_RELAY_VEC = ll(36, 22);

const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
const cross = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
function norm(a) {
  const l = Math.hypot(a[0], a[1], a[2]) || 1;
  return [a[0] / l, a[1] / l, a[2] / l];
}

const rgba = (c, a) => `rgba(${c},${a})`;

function createGlobe(canvas, wrap, hooks) {
  const ctx = canvas.getContext("2d");
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
  const MONO = '"IBM Plex Mono", ui-monospace, Menlo, monospace';

  let BG = "#0D0C0B";
  let BG2 = "#131210";
  let INK = "243,239,230";
  let INK2 = "203,197,185";
  let MUTED = "156,148,138";
  let OK = "46,232,152";
  let WARN = "255,178,62";

  const _probe = document.createElement("canvas");
  _probe.width = _probe.height = 1;
  const _pctx = _probe.getContext("2d", { willReadFrequently: true });
  function cssToRgb(val, fallback) {
    const s = String(val || "").trim();
    if (!s) return fallback;
    const m = s.match(/^rgba?\(\s*([\d.]+)\s*[,\s]\s*([\d.]+)\s*[,\s]\s*([\d.]+)/i);
    if (m) return `${Math.round(+m[1])},${Math.round(+m[2])},${Math.round(+m[3])}`;
    if (/^#([0-9a-f]{3}|[0-9a-f]{6})$/i.test(s)) {
      const h = s.length === 4 ? s[1] + s[1] + s[2] + s[2] + s[3] + s[3] : s.slice(1);
      return `${parseInt(h.slice(0, 2), 16)},${parseInt(h.slice(2, 4), 16)},${parseInt(h.slice(4, 6), 16)}`;
    }
    if (_pctx) {
      _pctx.clearRect(0, 0, 1, 1);
      _pctx.fillStyle = "#000";
      _pctx.fillStyle = s;
      _pctx.fillRect(0, 0, 1, 1);
      const d = _pctx.getImageData(0, 0, 1, 1).data;
      if (d[3] > 0) return `${d[0]},${d[1]},${d[2]}`;
    }
    return fallback;
  }

  function syncTheme() {
    const cs = getComputedStyle(wrap);
    const g = (v) => cs.getPropertyValue(v).trim();
    BG = g("--bg") || "#0D0C0B";
    BG2 = g("--bg2") || "#131210";
    INK = cssToRgb(g("--ink"), "243,239,230");
    INK2 = cssToRgb(g("--ink2"), "203,197,185");
    MUTED = cssToRgb(g("--muted"), "156,148,138");
    OK = cssToRgb(g("--ok"), "46,232,152");
    WARN = cssToRgb(g("--warn"), "255,178,62");
  }
  syncTheme();

  let W = 0, H = 0, cx = 0, cy = 0, R = 1, dpr = 1;
  let yaw = 0.2, pitch = 0.3, vyaw = 0;
  const REST_PITCH = 0.3;
  let dragging = false, moved = 0, lastX = 0, lastY = 0, lastInteract = -1e9;
  let focus = null; // { yaw, pitch }
  let hover = null, selected = null;
  let nodes = [];
  let route = { relays: [], active: null };
  let quorum = 0, unl = 0;
  let ripples = [];
  let lastPulse = -1e9;
  let hits = [];
  let running = false, visible = true, raf = 0, lastT = 0, lastDraw = 0, lastHud = 0;

  // matte lattice: dots on latitude rows
  const lattice = (() => {
    const out = [];
    for (let lat = -84; lat <= 84; lat += 6) {
      const n = Math.max(6, Math.round(Math.cos(lat * D2R) * 64));
      const off = (lat / 6) % 2 === 0 ? 0 : 180 / n;
      for (let i = 0; i < n; i++) out.push(...ll(lat, (i / n) * 360 + off));
    }
    return new Float32Array(out);
  })();
  const LIGHT = norm([-0.5, 0.62, 0.6]);

  // validator ring, fixed in view space (tilted and slightly rolled)
  const RING_R = 1.3, RING_TILT = 0.42, RING_ROLL = -0.2;
  const sT = Math.sin(RING_TILT), cT = Math.cos(RING_TILT);
  const sRo = Math.sin(RING_ROLL), cRo = Math.cos(RING_ROLL);
  function ringPt(theta, r) {
    const x = r * Math.cos(theta);
    const y = -r * Math.sin(theta) * sT;
    const z = r * Math.sin(theta) * cT;
    return [x * cRo - y * sRo, x * sRo + y * cRo, z];
  }
  const RING_N = norm(cross(ringPt(0, 1), ringPt(Math.PI / 2, 1)));

  let cyw = 1, syw = 0, cp = 1, sp = 0;
  function rot(v) {
    const x = v[0] * cyw + v[2] * syw;
    const z0 = -v[0] * syw + v[2] * cyw;
    return [x, v[1] * cp - z0 * sp, v[1] * sp + z0 * cp];
  }
  const hidden = (p) => p[2] < 0 && p[0] * p[0] + p[1] * p[1] < 1;
  const sx = (p) => cx + p[0] * R;
  const sy = (p) => cy - p[1] * R;

  function arc(a, b, ra, rb, lift, n = 44) {
    const d = clamp(dot(a, b), -1, 1);
    const om = Math.acos(d);
    const so = Math.sin(om);
    const pts = [];
    for (let i = 0; i <= n; i++) {
      const t = i / n;
      let k0 = 1 - t, k1 = t;
      if (so > 1e-4) {
        k0 = Math.sin((1 - t) * om) / so;
        k1 = Math.sin(t * om) / so;
      }
      const dir = norm([a[0] * k0 + b[0] * k1, a[1] * k0 + b[1] * k1, a[2] * k0 + b[2] * k1]);
      const r = ra + (rb - ra) * t + lift * Math.sin(Math.PI * t);
      pts.push([dir[0] * r, dir[1] * r, dir[2] * r]);
    }
    return pts;
  }

  function strokePts(pts, color, aFront, aBack, width, dash) {
    ctx.lineWidth = width;
    ctx.setLineDash(dash || []);
    let i = 0;
    while (i < pts.length - 1) {
      const h = hidden(pts[i]) || hidden(pts[i + 1]);
      ctx.beginPath();
      ctx.moveTo(sx(pts[i]), sy(pts[i]));
      let j = i;
      while (j < pts.length - 1 && (hidden(pts[j]) || hidden(pts[j + 1])) === h) {
        j++;
        ctx.lineTo(sx(pts[j]), sy(pts[j]));
      }
      const a = h ? aBack : aFront;
      if (a > 0) {
        ctx.strokeStyle = rgba(color, a);
        ctx.stroke();
      }
      i = j;
    }
    ctx.setLineDash([]);
  }

  function comet(pts, f) {
    // f: fractional index of the head along pts
    const head = clamp(f, 0, pts.length - 1);
    const tail = 7;
    ctx.lineWidth = 2;
    for (let k = 0; k < tail; k++) {
      const i1 = head - k * 0.9;
      const i0 = i1 - 0.9;
      if (i0 < 0) break;
      const p0 = lerpPt(pts, i0), p1 = lerpPt(pts, i1);
      if (hidden(p0) || hidden(p1)) continue;
      ctx.strokeStyle = rgba(INK, (1 - k / tail) * 0.95);
      ctx.beginPath();
      ctx.moveTo(sx(p0), sy(p0));
      ctx.lineTo(sx(p1), sy(p1));
      ctx.stroke();
    }
  }
  function lerpPt(pts, f) {
    const i = Math.min(pts.length - 2, Math.floor(f));
    const t = f - i;
    const a = pts[i], b = pts[i + 1];
    return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t];
  }

  function setFont(px, weight = 500) {
    ctx.font = `${weight} ${px}px ${MONO}`;
    if ("letterSpacing" in ctx) ctx.letterSpacing = "0.8px";
  }

  function tag(x, y, lines, color, alpha, side) {
    setFont(9.5);
    let w = 0;
    for (const l of lines) w = Math.max(w, ctx.measureText(l).width);
    w = Math.ceil(w) + 12;
    const h = lines.length * 13 + 7;
    let bx = side < 0 ? x - w : x;
    bx = clamp(bx, 4, Math.max(4, W - w - 4));
    const by = clamp(y - h / 2, 4, Math.max(4, H - h - 4));
    ctx.globalAlpha = alpha;
    ctx.fillStyle = BG;
    ctx.fillRect(bx, by, w, h);
    ctx.lineWidth = 1;
    ctx.strokeStyle = rgba(color, 0.55);
    ctx.strokeRect(Math.round(bx) + 0.5, Math.round(by) + 0.5, w - 1, h - 1);
    ctx.textBaseline = "middle";
    ctx.textAlign = "left";
    lines.forEach((l, i) => {
      ctx.fillStyle = i === 0 ? rgba(color, 1) : rgba(MUTED, 1);
      ctx.fillText(l, bx + 6, by + 10.5 + i * 13);
    });
    ctx.globalAlpha = 1;
  }

  function nodeRadius(n) {
    return 1.4 + 2.1 * n.size;
  }

  function draw(now) {
    cyw = Math.cos(yaw); syw = Math.sin(yaw); cp = Math.cos(pitch); sp = Math.sin(pitch);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    const still = reduced.matches;

    // bezel: azimuth scale that turns with the sphere, index mark fixed at top
    setFont(8, 400);
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.lineWidth = 1;
    for (let k = 0; k < 72; k++) {
      const ang = k * 5 * D2R + yaw;
      const dx = Math.sin(ang), dy = -Math.cos(ang);
      const major = k % 6 === 0;
      const r1 = R * 1.5, r2 = R * (major ? 1.56 : 1.525);
      ctx.strokeStyle = rgba(INK, major ? 0.42 : 0.2);
      ctx.beginPath();
      ctx.moveTo(cx + dx * r1, cy + dy * r1);
      ctx.lineTo(cx + dx * r2, cy + dy * r2);
      ctx.stroke();
      if (major) {
        ctx.fillStyle = rgba(MUTED, 0.9);
        ctx.fillText(String(k * 5).padStart(3, "0"), cx + dx * R * 1.63, cy + dy * R * 1.63);
      }
    }
    ctx.fillStyle = rgba(INK, 0.9);
    ctx.beginPath();
    ctx.moveTo(cx, cy - R * 1.485);
    ctx.lineTo(cx - 3.5, cy - R * 1.485 - 6);
    ctx.lineTo(cx + 3.5, cy - R * 1.485 - 6);
    ctx.closePath();
    ctx.fill();

    // ledger close: one hairline ring leaving the limb
    const pulseAge = now - lastPulse;
    if (!still && pulseAge < 1100) {
      const p = pulseAge / 1100;
      const e = 1 - Math.pow(1 - p, 3);
      ctx.strokeStyle = rgba(OK, (1 - p) * 0.7);
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.arc(cx, cy, R * (1 + 0.48 * e), 0, TAU);
      ctx.stroke();
    }

    // sphere body
    ctx.fillStyle = BG2;
    ctx.beginPath();
    ctx.arc(cx, cy, R, 0, TAU);
    ctx.fill();
    ctx.strokeStyle = rgba(INK, 0.3);
    ctx.lineWidth = 1;
    ctx.stroke();

    // lattice
    ctx.fillStyle = rgba(INK, 1);
    for (let i = 0; i < lattice.length; i += 3) {
      const x0 = lattice[i], y0 = lattice[i + 1], z0 = lattice[i + 2];
      const X = x0 * cyw + z0 * syw;
      const zz = -x0 * syw + z0 * cyw;
      const Z = y0 * sp + zz * cp;
      if (Z <= 0.02) continue;
      const Y = y0 * cp - zz * sp;
      const lam = X * LIGHT[0] + Y * LIGHT[1] + Z * LIGHT[2];
      ctx.globalAlpha = (0.07 + 0.3 * Math.max(0, lam)) * Math.min(1, Z * 5);
      ctx.fillRect(cx + X * R - 0.6, cy - Y * R - 0.6, 1.2, 1.2);
    }
    ctx.globalAlpha = 1;

    // ledger close ripple crossing the surface from the relay
    ripples = ripples.filter((r) => now - r.t0 < r.dur);
    for (const r of ripples) {
      const p = (now - r.t0) / r.dur;
      r.alpha = p * Math.PI;
      const c = rot(r.c);
      let u = cross(c, [0, 1, 0]);
      if (Math.hypot(u[0], u[1], u[2]) < 0.05) u = cross(c, [1, 0, 0]);
      u = norm(u);
      const w = cross(c, u);
      const ca = Math.cos(r.alpha), sa = Math.sin(r.alpha);
      ctx.strokeStyle = rgba(OK, 0.55 * (1 - p));
      ctx.lineWidth = 1;
      ctx.beginPath();
      let pen = false;
      for (let k = 0; k <= 96; k++) {
        const ph = (k / 96) * TAU;
        const cph = Math.cos(ph), sph = Math.sin(ph);
        const q = [
          c[0] * ca + (u[0] * cph + w[0] * sph) * sa,
          c[1] * ca + (u[1] * cph + w[1] * sph) * sa,
          c[2] * ca + (u[2] * cph + w[2] * sph) * sa,
        ];
        if (q[2] <= 0) { pen = false; continue; }
        if (pen) ctx.lineTo(sx(q), sy(q));
        else { ctx.moveTo(sx(q), sy(q)); pen = true; }
      }
      ctx.stroke();
    }

    // nodes
    hits = [];
    let selScreen = null, hovScreen = null;
    for (const n of nodes) {
      const p = rot(n.v);
      const front = p[2] > 0;
      const x = sx(p), y = sy(p);
      if (n === selected) selScreen = { x, y, front, n };
      if (n === hover) hovScreen = { x, y, front, n };
      if (!n.live) {
        if (!front) continue;
        ctx.fillStyle = rgba(MUTED, 0.2 + 0.4 * p[2]);
        ctx.fillRect(x - 0.9, y - 0.9, 1.8, 1.8);
        hits.push({ x, y, n });
        continue;
      }
      if (!front) {
        ctx.fillStyle = rgba(OK, 0.13);
        ctx.fillRect(x - 0.8, y - 0.8, 1.6, 1.6);
        continue;
      }
      const r = nodeRadius(n);
      let flash = 0;
      for (const rp of ripples) {
        const d = Math.abs(Math.acos(clamp(dot(n.v, rp.c), -1, 1)) - rp.alpha);
        if (d < 0.16) flash = Math.max(flash, 1 - d / 0.16);
      }
      const depth = 0.55 + 0.45 * p[2];
      ctx.strokeStyle = rgba(OK, 0.22 * depth + 0.5 * flash);
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.arc(x, y, r + 2.6 + flash * 2.5, 0, TAU);
      ctx.stroke();
      ctx.fillStyle = flash > 0.5 ? rgba(INK, 1) : rgba(OK, depth);
      ctx.beginPath();
      ctx.arc(x, y, r, 0, TAU);
      ctx.fill();
      hits.push({ x, y, n });
    }

    // validator ring
    const ringLine = [];
    for (let k = 0; k <= 144; k++) ringLine.push(ringPt((k / 144) * TAU, RING_R));
    strokePts(ringLine, INK, 0.24, 0, 1);
    const count = unl || 35;
    const need = quorum || 0;
    const spin = still ? 0 : now * 0.00003;
    ctx.lineWidth = 1.25;
    for (let i = 0; i < count; i++) {
      const th = spin + (i / count) * TAU;
      const a = ringPt(th, RING_R), b = ringPt(th, RING_R + 0.085);
      if (hidden(a) || hidden(b)) continue;
      const inQuorum = i < need;
      let lit = 0;
      if (!still && inQuorum) {
        const t = pulseAge - i * 16;
        if (t > 0 && t < 900) lit = 1 - t / 900;
      }
      const depth = 0.6 + 0.4 * Math.max(0, a[2] / RING_R);
      ctx.strokeStyle = lit > 0.02 ? rgba(OK, 0.45 + 0.55 * lit) : inQuorum ? rgba(INK, 0.8 * depth) : rgba(MUTED, 0.45 * depth);
      ctx.beginPath();
      ctx.moveTo(sx(a), sy(a));
      ctx.lineTo(sx(b), sy(b));
      ctx.stroke();
    }

    // route: device -> relay -> ring
    const dev = rot(DEVICE_VEC);
    const active = route.active;
    const relayLocal = active ? active.v : null;
    const rel = relayLocal ? rot(relayLocal) : null;
    const color = active && active.sim ? WARN : OK;
    const dash = active && active.sim ? [4, 4] : null;
    let arc1 = null, arc2 = null;
    if (rel) {
      const same = dot(DEVICE_VEC, relayLocal) > 0.9999;
      if (!same) {
        const om = Math.acos(clamp(dot(dev, rel), -1, 1));
        arc1 = arc(dev, rel, 1, 1, 0.1 + 0.26 * (om / Math.PI));
        strokePts(arc1, color, 0.95, 0.16, 1.25, dash);
      }
      const k = dot(rel, RING_N);
      let q = [rel[0] - RING_N[0] * k, rel[1] - RING_N[1] * k, rel[2] - RING_N[2] * k];
      q = Math.hypot(q[0], q[1], q[2]) < 0.05 ? norm(ringPt(Math.PI / 2, 1)) : norm(q);
      arc2 = arc(rel, q, 1, RING_R, 0.07, 26);
      strokePts(arc2, color, 0.95, 0.16, 1.25, dash);
      if (!still) {
        const u = (now * 0.00042) % 2.5;
        if (arc1 && u < 1) comet(arc1, u * (arc1.length - 1));
        else if (u >= 1 && u < 2) comet(arc2, (u - 1) * (arc2.length - 1));
        else if (!arc1 && u < 1) comet(arc2, u * (arc2.length - 1));
      }
      const end = arc2[arc2.length - 1];
      if (!hidden(end)) {
        ctx.fillStyle = rgba(color, 1);
        ctx.fillRect(sx(end) - 2, sy(end) - 2, 4, 4);
      }
    }

    // inactive relays
    for (const r of route.relays) {
      if (r === active) continue;
      const p = rot(r.v);
      if (p[2] <= 0) continue;
      const x = sx(p), y = sy(p);
      ctx.strokeStyle = rgba(r.down ? MUTED : r.sim ? WARN : INK, 0.8);
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(x, y - 4.5); ctx.lineTo(x + 4.5, y); ctx.lineTo(x, y + 4.5); ctx.lineTo(x - 4.5, y);
      ctx.closePath();
      ctx.stroke();
    }

    // device + active relay markers
    const devFront = dev[2] > 0;
    {
      const x = Math.round(sx(dev)), y = Math.round(sy(dev));
      ctx.globalAlpha = devFront ? 1 : 0.28;
      ctx.fillStyle = BG;
      ctx.fillRect(x - 5, y - 5, 10, 10);
      ctx.strokeStyle = rgba(INK, 1);
      ctx.lineWidth = 1;
      ctx.strokeRect(x - 4.5, y - 4.5, 9, 9);
      ctx.fillStyle = rgba(INK, 1);
      ctx.fillRect(x - 1, y - 1, 2, 2);
      ctx.globalAlpha = 1;
      if (devFront) tag(x - 12, y + 16, ["YOUR DEVICE"], INK, 1, -1);
    }
    if (rel && arc1) {
      const front = rel[2] > 0;
      const x = sx(rel), y = sy(rel);
      ctx.globalAlpha = front ? 1 : 0.28;
      ctx.fillStyle = rgba(color, 1);
      ctx.beginPath();
      ctx.moveTo(x, y - 5.5); ctx.lineTo(x + 5.5, y); ctx.lineTo(x, y + 5.5); ctx.lineTo(x - 5.5, y);
      ctx.closePath();
      ctx.fill();
      ctx.globalAlpha = 1;
      if (front) tag(x + 12, y - 16, [active.label], color, 1, 1);
    }

    // reticle
    const target = hovScreen || selScreen;
    if (target) {
      const { x, y, front, n } = target;
      const c = n.live ? OK : INK2;
      const a = front ? 1 : 0.3;
      const s = 9;
      ctx.lineWidth = 1;
      ctx.strokeStyle = rgba(INK, 0.9 * a);
      ctx.beginPath();
      for (const [dx, dy] of [[-1, -1], [1, -1], [1, 1], [-1, 1]]) {
        ctx.moveTo(x + dx * s, y + dy * (s - 4));
        ctx.lineTo(x + dx * s, y + dy * s);
        ctx.lineTo(x + dx * (s - 4), y + dy * s);
      }
      ctx.stroke();
      if (front) {
        // hairlines out to the bezel
        ctx.strokeStyle = rgba(INK, 0.2);
        ctx.beginPath();
        const reach = R * 1.5;
        const hx = Math.sqrt(Math.max(0, reach * reach - (y - cy) * (y - cy)));
        const hy = Math.sqrt(Math.max(0, reach * reach - (x - cx) * (x - cx)));
        ctx.moveTo(cx - hx, y); ctx.lineTo(x - s - 4, y);
        ctx.moveTo(x + s + 4, y); ctx.lineTo(cx + hx, y);
        ctx.moveTo(x, cy - hy); ctx.lineTo(x, y - s - 4);
        ctx.moveTo(x, y + s + 4); ctx.lineTo(x, cy + hy);
        ctx.stroke();
        const side = x > cx ? -1 : 1;
        const lx = x + side * 22, ly = y - 26;
        ctx.strokeStyle = rgba(INK, 0.6);
        ctx.beginPath();
        ctx.moveTo(x + side * s, y - s);
        ctx.lineTo(lx, ly);
        ctx.stroke();
        tag(lx, ly, [n.callsign.toUpperCase().slice(0, 28), `#${n.rank} · ${String(n.platform || "").toUpperCase()} · ${n.live ? "LIVE" : "SEEN " + fmtAge(n.age_s).toUpperCase()}`], c, 1, side);
      }
    }
    ctx.textAlign = "left";

    if (now - lastHud > 120) {
      lastHud = now;
      hooks.onHud?.(((((-yaw / D2R) % 360) + 360) % 360), pitch / D2R);
    }
  }

  function frame(now) {
    raf = 0;
    // Run at full 60fps while dragging/focusing/rippling; throttle idle slow spin to ~24fps to keep mobile UI silky smooth
    const activeAnim = dragging || !!focus || ripples.length > 0 || Math.abs(vyaw) > 0.0002;
    const minInterval = activeAnim ? 0 : 42;
    if (lastDraw && now - lastDraw < minInterval) {
      schedule();
      return;
    }
    lastDraw = now;
    const dt = Math.min(64, now - (lastT || now));
    lastT = now;
    if (!dragging) {
      if (focus) {
        let dy = focus.yaw - yaw;
        dy = Math.atan2(Math.sin(dy), Math.cos(dy));
        const k = reduced.matches ? 1 : Math.min(1, dt * 0.007);
        yaw += dy * k;
        pitch += (focus.pitch - pitch) * k;
        if (Math.abs(dy) < 0.002 && Math.abs(focus.pitch - pitch) < 0.002) focus = null;
      } else {
        if (Math.abs(vyaw) > 0.00002) {
          yaw += vyaw * (dt / 16);
          vyaw *= Math.pow(0.94, dt / 16);
        }
        const idle = now - lastInteract > 2200;
        if (idle && !selected && !hover && !reduced.matches) {
          yaw += dt * 0.00009;
          pitch += (REST_PITCH - pitch) * Math.min(1, dt * 0.0012);
        }
      }
    }
    draw(now);
    schedule();
  }
  function schedule() {
    if (!raf && running && visible) raf = requestAnimationFrame(frame);
  }

  function resize() {
    const r = wrap.getBoundingClientRect();
    W = Math.max(1, Math.round(r.width));
    H = Math.max(1, Math.round(r.height));
    const maxDpr = window.innerWidth < 768 ? 1.5 : 2;
    dpr = Math.min(maxDpr, window.devicePixelRatio || 1);
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
    cx = W / 2;
    cy = H / 2;
    R = Math.max(40, (Math.min(W, H) / 2 - 14) / 1.67);
    if (!raf) draw(performance.now());
  }

  function hit(x, y, radius) {
    let best = null, bd = radius * radius;
    for (const h of hits) {
      const d = (h.x - x) * (h.x - x) + (h.y - y) * (h.y - y);
      // live nodes win ties over faint ones
      const dd = h.n.live ? d * 0.55 : d;
      if (dd < bd) { bd = dd; best = h.n; }
    }
    return best;
  }
  function local(e) {
    const r = canvas.getBoundingClientRect();
    return [e.clientX - r.left, e.clientY - r.top];
  }
  function setHover(n) {
    if (n === hover) return;
    hover = n;
    canvas.classList.toggle("hit", !!n);
    hooks.onHover?.(n);
  }

  canvas.addEventListener("pointerdown", (e) => {
    if (e.button !== undefined && e.button !== 0) return;
    dragging = true;
    moved = 0;
    vyaw = 0;
    focus = null;
    [lastX, lastY] = local(e);
    try { canvas.setPointerCapture(e.pointerId); } catch { /* not capturable */ }
    canvas.classList.add("drag");
  });
  canvas.addEventListener("pointermove", (e) => {
    const [x, y] = local(e);
    if (dragging) {
      const dx = x - lastX, dy = y - lastY;
      lastX = x; lastY = y;
      moved += Math.abs(dx) + Math.abs(dy);
      const k = 0.9 / R;
      yaw += dx * k;
      pitch = clamp(pitch + dy * k, -1.25, 1.25);
      vyaw = dx * k;
      lastInteract = performance.now();
      if (moved > 5) setHover(null);
    } else if (e.pointerType !== "touch") {
      setHover(hit(x, y, 13));
    }
  });
  function endDrag(e, cancelled) {
    if (!dragging) return;
    dragging = false;
    canvas.classList.remove("drag");
    lastInteract = performance.now();
    if (!cancelled && moved <= 5) {
      const [x, y] = local(e);
      vyaw = 0;
      hooks.onSelect?.(hit(x, y, e.pointerType === "touch" ? 24 : 13));
    }
  }
  canvas.addEventListener("pointerup", (e) => endDrag(e, false));
  canvas.addEventListener("pointercancel", (e) => endDrag(e, true));
  canvas.addEventListener("pointerleave", () => { if (!dragging) setHover(null); });
  canvas.addEventListener("keydown", (e) => {
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      e.preventDefault();
      focus = null;
      yaw += e.key === "ArrowLeft" ? 0.14 : -0.14;
      lastInteract = performance.now();
    } else if (e.key === "ArrowUp" || e.key === "ArrowDown") {
      e.preventDefault();
      hooks.onStep?.(e.key === "ArrowDown" ? 1 : -1);
    } else if (e.key === "Escape") {
      hooks.onSelect?.(null);
    }
  });

  new ResizeObserver(resize).observe(wrap);
  new IntersectionObserver((entries) => {
    visible = entries[0].isIntersecting;
    schedule();
  }).observe(wrap);
  document.addEventListener("visibilitychange", () => {
    running = !document.hidden;
    lastT = 0;
    schedule();
  });
  new MutationObserver(() => {
    syncTheme();
    if (!raf) draw(performance.now());
  }).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme", "class", "style"] });
  if (document.fonts?.ready) document.fonts.ready.then(() => { if (!raf) draw(performance.now()); });
  reduced.addEventListener?.("change", schedule);

  running = !document.hidden;
  resize();
  schedule();

  return {
    setNodes(list) {
      nodes = list;
      if (selected && !nodes.includes(selected)) selected = null;
      if (hover && !nodes.includes(hover)) setHover(null);
    },
    setRoute(r) { route = r; },
    setQuorum(q, n) { quorum = q || 0; unl = n || 0; },
    setSelected(n) { selected = n; },
    focusOn(n) {
      const lon = Math.atan2(n.v[0], n.v[2]);
      const lat = Math.asin(clamp(n.v[1], -1, 1));
      focus = { yaw: -lon, pitch: clamp(lat, -1.25, 1.25) };
      vyaw = 0;
    },
    pulse() {
      const now = performance.now();
      lastPulse = now;
      if (route.active && !reduced.matches) {
        ripples.push({ t0: now, dur: 2000, c: route.active.v, alpha: 0 });
        if (ripples.length > 3) ripples.shift();
      }
    },
  };
}

/* ───────────────────────── routing ───────────────────────── */

function isBlacklisted(id) {
  const p = S.penalties.get(id);
  return !!p && Date.now() < p.until;
}

function pickBest() {
  const list = S.ranked;
  if (S.pinned) {
    const pinned = list.find((n) => n.id === S.pinned && n.reachable && !isBlacklisted(n.id));
    if (pinned) return pinned;
    S.pinned = null;
  }
  const avail = list.filter((n) => n.reachable && !isBlacklisted(n.id));
  return avail[0] || null;
}

const primaryLive = () => S.relays.find((n) => isHttps(n.ready_url)) || null;

async function loadManifest() {
  try {
    const d = await fetchJson(NETWORK_URL);
    if (!Array.isArray(d?.nodes) || !d.nodes.length) throw new Error("no nodes in manifest");
    S.relays = d.nodes
      .filter((n) => n && typeof n.id === "string" && isHttps(n.url))
      .map((n) => ({
        id: n.id,
        url: n.url,
        ws_url: n.ws_url,
        ready_url: isHttps(n.ready_url) ? n.ready_url : `${n.url.replace(/\/$/, "")}/ready`,
        health_url: isHttps(n.health_url) ? n.health_url : null,
        kind: String(n.kind || "relay"),
        region: String(n.region || "unknown"),
        tier: String(n.tier || "free"),
        capabilities: Array.isArray(n.capabilities) ? n.capabilities.map(String).slice(0, 8) : [],
        healthy: n.healthy !== false,
        peers: Number.isFinite(n.peers) ? n.peers : null,
        clients: Number.isFinite(n.clients) ? n.clients : null,
        proofs_served: Number.isFinite(n.proofs_served) ? n.proofs_served : null,
        proof_cache_hits: Number.isFinite(n.proof_cache_hits) ? n.proof_cache_hits : null,
        validations_relayed: Number.isFinite(n.validations_relayed) ? n.validations_relayed : null,
        latest_ledger_seq: Number(n.latest_ledger_seq) || 0,
        unl_validators: Number(n.unl_validators) || null,
        simulated: false,
      }));
    if (!S.manifestOk) log(`network.json loaded · ${S.relays.length} live relay${S.relays.length === 1 ? "" : "s"}`, "hi");
    S.manifestOk = true;
    // manifest is the fallback ledger source when /health is unavailable
    if (S.healthOk === false) {
      const seq = Math.max(0, ...S.relays.map((n) => n.latest_ledger_seq));
      if (seq) onLedger(seq, false);
    }
    const p = S.relays[0];
    if (p && S.net.unl == null && p.unl_validators) S.net.unl = p.unl_validators;
    if (p && S.net.peers == null && p.peers != null) S.net.peers = p.peers;
    if (p && S.net.clients == null && p.clients != null) S.net.clients = p.clients;
    const swEl = $("edge-swarm");
    if (Number.isFinite(d.webrtc_edge_peers)) {
      S.webrtcEdgePeers = d.webrtc_edge_peers;
      if (swEl) swEl.textContent = `${d.webrtc_edge_peers} online`;
    }
  } catch (err) {
    if (S.manifestOk || !S.relays.length) log(`network.json unreachable (${err.message}) · using default public relay`, "warn");
    S.manifestOk = false;
    if (!S.relays.length) S.relays = [{ ...DEFAULT_RELAY, peers: null, clients: null, simulated: false }];
  }
}

async function probeNode(node) {
  if (node.simulated) {
    const rtt = Math.max(1, (node.simRtt || 60) + Math.round((Math.random() - 0.5) * 8));
    return { ...node, reachable: true, rttMs: rtt };
  }
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 6000);
  const t0 = performance.now();
  try {
    const probeUrl = node.health_url || node.ready_url;
    const r = await fetch(probeUrl, { cache: "no-store", signal: ac.signal });
    const rttMs = Math.max(1, Math.round(performance.now() - t0));
    return { ...node, reachable: r.ok, rttMs: r.ok ? rttMs : Infinity };
  } catch {
    return { ...node, reachable: false, rttMs: Infinity };
  } finally {
    clearTimeout(timer);
  }
}

let probing = null;
function probeAll(announce = false) {
  if (probing) return probing;
  probing = (async () => {
    const pool = [];
    if (S.simLocal) pool.push(SIM_LOCAL);
    pool.push(...S.relays);
    if (S.simRelays) pool.push(...SIM_RELAYS);
    const probed = await Promise.all(pool.map(probeNode));
    probed.sort((a, b) => {
      if ((a.tier === "local") !== (b.tier === "local")) return a.tier === "local" ? -1 : 1;
      if (a.reachable !== b.reachable) return a.reachable ? -1 : 1;
      return a.rttMs - b.rttMs;
    });
    S.ranked = probed;
    const prim = primaryLive();
    const p = prim && probed.find((n) => n.id === prim.id);
    if (p) {
      S.rttHist.push(p.reachable ? p.rttMs : null);
      if (S.rttHist.length > RTT_SLOTS) S.rttHist.shift();
    }
    const best = pickBest();
    if (announce) {
      if (best) {
        log(`Probe · ${best.id} ${best.rttMs} ms${best.simulated ? " (simulated)" : ""}`, "ok");
        showToast(`Fastest route: ${best.id} · ${best.rttMs} ms`);
      } else {
        log("Probe · no relay reachable", "err");
        showToast("No relay reachable from this browser", true);
      }
    }
    renderRouting();
  })().finally(() => (probing = null));
  return probing;
}

function triggerFailover(targetId) {
  const before = pickBest();
  const id = targetId || before?.id;
  if (!id) return;
  const prev = S.penalties.get(id) || { count: 0 };
  const count = prev.count + 1;
  const cooldownMs = Math.min(300_000, 30_000 * 2 ** (count - 1));
  S.penalties.set(id, { count, until: Date.now() + cooldownMs });
  if (S.pinned === id) S.pinned = null;
  const next = pickBest();
  log(`Simulated outage on ${id} → ${next ? next.id : "no route"} · cooldown ${cooldownMs / 1000}s`, "warn");
  showToast(next ? `Simulated outage. Failed over to ${next.id} · ${next.rttMs} ms` : "Simulated outage. No other relay available", true);
  setTimeout(renderRouting, cooldownMs + 60);
  renderRouting();
}

function recoverRelay(id) {
  S.penalties.delete(id);
  log(`Restored ${id}`, "ok");
  renderRouting();
}

function speedWord(n) {
  if (!n || !n.reachable) return ["Unreachable", "err"];
  if (n.rttMs <= 90) return ["Fast", "ok"];
  if (n.rttMs <= 220) return ["Good", "ok"];
  return ["Slow", "warn"];
}

function relayCell(label, value) {
  const d = el("div", "relay-cell");
  d.append(el("dt", null, label), el("dd", null, value));
  return d;
}

function renderRouting() {
  const best = pickBest();
  const anySim = S.ranked.some((n) => n.simulated);

  // headline RTT
  const [word, cls] = speedWord(best);
  $("rtt-num").textContent = best ? String(best.rttMs) : "—";
  const w = $("rtt-word");
  w.textContent = S.ranked.length ? (best?.simulated ? `${word} · simulated` : word) : "Measuring";
  w.className = S.ranked.length ? (best?.simulated ? "warn" : cls) : "";
  $("rtt-sub").textContent = best
    ? best.simulated
      ? `Simulated figure for ${best.id}. Not a real measurement.`
      : `Round trip from this browser to ${hostPath(best.ready_url)}`
    : S.ranked.length
      ? "No relay answered. Retrying every 10 seconds."
      : "Round trip from this browser to light.lukejudges.com/ready";

  const hist = $("rtt-hist");
  const real = S.rttHist.filter((v) => v != null);
  const max = Math.max(60, ...real);
  hist.replaceChildren(
    ...S.rttHist.map((v, i) => {
      const b = el("i", v == null ? "fail" : i === S.rttHist.length - 1 ? "last" : "");
      b.style.height = `${v == null ? 100 : Math.max(6, (v / max) * 100)}%`;
      return b;
    })
  );
  if (real.length) {
    const sorted = [...real].sort((a, b) => a - b);
    hist.setAttribute("aria-label", `Last ${S.rttHist.length} round trips to the live relay. Median ${sorted[Math.floor(sorted.length / 2)]} ms.`);
  }

  // route line
  const line = $("route-line");
  const arrow = () => el("i", null, "→");
  if (best) {
    const peers = best.simulated ? best.peers : S.net.peers ?? best.peers;
    const parts = [el("span", null, "Your device"), arrow(), el("b", null, `${best.id} · ${best.rttMs} ms`)];
    if (peers != null) parts.push(arrow(), el("span", null, `${peers} XRPL peers`));
    parts.push(arrow(), el("span", null, S.net.quorum && S.net.unl ? `${S.net.quorum} of ${S.net.unl} validators` : "validator quorum"));
    line.replaceChildren(...parts);
  } else {
    line.replaceChildren(el("span", null, S.ranked.length ? "No route. Every relay is unreachable or cooling down." : "Your device → … → XRPL validators"));
  }

  // relay rows
  const list = $("relay-list");
  if (!S.ranked.length) {
    list.replaceChildren(el("div", "row-empty", "Probing relays…"));
  } else {
    const alternatives = S.ranked.filter((n) => n.reachable && !isBlacklisted(n.id)).length;
    list.replaceChildren(
      ...S.ranked.map((n) => {
        const active = best && best.id === n.id;
        const bl = isBlacklisted(n.id);
        const row = el("div", `relay${active ? " active" : ""}${n.simulated ? " sim" : ""}${bl || !n.reachable ? " down" : ""}`);
        const idc = el("div", "relay-id");
        const name = el("div", "relay-name");
        name.append(el("i", `led ${bl ? "warn" : n.reachable ? (n.simulated ? "warn" : "ok") : "err"}`), el("span", null, n.id));
        if (active) name.append(el("span", "tag ok", "Active"));
        if (n.simulated) name.append(el("span", "tag warn", "Simulated"));
        if (bl) name.append(el("span", "tag warn", "Cooldown"));
        if (!n.reachable) name.append(el("span", "tag err", "Unreachable"));
        const caps = n.capabilities?.length ? ` · ${n.capabilities.join(", ").replace(/_/g, " ")}` : "";
        idc.append(name, el("div", "relay-sub", `${n.kind} · ${n.region} · ${n.tier} tier${caps}`));

        const live = !n.simulated && n.id === primaryLive()?.id;
        const cells = el("dl", "relay-cells");
        const proofsN = n.proofs_served ?? null;
        const valN = n.validations_relayed ?? null;
        const servedStr = proofsN != null
          ? `${fmtNum(proofsN)} prf`
          : valN != null
            ? `${fmtNum(valN)} val`
            : "—";
        cells.append(
          relayCell("RTT", Number.isFinite(n.rttMs) ? `${n.rttMs} ms` : "—"),
          relayCell("Peers", String((live ? S.net.peers : null) ?? n.peers ?? "—")),
          relayCell("Clients", String((live ? S.net.clients : null) ?? n.clients ?? "—")),
          relayCell("Served", servedStr)
        );

        const act = el("div", "relay-act");
        let btn = null;
        if (bl) {
          btn = el("button", "btn sm", "Restore");
          btn.addEventListener("click", () => recoverRelay(n.id));
        } else if (active && anySim && alternatives > 1) {
          btn = el("button", "btn sm", "Sim outage");
          btn.addEventListener("click", () => triggerFailover(n.id));
        } else if (!active && n.reachable) {
          btn = el("button", "btn sm", "Use");
          btn.addEventListener("click", () => {
            S.pinned = n.id;
            log(`Pinned route to ${n.id}`, "ok");
            renderRouting();
          });
        }
        if (btn) {
          btn.type = "button";
          act.append(btn);
        }
        row.append(idc, cells, act);
        return row;
      })
    );
    if ((S.webrtcEdgePeers || 0) > 0) {
      const swRow = el("div", "relay");
      const swIdc = el("div", "relay-id");
      const swName = el("div", "relay-name");
      swName.append(el("i", "led ok"), el("span", null, "community-edge-swarm"), el("span", "tag ok", "P2P WebRTC"));
      swIdc.append(swName, el("div", "relay-sub", "browser edge peers · opt-in · anonymous ephemeral IDs · 25 MB/hr cap"));
      const swCells = el("dl", "relay-cells");
      swCells.append(
        relayCell("Mode", "P2P"),
        relayCell("Peers", String(S.webrtcEdgePeers)),
        relayCell("Privacy", "No IP list")
      );
      swRow.append(swIdc, swCells, el("div", "relay-act"));
      list.append(swRow);
    }
  }

  syncRoute();
  renderStatus();
}

const REGION_COORDS = {
  "eu-central": [49.45, 11.08],
  "us-east": [39.04, -77.49],
  "us-west": [45.52, -122.99],
  "ap-southeast": [1.35, 103.82],
  "me-central": [25.20, 55.27],
};
function relayVec(n) {
  if (n.tier === "local") return DEVICE_VEC;
  if (n.simulated) return ll(n.lat, n.lon);
  if (n.region && REGION_COORDS[n.region]) {
    const [lat, lon] = REGION_COORDS[n.region];
    return ll(lat, lon);
  }
  return n.id === S.relays[0]?.id ? PRIMARY_RELAY_VEC : idVec(n.id);
}

function syncRoute() {
  if (!globe) return;
  const best = pickBest();
  const relays = S.ranked.map((n) => ({
    id: n.id,
    v: relayVec(n),
    sim: !!n.simulated,
    down: !n.reachable || isBlacklisted(n.id),
    label: `${n.simulated ? "SIM RELAY" : "RELAY"} · ${Number.isFinite(n.rttMs) ? n.rttMs + " MS" : "—"}`,
  }));
  globe.setRoute({ relays, active: best ? relays.find((r) => r.id === best.id) : null });
}

/* ───────────────────────── ledger pulse ───────────────────────── */

function onLedger(seq, precise) {
  const now = performance.now();
  if (seq <= S.seq) return;
  const first = !S.seq;
  if (!first && precise) {
    const gap = now - S.seqAt;
    const n = seq - S.seq;
    if (n <= 3 && gap < 20000) {
      S.closes.push(gap / n);
      if (S.closes.length > TAPE_SLOTS) S.closes.shift();
    }
  }
  S.seq = seq;
  S.seqAt = now;
  const num = $("seq-num");
  num.textContent = fmtInt(seq);
  $("top-ledger").textContent = `Ledger ${fmtInt(seq)}`;
  if (!first) {
    num.classList.add("tick");
    clearTimeout(onLedger.timer);
    onLedger.timer = setTimeout(() => num.classList.remove("tick"), 450);
    globe?.pulse();
    log(`Ledger ${fmtInt(seq)} validated`, "ok");
  }
  renderTape();
}

function renderTape() {
  const tape = $("tape");
  const bars = [];
  for (let i = 0; i < TAPE_SLOTS - S.closes.length; i++) bars.push(el("i", "ghost"));
  S.closes.forEach((ms, i) => {
    const b = el("i", i === S.closes.length - 1 ? "last" : "");
    b.style.height = `${clamp((ms / 8000) * 100, 8, 100)}%`;
    bars.push(b);
  });
  tape.replaceChildren(...bars);
  if (S.closes.length) {
    const avg = S.closes.reduce((a, b) => a + b, 0) / S.closes.length;
    $("inst-avg").textContent = `Avg ${(avg / 1000).toFixed(1)}s`;
    tape.setAttribute("aria-label", `Time between the last ${S.closes.length} ledger closes. Average ${(avg / 1000).toFixed(1)} seconds.`);
  } else {
    $("inst-avg").textContent = "Avg —";
  }
}

async function pollHealth() {
  const p = primaryLive();
  if (!p || !p.health_url) {
    if (S.relays.length) S.healthOk = false;
    renderStatus();
    return;
  }
  try {
    const h = await fetchJson(p.health_url, 5000);
    const was = S.healthOk;
    S.healthOk = true;
    if (Number.isFinite(h.peers)) S.net.peers = h.peers;
    if (Number.isFinite(h.clients)) S.net.clients = h.clients;
    if (Number.isFinite(h.quorum_required)) S.net.quorum = h.quorum_required;
    if (Number.isFinite(h.unl_validators)) S.net.unl = h.unl_validators;
    globe?.setQuorum(S.net.quorum, S.net.unl);
    if (was !== true) {
      log(`Live signal from ${hostPath(p.health_url)} · quorum ${S.net.quorum ?? "?"} of ${S.net.unl ?? "?"}`, "hi");
      renderRouting();
    }
    const seq = Number(h.latest_ledger_seq) || 0;
    if (seq) onLedger(seq, true);
  } catch (err) {
    if (S.healthOk !== false) log(`Health poll failed (${err.message}) · falling back to network.json`, "warn");
    S.healthOk = false;
  }
  renderStatus();
}

function renderStatus() {
  const best = pickBest();
  const p = primaryLive();
  let led = "", text = "Connecting", src = "Acquiring signal";
  if (S.healthOk === true) {
    led = "ok";
    text = "Live";
    src = `Live · ${hostPath(p.health_url)} · 2s poll`;
  } else if (S.healthOk === false && S.seq) {
    led = "warn";
    text = "Degraded";
    src = "Degraded · ledger from network.json";
  } else if (S.healthOk === false) {
    led = "err";
    text = "Offline";
    src = "No signal · retrying";
  }
  if (best?.simulated) {
    text = "Simulation";
    led = "warn";
  }
  $("top-led").className = `led ${led}`;
  $("top-status").textContent = text;
  $("inst-led").className = `led ${S.healthOk === true ? "ok" : S.healthOk === false ? (S.seq ? "warn" : "err") : ""}`;
  $("inst-source").textContent = src;
  $("inst-peers").textContent =
    S.net.peers != null ? `${S.net.peers} peers · ${S.net.clients ?? "—"} clients` : "— peers";
  $("hud-quorum").textContent = S.net.quorum && S.net.unl ? `Validator ring · quorum ${S.net.quorum} of ${S.net.unl}` : "Validator ring";
}

/* ───────────────────────── community fleet ───────────────────────── */

async function loadFleet() {
  try {
    const d = await fetchJson(LEADERBOARD_URL);
    const entries = Array.isArray(d?.entries) ? d.entries : [];
    const maxLog = Math.log10(1 + Math.max(1, ...entries.map((e) => Number(e.ledgers_verified) || 0)));
    const byId = new Map();
    const nodes = [];
    for (const e of entries) {
      const id = String(e.public_id || "");
      if (!id || byId.has(id)) continue;
      const prev = S.nodeById.get(id);
      const n = prev || { public_id: id, v: idVec(id) };
      n.callsign = String(e.callsign || "Unnamed").slice(0, 40);
      n.platform = String(e.platform || "unknown").slice(0, 20);
      n.tier = String(e.tier || "").slice(0, 20);
      n.rank = Number(e.rank) || 0;
      n.ledgers_verified = Number(e.ledgers_verified) || 0;
      n.uptime_s = Number(e.uptime_s) || 0;
      n.age_s = Number(e.age_s) || 0;
      n.live = e.live === true;
      n.size = Math.log10(1 + n.ledgers_verified) / maxLog;
      byId.set(id, n);
      nodes.push(n);
    }
    S.nodes = nodes;
    S.nodeById = byId;
    const liveShown = nodes.filter((n) => n.live).length;
    S.fleet = {
      live: Number.isFinite(d.live_count) ? d.live_count : liveShown,
      total: Number(d.total_count) || nodes.length,
      ledgers: Number(d.total_ledgers_verified) || 0,
      loaded: true,
      error: false,
    };
    if (!loadFleet.logged) {
      loadFleet.logged = true;
      log(`Leaderboard loaded · ${S.fleet.live} live of ${fmtInt(S.fleet.total)} registered · ${fmtNum(S.fleet.ledgers)} ledgers verified`, "hi");
    }
    if (S.sel && !byId.has(S.sel)) S.sel = null;
    globe?.setNodes(nodes);
    globe?.setSelected(S.sel ? byId.get(S.sel) : null);
  } catch (err) {
    if (!S.fleet.error) log(`Leaderboard unreachable (${err.message})`, "warn");
    S.fleet.error = true;
  }
  renderCommunity();
}

function liveNodes() {
  return S.nodes.filter((n) => n.live).sort((a, b) => a.rank - b.rank);
}

function renderCommunity() {
  const f = S.fleet;
  const chip = $("comm-live-chip");
  const list = $("community-list");
  if (!f.loaded) {
    chip.textContent = f.error ? "Unavailable" : "Loading";
    chip.className = `tag${f.error ? " err" : ""}`;
    if (f.error) list.replaceChildren(el("div", "row-empty err", "Leaderboard unreachable. Retrying every 10 seconds."));
    return;
  }
  chip.textContent = f.error ? "Stale" : "Live";
  chip.className = `tag ${f.error ? "warn" : "ok"}`;
  $("comm-headline-n").textContent = fmtInt(f.live);
  $("stat-live").textContent = fmtInt(f.live);
  $("stat-total").textContent = fmtInt(f.total);
  $("stat-ledgers").textContent = fmtNum(f.ledgers);

  const live = liveNodes();
  const offline = S.nodes.length - live.length;
  $("hud-live").textContent = `${live.length} live plotted`;
  $("hud-plotted").textContent = `${offline} seen earlier`;

  const shown = S.showAll ? live : live.slice(0, TOP_ROWS);
  const scroll = list.scrollTop;
  list.classList.toggle("all", S.showAll);
  if (!shown.length) {
    list.replaceChildren(el("div", "row-empty", "No live nodes reported in this window."));
  } else {
    list.replaceChildren(
      ...shown.map((n) => {
        const row = el("button", `crow${S.sel === n.public_id ? " sel" : ""}`);
        row.type = "button";
        row.dataset.id = n.public_id;
        row.setAttribute("aria-pressed", S.sel === n.public_id ? "true" : "false");
        const call = el("span", "call");
        call.append(el("i", "led ok"), el("span", null, n.callsign));
        row.append(
          el("span", "rank", `#${n.rank}`),
          call,
          el("span", "plat opt", n.platform),
          el("span", "r", fmtNum(n.ledgers_verified)),
          el("span", "r opt", fmtUptime(n.uptime_s)),
          el("span", "r", fmtAge(n.age_s))
        );
        return row;
      })
    );
    list.scrollTop = scroll;
  }
  const btn = $("btn-show-all");
  btn.hidden = live.length <= TOP_ROWS;
  btn.textContent = S.showAll ? `Show top ${TOP_ROWS}` : `Show all ${live.length} live`;
  btn.setAttribute("aria-expanded", S.showAll ? "true" : "false");

  renderInspector();
}

function renderInspector() {
  const n = S.hover || (S.sel ? S.nodeById.get(S.sel) : null);
  if (!n) {
    $("insp-kicker").textContent = "Inspect";
    $("insp-name").textContent = "Hover or tap a node";
    $("insp-sub").textContent = "Each green point is one live verifier";
    for (const id of ["insp-rank", "insp-ledgers", "insp-uptime", "insp-age"]) $(id).textContent = "—";
    return;
  }
  const pinned = !S.hover || S.hover.public_id === S.sel;
  $("insp-kicker").textContent = `${n.live ? "Live verifier" : "Seen earlier"}${pinned ? " · pinned · Esc to release" : ""}`;
  $("insp-name").textContent = n.callsign;
  $("insp-sub").textContent = `${n.platform}${n.tier ? ` · ${n.tier} tier` : ""}`;
  $("insp-rank").textContent = `#${n.rank}`;
  $("insp-ledgers").textContent = fmtNum(n.ledgers_verified);
  $("insp-uptime").textContent = fmtUptime(n.uptime_s);
  $("insp-age").textContent = `${fmtAge(n.age_s)} ago`;
}

function selectNode(n, { focus = false } = {}) {
  S.sel = n ? n.public_id : null;
  globe.setSelected(n || null);
  if (n && focus) globe.focusOn(n);
  for (const row of $("community-list").querySelectorAll(".crow")) {
    const on = row.dataset.id === S.sel;
    row.classList.toggle("sel", on);
    row.setAttribute("aria-pressed", on ? "true" : "false");
  }
  renderInspector();
}

/* ───────────────────────── endpoint bar + drawer ───────────────────────── */

const EP = {
  ws: { url: WS_URL, hint: "Paste this wherever a wallet, app or agent asks for a server address." },
  auto: { url: NETWORK_URL, hint: "A JSON list of healthy relays. The Challenger SDK reads it, picks the fastest and fails over on its own." },
};

function renderEndpoint() {
  const { url, hint } = EP[S.epMode];
  const i = url.indexOf("://") + 3;
  $("public-endpoint-url").replaceChildren(el("span", "scheme", url.slice(0, i)), document.createTextNode(url.slice(i)));
  $("ep-hint").textContent = hint;
  for (const tab of $("ep-tabs").querySelectorAll("[role=tab]")) {
    const on = tab.dataset.ep === S.epMode;
    tab.setAttribute("aria-selected", on ? "true" : "false");
    tab.tabIndex = on ? 0 : -1;
    if (on) $("ep-panel").setAttribute("aria-labelledby", tab.id);
  }
}

function renderSnippet() {
  $("sdk-snippet").textContent = `import { createAutoClient } from "https://light.lukejudges.com/embed/challenger-xrpl.js";

const client = await createAutoClient({
  networkUrl: "${NETWORK_URL}",
  autoLocal: true, // prefers ws://127.0.0.1:6006 when a local node is running
});

const balance = await client.getXrpBalance("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh");`;
}

function flash(btn, text, restore) {
  btn.textContent = text;
  btn.classList.add("done");
  clearTimeout(btn._t);
  btn._t = setTimeout(() => {
    btn.textContent = restore;
    btn.classList.remove("done");
  }, 1600);
}

function wireUi() {
  const tabs = [...$("ep-tabs").querySelectorAll("[role=tab]")];
  for (const tab of tabs) {
    tab.addEventListener("click", () => {
      S.epMode = tab.dataset.ep;
      renderEndpoint();
    });
    tab.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
      e.preventDefault();
      const next = tabs[(tabs.indexOf(tab) + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
      S.epMode = next.dataset.ep;
      renderEndpoint();
      next.focus();
    });
  }

  $("btn-copy-endpoint").addEventListener("click", async () => {
    const url = EP[S.epMode].url;
    if (await copyText(url)) {
      flash($("btn-copy-endpoint"), "Copied", "Copy URL");
      showToast(`Copied ${url}`);
    } else {
      showToast("Copy was blocked. Select the URL and copy it by hand.", true);
    }
  });

  $("btn-copy-code").addEventListener("click", async () => {
    if (await copyText($("sdk-snippet").textContent)) flash($("btn-copy-code"), "Copied", "Copy snippet");
    else showToast("Copy was blocked. Select the snippet and copy it by hand.", true);
  });

  const btnCloseSt = $("btn-st-close");
  if (btnCloseSt) {
    btnCloseSt.addEventListener("click", () => {
      const stage = $("speedtest-stage");
      if (stage) stage.hidden = true;
    });
  }

  async function runVisualSpeedtest() {
    const stage = $("speedtest-stage");
    const arcEl = $("st-arc");
    const dotEl = $("st-dot");
    const msEl = $("st-ms-num");
    const phaseEl = $("st-phase");
    const barsEl = $("st-bars");
    if (!stage || !arcEl || !dotEl || !msEl || !phaseEl || !barsEl) {
      await loadManifest();
      await probeAll(true);
      return;
    }

    stage.hidden = false;
    phaseEl.textContent = "Discovering relays…";
    msEl.textContent = "—";
    const ARC_LEN = 251.2;
    const setGaugeFrac = (frac) => {
      const f = clamp(frac, 0.03, 0.98);
      arcEl.style.strokeDashoffset = String((ARC_LEN * (1 - f)).toFixed(1));
      // Angle goes from PI (left, 30,106) to 0 (right, 190,106) around center (110,106), R=80
      const ang = Math.PI * (1 - f);
      dotEl.setAttribute("cx", (110 + 80 * Math.cos(ang)).toFixed(1));
      dotEl.setAttribute("cy", (106 - 80 * Math.sin(ang)).toFixed(1));
    };
    const rttToFrac = (rttMs) => {
      if (!Number.isFinite(rttMs)) return 0.04;
      // 15ms -> 0.96, 88ms -> 0.78, 150ms -> 0.64, 300ms -> 0.36, 550ms -> 0.12
      return clamp(1 - (Math.max(0, rttMs - 10) / 420) * 0.84, 0.10, 0.96);
    };
    setGaugeFrac(0.05);

    await loadManifest();
    const pool = [];
    if (S.simLocal) pool.push(SIM_LOCAL);
    pool.push(...S.relays);
    if (S.simRelays) pool.push(...SIM_RELAYS);

    const rowMap = new Map();
    barsEl.replaceChildren(
      ...pool.map((n) => {
        const row = el("div", "st-bar-row probing");
        const name = el("span", "st-bar-name", n.id);
        const track = el("div", "st-bar-track");
        const fill = el("div", "st-bar-fill");
        track.append(fill);
        const val = el("span", "st-bar-val", "…");
        row.append(name, track, val);
        rowMap.set(n.id, { row, fill, val });
        return row;
      })
    );

    phaseEl.textContent = `Racing ${pool.length} global relays…`;
    let sweepRaf = 0;
    let sweepT = 0;
    let currentFrac = 0.05;
    const sweepTick = () => {
      sweepT += 0.11;
      currentFrac = 0.22 + 0.56 * (0.5 + 0.5 * Math.sin(sweepT));
      setGaugeFrac(currentFrac);
      sweepRaf = requestAnimationFrame(sweepTick);
    };
    sweepRaf = requestAnimationFrame(sweepTick);

    let fastestSoFar = Infinity;
    const results = await Promise.all(
      pool.map(async (n) => {
        await probeNode(n);
        const res = await probeNode(n);
        const ui = rowMap.get(n.id);
        if (ui) {
          ui.row.classList.remove("probing");
          if (res.reachable && Number.isFinite(res.rttMs)) {
            const pct = clamp(100 - (res.rttMs / 550) * 85, 14, 98);
            ui.fill.style.width = `${pct.toFixed(0)}%`;
            ui.val.textContent = `${res.rttMs} ms`;
            if (res.rttMs > 220) ui.row.classList.add("slow");
            if (res.rttMs < fastestSoFar) {
              fastestSoFar = res.rttMs;
              msEl.textContent = String(res.rttMs);
            }
          } else {
            ui.row.classList.add("fail");
            ui.val.textContent = "—";
          }
        }
        return res;
      })
    );

    cancelAnimationFrame(sweepRaf);
    results.sort((a, b) => {
      if ((a.tier === "local") !== (b.tier === "local")) return a.tier === "local" ? -1 : 1;
      if (a.reachable !== b.reachable) return a.reachable ? -1 : 1;
      return a.rttMs - b.rttMs;
    });
    S.ranked = results;
    const prim = primaryLive();
    const p = prim && results.find((n) => n.id === prim.id);
    if (p) {
      S.rttHist.push(p.reachable ? p.rttMs : null);
      if (S.rttHist.length > RTT_SLOTS) S.rttHist.shift();
    }
    renderRouting();

    const best = pickBest();
    if (best && Number.isFinite(best.rttMs)) {
      const w = rowMap.get(best.id);
      if (w) w.row.classList.add("winner");
      msEl.textContent = String(best.rttMs);
      phaseEl.textContent = `Fastest · ${best.id}`;
      // Smoothly glide gauge from currentFrac to target winning score
      const targetFrac = rttToFrac(best.rttMs);
      const startFrac = currentFrac;
      const t0 = performance.now();
      const glide = (now) => {
        const u = clamp((now - t0) / 380, 0, 1);
        const ease = 1 - Math.pow(1 - u, 3);
        setGaugeFrac(startFrac + (targetFrac - startFrac) * ease);
        if (u < 1) requestAnimationFrame(glide);
      };
      requestAnimationFrame(glide);
      log(`Speedtest · ${best.id} ${best.rttMs} ms`, "ok");
      showToast(`Fastest route: ${best.id} · ${best.rttMs} ms`);
    } else {
      setGaugeFrac(0.04);
      msEl.textContent = "—";
      phaseEl.textContent = "No relay answered";
      showToast("No relay reachable from this browser", true);
    }
  }

  $("btn-find-fastest").addEventListener("click", async () => {
    const b = $("btn-find-fastest");
    b.disabled = true;
    b.textContent = "Testing…";
    try {
      await runVisualSpeedtest();
    } finally {
      b.disabled = false;
      b.textContent = "Re-test speed";
    }
  });

  const simRelays = $("btn-sim-relays");
  const simLocal = $("btn-sim-local");
  const syncSim = () => {
    simRelays.textContent = `Multi-region relays: ${S.simRelays ? "On" : "Off"}`;
    simRelays.setAttribute("aria-pressed", String(S.simRelays));
    simLocal.textContent = `Local node 127.0.0.1:6006: ${S.simLocal ? "On" : "Off"}`;
    simLocal.setAttribute("aria-pressed", String(S.simLocal));
  };
  simRelays.addEventListener("click", () => {
    S.simRelays = !S.simRelays;
    if (!S.simRelays) for (const r of SIM_RELAYS) S.penalties.delete(r.id);
    log(`Simulated multi-region relays ${S.simRelays ? "added" : "removed"}`, "warn");
    syncSim();
    probeAll(false);
  });
  simLocal.addEventListener("click", () => {
    S.simLocal = !S.simLocal;
    if (!S.simLocal) S.penalties.delete(SIM_LOCAL.id);
    log(`Simulated local node ${S.simLocal ? "added" : "removed"}`, "warn");
    syncSim();
    probeAll(false);
  });
  $("btn-test-failover").addEventListener("click", async () => {
    if (!S.simRelays) {
      S.simRelays = true;
      syncSim();
      log("Simulated multi-region relays added for failover test", "warn");
      await probeAll(false);
    }
    triggerFailover();
  });

  $("community-list").addEventListener("click", (e) => {
    const row = e.target.closest(".crow");
    if (!row) return;
    const n = S.nodeById.get(row.dataset.id);
    if (!n) return;
    if (S.sel === n.public_id) selectNode(null);
    else selectNode(n, { focus: true });
  });
  $("btn-show-all").addEventListener("click", () => {
    S.showAll = !S.showAll;
    if (!S.showAll) $("community-list").scrollTop = 0;
    renderCommunity();
  });

  initContributeMesh();
}

/* ───────────────────────── contribute to mesh (WebRTC + Native Relay) ───────────────────────── */

const SIGNAL_URL = "https://challenger.lukejudges.com/api/mesh/signal";
const REGISTER_URL = "https://challenger.lukejudges.com/api/mesh/register";

function initContributeMesh() {
  const btnCopyCmd = $("btn-copy-relay-cmd");
  const cmdEl = $("native-relay-cmd");
  const stopEl = $("native-relay-stop");
  const btnOsUnix = $("btn-os-unix");
  const btnOsWin = $("btn-os-win");
  const inpLabel = $("inp-relay-label");
  const selRegion = $("sel-relay-region");

  let relayOs = /Windows/i.test(navigator.userAgent || "") ? "win" : "unix";

  function sanitizeShellVal(v) {
    return String(v || "").replace(/[^A-Za-z0-9 ._:-]/g, "").trim().slice(0, 40);
  }

  function renderRelayCommand() {
    const label = sanitizeShellVal(inpLabel ? inpLabel.value : "");
    const region = selRegion ? selRegion.value : "community";
    if (btnOsUnix) btnOsUnix.setAttribute("aria-pressed", String(relayOs === "unix"));
    if (btnOsWin) btnOsWin.setAttribute("aria-pressed", String(relayOs === "win"));

    if (relayOs === "win") {
      const envParts = [];
      if (label) envParts.push(`$env:CHALLENGER_LABEL="${label}"`);
      if (region && region !== "community") envParts.push(`$env:CHALLENGER_REGION="${region}"`);
      const prefix = envParts.length ? envParts.join("; ") + "; " : "";
      if (cmdEl) cmdEl.textContent = `${prefix}irm https://challenger.lukejudges.com/install-relay.ps1 | iex`;
      if (stopEl) stopEl.textContent = `$env:CHALLENGER_STOP="1"; irm https://challenger.lukejudges.com/install-relay.ps1 | iex`;
    } else {
      const envParts = [];
      if (label) envParts.push(`CHALLENGER_LABEL="${label}"`);
      if (region && region !== "community") envParts.push(`CHALLENGER_REGION=${region}`);
      const envPrefix = envParts.length ? envParts.join(" ") + " " : "";
      if (cmdEl) cmdEl.textContent = `curl -fsSL https://challenger.lukejudges.com/install-relay.sh | ${envPrefix}bash`;
      if (stopEl) stopEl.textContent = `curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --stop`;
    }
  }

  if (btnOsUnix) btnOsUnix.addEventListener("click", () => { relayOs = "unix"; renderRelayCommand(); });
  if (btnOsWin) btnOsWin.addEventListener("click", () => { relayOs = "win"; renderRelayCommand(); });
  if (inpLabel) inpLabel.addEventListener("input", renderRelayCommand);
  if (selRegion) selRegion.addEventListener("change", renderRelayCommand);
  renderRelayCommand();

  if (btnCopyCmd && cmdEl) {
    btnCopyCmd.addEventListener("click", () => copyText(cmdEl.textContent.trim(), btnCopyCmd));
  }
  const btnCopyStop = $("btn-copy-stop-cmd");
  if (btnCopyStop && stopEl) {
    btnCopyStop.addEventListener("click", () => copyText(stopEl.textContent.trim(), btnCopyStop));
  }

  const formReg = $("form-reg-relay");
  const inpUrl = $("inp-reg-url");
  const regStatus = $("reg-status");
  if (formReg && inpUrl && regStatus) {
    formReg.addEventListener("submit", async (e) => {
      e.preventDefault();
      const url = inpUrl.value.trim();
      if (!url) return;
      regStatus.className = "contrib-status";
      regStatus.textContent = "Verifying live Mainnet UNL & peer health…";
      try {
        const r = await fetch(REGISTER_URL, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url, region: "community" }),
        });
        const j = await r.json().catch(() => ({}));
        if (!r.ok || !j.ok) throw new Error(j.error || `HTTP ${r.status}`);
        regStatus.className = "contrib-status ok";
        regStatus.textContent = `Registered ${j.id} · ${j.peers} peers · ledger #${fmtInt(j.latest_ledger_seq)}`;
        inpUrl.value = "";
        showToast(`Community relay ${j.id} verified and listed`);
        await loadManifest();
        await probeAll(false);
      } catch (err) {
        regStatus.className = "contrib-status err";
        regStatus.textContent = `Verification failed: ${err.message}`;
      }
    });
  }

  // Browser 1-Click WebRTC Edge Peer (opt-in with Disclosures & ToS, max 4 peers, 25 MB/hr cap)
  const btnEdge = $("btn-edge-toggle");
  const edgeLed = $("edge-led");
  const edgePeersEl = $("edge-peers");
  const edgeSwarmEl = $("edge-swarm");
  const edgeServedEl = $("edge-served");
  const edgeStatusEl = $("edge-status");
  const tosBox = $("edge-tos-box");
  const chkTos = $("chk-edge-tos");
  const btnConfirm = $("btn-edge-confirm");
  const btnCancel = $("btn-edge-cancel");
  const liveWrap = $("edge-live-wrap");
  if (!btnEdge) return;

  const TOS_KEY = "challenger_relay_tos_v1";
  const hasAcceptedTos = () => {
    try { return localStorage.getItem(TOS_KEY) === "1"; } catch { return false; }
  };
  const saveAcceptedTos = () => {
    try { localStorage.setItem(TOS_KEY, "1"); } catch { /* ignore */ }
  };

  if (chkTos && btnConfirm) {
    chkTos.addEventListener("change", () => {
      btnConfirm.disabled = !chkTos.checked;
    });
  }
  if (btnCancel && tosBox) {
    btnCancel.addEventListener("click", () => {
      tosBox.hidden = true;
      if (chkTos) chkTos.checked = false;
      if (btnConfirm) btnConfirm.disabled = true;
    });
  }
  if (btnConfirm && tosBox) {
    btnConfirm.addEventListener("click", () => {
      if (chkTos && !chkTos.checked) return;
      saveAcceptedTos();
      tosBox.hidden = true;
      startEdge();
    });
  }

  const MAX_PEERS = 4;
  const MAX_BYTES_HR = 25 * 1024 * 1024;
  const MAX_PROOF_REQ_MIN = 30;
  const ICE_CFG = { iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }] };

  const edge = {
    on: false,
    peerId: null,
    conns: new Map(), // remoteId -> { pc, dc }
    proofCache: new Map(), // `${ledger_hash}:${key}:${map_type}` -> { ts, path_hex, ledger_header_hex }
    reqTimes: [],
    pendingPc: null,
    pendingDc: null,
    pollTimer: null,
    gossipTimer: null,
    servedCount: 0,
    bytesSent: 0,
    hourStart: Date.now(),
    onlineSwarm: 0,
  };

  function cacheProofEntry(k, entry) {
    if (edge.proofCache.size >= 128) {
      const oldest = edge.proofCache.keys().next().value;
      if (oldest) edge.proofCache.delete(oldest);
    }
    edge.proofCache.set(k, { ...entry, ts: Date.now() });
  }

  function randHex(len = 24) {
    const b = new Uint8Array(len / 2);
    crypto.getRandomValues(b);
    return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  }

  function renderEdge(msg) {
    const openCount = [...edge.conns.values()].filter((c) => c.dc && c.dc.readyState === "open").length;
    edgePeersEl.textContent = `${openCount} / ${MAX_PEERS}`;
    edgeSwarmEl.textContent = `${edge.onlineSwarm} online`;
    const kb = (edge.bytesSent / 1024).toFixed(edge.bytesSent > 10240 ? 0 : 1);
    edgeServedEl.textContent = `${edge.servedCount} · ${kb} KB`;
    btnEdge.textContent = edge.on ? "Stop Relay" : "Join Mesh Relay";
    btnEdge.classList.toggle("active", edge.on);
    edgeLed.className = `led ${edge.on ? (openCount > 0 ? "ok" : "warn") : ""}`;
    if (liveWrap) liveWrap.hidden = !edge.on;
    if (msg && edgeStatusEl) edgeStatusEl.textContent = msg;
  }

  async function sigPost(payload) {
    const r = await fetch(SIGNAL_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.ok) throw new Error(j.error || `HTTP ${r.status}`);
    if (Number.isFinite(j.online_peers)) edge.onlineSwarm = j.online_peers;
    return j;
  }

  function waitIceGather(pc) {
    return new Promise((resolve) => {
      if (pc.iceGatheringState === "complete") return resolve();
      const done = () => {
        pc.removeEventListener("icegatheringstatechange", onState);
        clearTimeout(tm);
        resolve();
      };
      const onState = () => { if (pc.iceGatheringState === "complete") done(); };
      const tm = setTimeout(done, 2500);
      pc.addEventListener("icegatheringstatechange", onState);
    });
  }

  function attachChannel(remoteId, pc, dc) {
    edge.conns.set(remoteId, { pc, dc });
    dc.onopen = () => {
      renderEdge(`Connected to ${edge.conns.size} edge peer${edge.conns.size === 1 ? "" : "s"} · 25 MB/hr cap`);
      sendGossipTo(dc);
    };
    dc.onmessage = (ev) => {
      if (typeof ev.data !== "string" || ev.data.length > 16384) return;
      try {
        const m = JSON.parse(ev.data);
        if (m.type === "ping") {
          sendJson(dc, { type: "pong", seq: S.seq || 0 });
        } else if (m.type === "proof_req" && typeof m.id === "string" && typeof m.ledger_hash === "string" && typeof m.key === "string") {
          const now = Date.now();
          edge.reqTimes = edge.reqTimes.filter((t) => now - t < 60_000);
          if (edge.reqTimes.length >= MAX_PROOF_REQ_MIN) return;
          edge.reqTimes.push(now);
          const ck = `${m.ledger_hash}:${m.key}:${m.map_type || "state"}`;
          const hit = edge.proofCache.get(ck);
          if (hit && now - hit.ts < 90_000) {
            sendJson(dc, {
              type: "proof_res",
              id: m.id,
              ledger_hash: m.ledger_hash,
              key: m.key,
              map_type: m.map_type || "state",
              ledger_header_hex: hit.ledger_header_hex || null,
              path_hex: hit.path_hex || [],
              from_edge_peer: true,
            });
          }
        } else if (m.type === "proof_share" && typeof m.ledger_hash === "string" && typeof m.key === "string" && Array.isArray(m.path_hex) && m.path_hex.length <= 64) {
          cacheProofEntry(`${m.ledger_hash}:${m.key}:${m.map_type || "state"}`, {
            ledger_header_hex: typeof m.ledger_header_hex === "string" ? m.ledger_header_hex : null,
            path_hex: m.path_hex,
          });
        }
      } catch { /* ignore malformed peer frames */ }
    };
    const cleanup = () => {
      edge.conns.delete(remoteId);
      try { pc.close(); } catch { /* ignore */ }
      renderEdge(edge.on ? "Listening for nearby browser peers…" : "Stopped");
    };
    dc.onclose = cleanup;
    pc.onconnectionstatechange = () => {
      if (["failed", "closed", "disconnected"].includes(pc.connectionState)) cleanup();
    };
  }

  function sendJson(dc, obj) {
    if (!dc || dc.readyState !== "open") return false;
    const now = Date.now();
    if (now - edge.hourStart > 3600_000) {
      edge.hourStart = now;
      edge.bytesSent = 0;
    }
    const raw = JSON.stringify(obj);
    if (edge.bytesSent + raw.length > MAX_BYTES_HR) {
      renderEdge("Paused · 25 MB/hr bandwidth cap reached");
      return false;
    }
    try {
      dc.send(raw);
      edge.bytesSent += raw.length;
      edge.servedCount += 1;
      renderEdge();
      return true;
    } catch {
      return false;
    }
  }

  function sendGossipTo(dc) {
    if (!S.seq) return;
    sendJson(dc, { type: "ledger_head", seq: S.seq, quorum: S.net.quorum || 28, unl: S.net.unl || 35 });
  }

  async function tryPairOnce() {
    if (!edge.on || document.hidden || edge.conns.size >= MAX_PEERS) return;
    try {
      // First poll mailbox for any answers to our waiting offer
      const polled = await sigPost({ action: "poll", peer_id: edge.peerId });
      if (Array.isArray(polled.answers) && polled.answers.length && edge.pendingPc) {
        const ans = polled.answers[0];
        const pc = edge.pendingPc;
        const dc = edge.pendingDc;
        edge.pendingPc = null;
        edge.pendingDc = null;
        await pc.setRemoteDescription({ type: "answer", sdp: ans.answer_sdp });
        attachChannel(ans.from_id, pc, dc);
        return;
      }

      if (edge.pendingPc) {
        renderEdge(`Waiting in anonymous swarm (${edge.onlineSwarm} online)…`);
        return;
      }

      // Create fresh offer and try to join/match
      const pc = new RTCPeerConnection(ICE_CFG);
      const dc = pc.createDataChannel("challenger-mesh");
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      await waitIceGather(pc);
      const joined = await sigPost({
        action: "join",
        peer_id: edge.peerId,
        offer_sdp: pc.localDescription?.sdp || "",
      });

      if (joined.matched && joined.offer_sdp && joined.remote_id) {
        // Matched with an existing waiting peer — close our unused offer PC and answer theirs
        try { pc.close(); } catch { /* ignore */ }
        const apc = new RTCPeerConnection(ICE_CFG);
        apc.ondatachannel = (ev) => attachChannel(joined.remote_id, apc, ev.channel);
        await apc.setRemoteDescription({ type: "offer", sdp: joined.offer_sdp });
        const answer = await apc.createAnswer();
        await apc.setLocalDescription(answer);
        await waitIceGather(apc);
        await sigPost({
          action: "answer",
          peer_id: edge.peerId,
          to_id: joined.remote_id,
          answer_sdp: apc.localDescription?.sdp || "",
        });
        renderEdge(`Connecting to anonymous peer (${edge.onlineSwarm} online)…`);
      } else {
        edge.pendingPc = pc;
        edge.pendingDc = dc;
        renderEdge(`Ready · waiting for browser peers (${edge.onlineSwarm} online)`);
      }
    } catch (err) {
      renderEdge(`Signaling retry: ${err.message}`);
    }
  }

  function stopEdge() {
    edge.on = false;
    clearInterval(edge.pollTimer);
    clearInterval(edge.gossipTimer);
    edge.pollTimer = null;
    edge.gossipTimer = null;
    if (edge.pendingPc) {
      try { edge.pendingPc.close(); } catch { /* ignore */ }
      edge.pendingPc = null;
      edge.pendingDc = null;
    }
    for (const { pc } of edge.conns.values()) {
      try { pc.close(); } catch { /* ignore */ }
    }
    edge.conns.clear();
    if (edge.peerId) {
      const pid = edge.peerId;
      edge.peerId = null;
      sigPost({ action: "leave", peer_id: pid }).catch(() => {});
    }
    renderEdge("Idle · 25 MB/hr cap · 30 req/min limit");
  }

  async function startEdge() {
    if (typeof RTCPeerConnection === "undefined") {
      renderEdge("WebRTC not supported in this browser.");
      return;
    }
    edge.on = true;
    edge.peerId = randHex(24);
    edge.servedCount = 0;
    edge.bytesSent = 0;
    edge.hourStart = Date.now();
    renderEdge("Joining anonymous WebRTC swarm…");
    log("Browser Edge Peer enabled (ephemeral ID · max 4 peers · 25 MB/hr cap)", "ok");
    await tryPairOnce();
    edge.pollTimer = setInterval(tryPairOnce, 6000);
    edge.gossipTimer = setInterval(() => {
      if (!edge.on || document.hidden) return;
      for (const { dc } of edge.conns.values()) sendGossipTo(dc);
    }, 4000);
  }

  btnEdge.addEventListener("click", () => {
    if (edge.on) {
      stopEdge();
    } else if (hasAcceptedTos()) {
      startEdge();
    } else if (tosBox) {
      tosBox.hidden = !tosBox.hidden;
    } else {
      startEdge();
    }
  });
  window.addEventListener("pagehide", () => { if (edge.on) stopEdge(); });
  document.addEventListener("visibilitychange", () => {
    if (edge.on && document.hidden) renderEdge("Paused while tab is hidden");
    else if (edge.on && !document.hidden) renderEdge();
  });
}

/* ───────────────────────── boot ───────────────────────── */

let globe = null;
let _hostEl = null;

function isMeshActive() {
  if (document.hidden) return false;
  if (_hostEl && _hostEl.offsetParent === null) return false;
  return true;
}

function every(fn, ms) {
  const run = async () => {
    if (isMeshActive()) {
      try {
        await fn();
      } catch {
        /* each loop reports its own failures */
      }
    }
    setTimeout(run, ms);
  };
  setTimeout(run, ms);
}

async function boot() {
  wireUi();
  renderEndpoint();
  renderSnippet();
  renderTape();

  globe = createGlobe($("globe"), $("inst-wrap"), {
    onHover(n) {
      S.hover = n;
      renderInspector();
    },
    onSelect(n) {
      selectNode(n && S.sel === n.public_id ? null : n);
    },
    onStep(dir) {
      const live = liveNodes();
      if (!live.length) return;
      const i = live.findIndex((n) => n.public_id === S.sel);
      const next = live[(i + dir + live.length) % live.length] || live[0];
      selectNode(i < 0 ? live[0] : next, { focus: true });
    },
    onHud(az, elev) {
      $("hud-az").textContent = `${az.toFixed(1).padStart(5, "0")}°`;
      $("hud-el").textContent = `${elev >= 0 ? "+" : "−"}${Math.abs(elev).toFixed(1).padStart(4, "0")}°`;
      $("hud-t").textContent = S.seqAt ? `T+${((performance.now() - S.seqAt) / 1000).toFixed(1)}s` : "T+ —";
    },
  });

  loadFleet();
  await loadManifest();
  pollHealth();
  await probeAll(false);
  const best = pickBest();
  if (best) log(`Route · ${best.id} ${best.rttMs} ms`, "ok");

  every(pollHealth, POLL.health);
  every(() => probeAll(false), POLL.rtt);
  every(loadFleet, POLL.fleet);
  every(loadManifest, POLL.manifest);
}

let _booted = false;

export async function mountMeshInShadow(hostEl) {
  if (!hostEl || _booted) return;
  _booted = true;
  _hostEl = hostEl;
  const resp = await fetch("./mesh-lab.html?v=19", { cache: "no-store" });
  const html = await resp.text();
  const doc = new DOMParser().parseFromString(html, "text/html");
  const rawCss = doc.querySelector("style")?.textContent || "";
  // Scope :root and body rules to :host and bind to Light Dashboard's active theme tokens
  const scopedCss =
    rawCss
      .replace(/:root\s*\{/g, ":host {")
      .replace(/\bbody\s*\{/g, ":host {") +
    `\n:host {
      display: block;
      --topbar: 0px;
      --bg: var(--white, #0D0C0B);
      --bg2: var(--gray-100, #131210);
      --ink: var(--black, #F3EFE6);
      --ink2: var(--lilac-400, #CBC5B9);
      --muted: var(--gray-400, #9C948A);
      --ok: var(--green-400, #2EE898);
      --warn: var(--yellow-400, #FFB23E);
      --err: var(--red-400, #FF5240);
      background: transparent;
      color: var(--ink);
      font-family: var(--body);
      font-size: 15px;
      line-height: 1.55;
      overflow-x: clip;
    }
    .topbar { display: none !important; }
    .sheet { max-width: none !important; width: 100%; padding: 0 0 40px !important; }
    .split { grid-template-columns: minmax(0, 1fr) minmax(0, 1.05fr); }
    .page { padding-top: 4px; }\n`;

  const shadow = hostEl.shadowRoot || hostEl.attachShadow({ mode: "open" });
  const styleEl = document.createElement("style");
  styleEl.textContent = scopedCss;
  const mainEl = doc.querySelector("main") || doc.body;
  const clone = document.importNode(mainEl, true);
  shadow.replaceChildren(styleEl, clone);
  _root = shadow;
  await boot();
}

// Standalone page mode (/mesh or /mesh-lab.html): auto-boot immediately
if (document.getElementById("public-endpoint-url")) {
  _booted = true;
  boot();
}
