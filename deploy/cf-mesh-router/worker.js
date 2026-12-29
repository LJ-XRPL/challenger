// Challenger Mesh Global Edge Geo-Router (Cloudflare Worker)
// Routes wss://mesh.challenger.sh & https://mesh.challenger.sh dynamically across
// core + verified community light relays from /network.json using an online
// contextual-bandit (Mini-Jev linear UCB + EWMA RTT/error tracker + Haversine geo).

const MANIFEST_URL = "https://challenger.sh/network.json";
const MANIFEST_TTL_MS = 15_000;
const MANIFEST_TIMEOUT_MS = 5_000;
const MANIFEST_INFLIGHT_MAX_MS = 10_000;

// Mini-Jev contextual-bandit hyperparameters (ported from xrpl-light-relay/src/peer_model.rs)
const EWMA_ALPHA = 0.25;
const SGD_LR = 0.05;
const L2_DECAY = 0.002;
const UCB_ALPHA = 0.04;

// Approximate geographic centroids for named regions when lat/lon aren't explicitly provided.
const REGION_COORDS = {
  "eu": [50.11, 8.68],
  "eu-central": [50.11, 8.68],
  "eu-west": [51.51, -0.13],
  "us-east": [39.04, -77.49],
  "us-west": [45.52, -122.68],
  "apac": [1.35, 103.82],
  "ap-southeast": [1.35, 103.82],
  "ap-northeast": [35.68, 139.69],
  "gcc": [25.20, 55.27],
  "me": [25.20, 55.27],
  "sa": [-23.55, -46.63],
  "af": [-26.20, 28.05],
};

// Safety-net core relays used if /network.json is temporarily unreachable.
const FALLBACK_NODES = [
  { id: "eu-relayer", url: "https://eu-origin.light.lukejudges.com", region: "eu-central", tier: "free", kind: "relay", healthy: true, peers: 10, clients: 0, latest_ledger_seq: 0, lat: 50.11, lon: 8.68 },
  { id: "us-east-relayer", url: "https://us-east.light.lukejudges.com", region: "us-east", tier: "free", kind: "relay", healthy: true, peers: 10, clients: 0, latest_ledger_seq: 0, lat: 39.04, lon: -77.49 },
  { id: "us-west-relayer", url: "https://us-west.light.lukejudges.com", region: "us-west", tier: "free", kind: "relay", healthy: true, peers: 10, clients: 0, latest_ledger_seq: 0, lat: 45.52, lon: -122.68 },
  { id: "apac-relayer", url: "https://apac.light.lukejudges.com", region: "apac", tier: "free", kind: "relay", healthy: true, peers: 10, clients: 0, latest_ledger_seq: 0, lat: 1.35, lon: 103.82 },
  { id: "gcc-relayer", url: "https://gcc.lukejudges.com", region: "gcc", tier: "free", kind: "relay", healthy: true, peers: 10, clients: 0, latest_ledger_seq: 0, lat: 25.20, lon: 55.27 },
];

// Isolate-local manifest cache + online Mini-Jev bandit state.
let cachedNodes = FALLBACK_NODES;
let cachedAt = 0;
let manifestInFlight = null;
let manifestInFlightStartedAt = 0;

// [bias, normGeoDist, normRttEwma, normLag, errEwma, loadRatio]
const banditWeights = [0.25, -1.40, -0.55, -0.80, -1.20, -0.20];
const RELAY_STATS_MAX = 256;
const relayStats = new Map();

function clamp(v, lo, hi) {
  return v < lo ? lo : v > hi ? hi : v;
}

function haversineKm(lat1, lon1, lat2, lon2) {
  const toRad = Math.PI / 180;
  const dLat = (lat2 - lat1) * toRad;
  const dLon = (lon2 - lon1) * toRad;
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(lat1 * toRad) * Math.cos(lat2 * toRad) * Math.sin(dLon / 2) ** 2;
  return 6371 * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

function canonicalOriginKey(url) {
  if (typeof url !== "string" || !url.startsWith("https://")) return null;
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "https:") return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

function nodeCoords(node) {
  if (typeof node.lat === "number" && typeof node.lon === "number" && Number.isFinite(node.lat) && Number.isFinite(node.lon)) {
    return [node.lat, node.lon];
  }
  const reg = String(node.region || "").toLowerCase();
  if (Object.hasOwn(REGION_COORDS, reg)) return REGION_COORDS[reg];
  for (const [k, coords] of Object.entries(REGION_COORDS)) {
    if (reg.startsWith(k)) return coords;
  }
  return [50.11, 8.68]; // default EU centroid
}

// Major Cloudflare PoP (IATA colo) coordinates. Because the Worker opens the upstream
// connection FROM the executing PoP, routing by PoP location avoids cross-continent hairpins
// (e.g. a UAE user landing in CDG/FRA on Cloudflare Free hairpinning 5,200km back to Dubai).
const COLO_COORDS = {
  // Europe
  CDG: [49.01, 2.55], FRA: [50.03, 8.57], LHR: [51.47, -0.45], AMS: [52.31, 4.76],
  MRS: [43.44, 5.22], MAD: [40.47, -3.56], MXP: [45.63, 8.72], ZRH: [47.46, 8.55],
  VIE: [48.11, 16.57], WAW: [52.17, 20.97], ARN: [59.65, 17.92], HEL: [60.32, 24.96],
  DUB: [53.42, -6.27], BRU: [50.90, 4.48], PRG: [50.10, 14.26], CPH: [55.62, 12.66],
  OSL: [60.19, 11.10], LIS: [38.77, -9.13], ATH: [37.94, 23.94], IST: [41.26, 28.74],
  MAN: [53.35, -2.27], SOF: [42.69, 23.41], OTP: [44.57, 26.08], BCN: [41.30, 2.08],
  // Middle East / GCC
  DXB: [25.25, 55.36], AUH: [24.43, 54.65], DOH: [25.27, 51.61], BAH: [26.27, 50.63],
  KWI: [29.23, 47.97], RUH: [24.96, 46.70], JED: [21.68, 39.16], MCT: [23.59, 58.28],
  AMM: [31.72, 35.99], CAI: [30.12, 31.41],
  // North America
  IAD: [38.95, -77.45], EWR: [40.69, -74.17], ORD: [41.97, -87.91], ATL: [33.64, -84.43],
  MIA: [25.79, -80.29], DFW: [32.90, -97.04], YYZ: [43.68, -79.63], BOS: [42.36, -71.01],
  SJC: [37.36, -121.93], LAX: [33.94, -118.41], SEA: [47.45, -122.31], SFO: [37.62, -122.38],
  DEN: [39.86, -104.67], PHX: [33.43, -112.01], YVR: [49.19, -123.18], IAH: [29.98, -95.34],
  // APAC
  SIN: [1.36, 103.99], HKG: [22.31, 113.92], NRT: [35.76, 140.39], KIX: [34.43, 135.24],
  ICN: [37.46, 126.44], SYD: [-33.95, 151.18], MEL: [-37.67, 144.84], BOM: [19.09, 72.87],
  DEL: [28.56, 77.10], MAA: [12.99, 80.17], BKK: [13.69, 100.75], KUL: [2.75, 101.71],
  TPE: [25.08, 121.23], CGK: [-6.13, 106.66], MNL: [14.51, 121.02], AKL: [-37.01, 174.79],
};

function clientCoords(cf) {
  const colo = String(cf?.colo || "").toUpperCase();
  if (colo && Object.hasOwn(COLO_COORDS, colo)) {
    return COLO_COORDS[colo];
  }
  const lat = Number(cf?.latitude);
  const lon = Number(cf?.longitude);
  if (Number.isFinite(lat) && Number.isFinite(lon) && (lat !== 0 || lon !== 0)) {
    return [lat, lon];
  }
  const cont = String(cf?.continent || "").toUpperCase();
  if (cont === "NA") return [39.04, -95.0];
  if (cont === "AS" || cont === "OC") return [1.35, 103.82];
  if (cont === "SA") return [-23.55, -46.63];
  if (cont === "AF") return [-26.20, 28.05];
  return [50.11, 8.68];
}

function getOrInitStats(node, geoKm) {
  const key = canonicalOriginKey(node?.url);
  if (!key) {
    return { obs: 0, rttEwmaMs: 2000, errEwma: 1.0, badReplies: 99, lastErrAt: Date.now() };
  }
  let st = relayStats.get(key);
  if (!st) {
    // Seed initial RTT from geo-distance (~12ms per 1000km fiber) + reported telemetry.
    const reportedP50 = Number(node.rpc_telemetry?.p50_ms || node.probe_ms || 0);
    const estRtt = clamp(18 + geoKm * 0.012 + reportedP50 * 0.5, 5, 2000);
    st = {
      obs: 0,
      rttEwmaMs: estRtt,
      errEwma: 0.0,
      badReplies: 0,
      lastErrAt: 0,
    };
    if (relayStats.size >= RELAY_STATS_MAX) {
      relayStats.delete(relayStats.keys().next().value);
    }
    relayStats.set(key, st);
  }
  return st;
}

function isToxic(st, now) {
  // Auto-forgive toxicity after 120s cooldown so recovered community relays can rejoin.
  if (st.lastErrAt > 0 && now - st.lastErrAt > 120_000) {
    st.badReplies = 0;
    st.errEwma *= 0.25;
  }
  return st.badReplies >= 3 || (st.obs >= 6 && st.errEwma > 0.70);
}

function isEfficient(node, tipSeq, st, now) {
  if (!node || !node.healthy || typeof node.url !== "string" || !node.url.startsWith("https://")) {
    return false;
  }
  const seq = Number(node.latest_ledger_seq || 0);
  if (tipSeq > 0) {
    if (!isTrustedCoreOrigin(node.url) && (!Number.isFinite(seq) || seq <= 0)) {
      return false;
    }
    if (seq > 0 && seq < tipSeq - 6) {
      return false;
    }
  }
  if (Number(node.peers || 0) < 2) {
    return false;
  }
  const tel = node.rpc_telemetry;
  if (tel && Number(tel.samples || 0) >= 10) {
    const errRate = Number(tel.errors || 0) / Math.max(1, Number(tel.total || tel.samples));
    if (errRate > 0.15 || Number(tel.p95_ms || 0) > 3000) {
      return false;
    }
  }
  return !isToxic(st, now);
}

function buildFeatures(node, geoKm, tipSeq, st) {
  const normGeo = clamp(geoKm / 10_000, 0, 1.5);
  const normRtt = clamp(st.rttEwmaMs / 1_000, 0, 2.0);
  const lag = tipSeq > 0 && Number(node.latest_ledger_seq || 0) > 0
    ? Math.max(0, tipSeq - Number(node.latest_ledger_seq))
    : 0;
  const normLag = clamp(lag / 5.0, 0, 1.0);
  const maxClients = !isTrustedCoreOrigin(node.url) ? 500 : 50_000;
  const loadRatio = clamp(Number(node.clients || 0) / maxClients, 0, 1.0);
  return [1.0, normGeo, normRtt, normLag, st.errEwma, loadRatio];
}

function dot(w, x) {
  let s = 0;
  for (let i = 0; i < w.length; i++) s += w[i] * x[i];
  return s;
}

function scoreNode(x, st) {
  const exploit = dot(banditWeights, x);
  const explore = UCB_ALPHA / Math.sqrt(st.obs + 1);
  const penalty = st.badReplies > 0 ? 0.12 * st.badReplies : 0;
  return exploit + explore - penalty;
}

function updateBandit(nodeOrUrl, x, reward, rttMs, ok) {
  const key =
    typeof nodeOrUrl === "string"
      ? canonicalOriginKey(nodeOrUrl)
      : canonicalOriginKey(nodeOrUrl?.url);
  if (!key) return;
  const st = relayStats.get(key);
  if (!st) return;
  st.obs += 1;
  if (ok) {
    st.rttEwmaMs = (1 - EWMA_ALPHA) * st.rttEwmaMs + EWMA_ALPHA * clamp(rttMs, 1, 5000);
    st.errEwma = (1 - EWMA_ALPHA) * st.errEwma;
    st.badReplies = 0;
  } else {
    st.errEwma = (1 - EWMA_ALPHA) * st.errEwma + EWMA_ALPHA;
    st.badReplies += 1;
    st.lastErrAt = Date.now();
  }
  const pred = dot(banditWeights, x);
  const err = clamp(reward - pred, -2, 2);
  for (let i = 0; i < banditWeights.length; i++) {
    banditWeights[i] = clamp(
      banditWeights[i] * (1 - L2_DECAY) + SGD_LR * err * x[i],
      -3,
      3
    );
  }
}

async function refreshManifest() {
  try {
    const resp = await fetch(MANIFEST_URL, {
      cf: { cacheTtl: 15, cacheEverything: true },
      headers: { "User-Agent": "challenger-mesh-edge-bandit/1" },
      signal: AbortSignal.timeout(MANIFEST_TIMEOUT_MS),
    });
    if (!resp.ok) return;
    const data = await resp.json();
    if (Array.isArray(data?.nodes) && data.nodes.length > 0) {
      cachedNodes = data.nodes.filter((n) => n && canonicalOriginKey(n.url) !== null);
      cachedAt = Date.now();
    }
  } catch {
    // Keep last good manifest or fallback nodes.
  }
}

async function getNodes(ctx) {
  const now = Date.now();
  const staleInFlight =
    manifestInFlight && now - manifestInFlightStartedAt > MANIFEST_INFLIGHT_MAX_MS;
  if (now - cachedAt > MANIFEST_TTL_MS && (!manifestInFlight || staleInFlight)) {
    // Route immediately on baked-in 5-region FALLBACK_NODES (or last manifest) with 0 ms wait,
    // and refresh /network.json asynchronously in the background.
    manifestInFlightStartedAt = now;
    const p = refreshManifest().finally(() => {
      if (manifestInFlight === p) {
        manifestInFlight = null;
        manifestInFlightStartedAt = 0;
      }
    });
    manifestInFlight = p;
    if (ctx?.waitUntil) ctx.waitUntil(p);
  }
  return cachedNodes.length > 0 ? cachedNodes : FALLBACK_NODES;
}

function rankCandidates(nodes, cf) {
  const now = Date.now();
  const [cLat, cLon] = clientCoords(cf);
  let tipSeq = 0;
  for (const n of nodes) {
    if (!isTrustedCoreOrigin(n.url)) continue;
    const s = Number(n.latest_ledger_seq || 0);
    if (Number.isFinite(s) && s > tipSeq) tipSeq = s;
  }

  const eligible = [];
  for (const node of nodes) {
    try {
      if (!node || canonicalOriginKey(node.url) === null) continue;
      const [nLat, nLon] = nodeCoords(node);
      const geoKm = haversineKm(cLat, cLon, nLat, nLon);
      const st = getOrInitStats(node, geoKm);
      if (!isEfficient(node, tipSeq, st, now)) continue;
      const x = buildFeatures(node, geoKm, tipSeq, st);
      const score = scoreNode(x, st);
      eligible.push({ node, geoKm, x, score, st });
    } catch {
      continue;
    }
  }

  eligible.sort((a, b) => b.score - a.score);

  // Append any healthy fallback core relays at the tail as guaranteed failover.
  const seen = new Set(eligible.map((e) => canonicalOriginKey(e.node.url)).filter(Boolean));
  for (const fb of FALLBACK_NODES) {
    const fbOrigin = canonicalOriginKey(fb.url);
    if (fbOrigin && !seen.has(fbOrigin)) {
      const [nLat, nLon] = nodeCoords(fb);
      const geoKm = haversineKm(cLat, cLon, nLat, nLon);
      const st = getOrInitStats(fb, geoKm);
      const x = buildFeatures(fb, geoKm, tipSeq, st);
      eligible.push({ node: fb, geoKm, x, score: -9.0, st });
    }
  }
  return eligible;
}

function buildBoundedFailoverCandidates(ranked, { coreOnly = false, maxCommunity = 3 } = {}) {
  const out = [];
  const seenCoreOrigins = new Set();
  const seenCommunityOrigins = new Set();
  let communityCount = 0;
  for (const cand of ranked) {
    const origin = canonicalOriginKey(cand.node.url);
    if (!origin) continue;
    if (isTrustedCoreOrigin(cand.node.url)) {
      if (!seenCoreOrigins.has(origin) && seenCoreOrigins.size < TRUSTED_CORE_HOSTS.size) {
        seenCoreOrigins.add(origin);
        out.push(cand);
      }
    } else if (!coreOnly && communityCount < maxCommunity && !seenCommunityOrigins.has(origin)) {
      seenCommunityOrigins.add(origin);
      out.push(cand);
      communityCount++;
    }
  }
  return out;
}

const TRUSTED_CORE_HOSTS = new Set([
  "light.challenger.sh",
  "light.lukejudges.com",
  "eu-origin.light.lukejudges.com",
  "us-east.light.lukejudges.com",
  "us-west.light.lukejudges.com",
  "apac.light.lukejudges.com",
  "gcc.lukejudges.com",
  "challenger.sh",
  "challenger.lukejudges.com",
]);

function isTrustedCoreOrigin(baseUrl) {
  try {
    const u = new URL(baseUrl);
    if (u.protocol !== "https:" || u.port !== "") {
      return false;
    }
    return TRUSTED_CORE_HOSTS.has(u.hostname.toLowerCase());
  } catch {
    return false;
  }
}

// Isolate-local cache for daily-salted client IP hashes sent to community relays.
// Rotates automatically at UTC midnight; zero KV/DO calls and ~0ms on cache hit.
const CLIENT_HASH_CACHE_MAX = 4096;
let clientHashDay = "";
const clientHashCache = new Map();
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

async function dailyClientHash(clientIp, env) {
  const salt = env && env.EDGE_SECRET ? env.EDGE_SECRET : null;
  if (!salt) return null;

  const day = new Date().toISOString().slice(0, 10);
  if (day !== clientHashDay) {
    clientHashDay = day;
    clientHashCache.clear();
  }
  const cached = clientHashCache.get(clientIp);
  if (cached) return cached;

  const digest = await crypto.subtle.digest(
    "SHA-256",
    textEncoder.encode(`${salt}:${day}:${clientIp}`)
  );
  const bytes = new Uint8Array(digest, 0, 8);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  if (clientHashCache.size >= CLIENT_HASH_CACHE_MAX) {
    clientHashCache.delete(clientHashCache.keys().next().value);
  }
  clientHashCache.set(clientIp, hex);
  return hex;
}

async function buildForwardHeaders(request, env, baseUrl) {
  const h = new Headers(request.headers);
  // Always strip spoofable internal headers before conditionally setting them.
  h.delete("X-Challenger-Edge-Key");
  h.delete("X-Challenger-Client-IP");
  h.delete("X-Challenger-Client-Hash");
  const clientIp = request.headers.get("CF-Connecting-IP");
  // Only forward edge auth + real client IP to our own trusted *.lukejudges.com relays
  // so EDGE_SECRET, raw user IPs, Cookies, and Authorization are never exposed to third-party community relays.
  if (isTrustedCoreOrigin(baseUrl)) {
    if (clientIp) h.set("X-Challenger-Client-IP", clientIp);
    if (env && env.EDGE_SECRET) h.set("X-Challenger-Edge-Key", env.EDGE_SECRET);
  } else {
    h.delete("X-Challenger-Key");
    h.delete("X-Challenger-Loadtest");
    h.delete("Cookie");
    h.delete("Authorization");
    h.delete("CF-Connecting-IP");
    h.delete("X-Forwarded-For");
    h.delete("True-Client-IP");
    h.delete("X-Real-IP");
    h.delete("Forwarded");
    if (clientIp) {
      const clientHash = await dailyClientHash(clientIp, env);
      if (clientHash) h.set("X-Challenger-Client-Hash", clientHash);
    }
  }
  return h;
}

function toHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out.toUpperCase();
}

const MAX_DECOMPRESSED_LEDGER_BYTES = 16 * 1024 * 1024;

async function readStreamWithLimit(stream, maxBytes) {
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
      total += chunk.byteLength;
      if (total > maxBytes) {
        await reader.cancel("decompressed size exceeds limit").catch(() => {});
        throw new Error("decompressed_size_exceeded");
      }
      chunks.push(chunk);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function decodeBinaryLedgerJS(buf) {
  if (!(buf instanceof Uint8Array)) {
    throw new Error("invalid_binary_ledger_buffer");
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let pos = 0;
  const takeU32 = () => {
    if (pos + 4 > buf.byteLength) {
      throw new Error("truncated_binary_ledger_u32");
    }
    const v = dv.getUint32(pos, true);
    pos += 4;
    return v;
  };
  const takeSlice = (len) => {
    if (len > buf.byteLength - pos) {
      throw new Error("truncated_binary_ledger_slice");
    }
    const s = buf.subarray(pos, pos + len);
    pos += len;
    return s;
  };
  const seq = takeU32();
  const hlen = takeU32();
  const headerHex = toHex(takeSlice(hlen));
  const txCount = takeU32();
  if (txCount > Math.floor((buf.byteLength - pos) / 8)) {
    throw new Error("binary_ledger_tx_count_oob");
  }
  const transactions = [];
  for (let i = 0; i < txCount; i++) {
    const tlen = takeU32();
    const txBlob = toHex(takeSlice(tlen));
    const mlen = takeU32();
    const metaBlob = toHex(takeSlice(mlen));
    transactions.push({ tx_blob: txBlob, meta: metaBlob });
  }
  return { ledger_index: seq, header_hex: headerHex, tx_count: txCount, transactions };
}

async function handleR2ArchiveLedger(request, env, ctx, seq) {
  if (!env || !env.ARCHIVE) {
    return new Response(JSON.stringify({ error: "r2_archive_not_bound" }), {
      status: 503,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "Access-Control-Allow-Origin": "*",
      },
    });
  }
  const cache = caches.default;
  const cacheKey = new Request(`https://mesh.challenger.sh/archive/ledger/${seq}`, { method: "GET" });
  const cached = await cache.match(cacheKey);
  if (cached) {
    const hit = new Response(cached.body, cached);
    hit.headers.set("X-Challenger-Archive", "edge-cache");
    return hit;
  }

  const packSize = 1000;
  const base = Math.floor(seq / packSize) * packSize;
  const key = `ledgers_v2/${String(base).padStart(9, "0")}.cpack`;
  const footerBytes = packSize * 12 + 20;

  // Cache the immutable 12 KB pack footer at Cloudflare Edge so cold ledger reads
  // only cost 1 R2 Class B GET instead of 2!
  const footCacheKey = new Request(`https://mesh.challenger.sh/__internal/footer/${key}`, { method: "GET" });
  let footBuf;
  const cachedFoot = await cache.match(footCacheKey);
  if (cachedFoot) {
    footBuf = new Uint8Array(await cachedFoot.arrayBuffer());
  } else {
    const footRes = await safeArchiveGet(env.ARCHIVE, key, { range: { suffix: footerBytes } });
    if (!footRes.ok) {
      return makeUpstreamStorageErrorResponse();
    }
    const footObj = footRes.obj;
    if (!footObj) {
      return new Response(JSON.stringify({ error: "ledger_not_archived", seq, pack: key }), {
        status: 404,
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
          "Access-Control-Allow-Origin": "*",
        },
      });
    }
    try {
      footBuf = new Uint8Array(await footObj.arrayBuffer());
    } catch {
      return makeUpstreamStorageErrorResponse();
    }
    if (footBuf.length >= footerBytes && ctx?.waitUntil) {
      ctx.waitUntil(
        cache.put(
          footCacheKey,
          new Response(footBuf, {
            headers: { "Content-Type": "application/octet-stream", "Cache-Control": "public, max-age=31536000, immutable" },
          })
        )
      );
    }
  }
  if (footBuf.length < footerBytes) {
    return new Response(JSON.stringify({ error: "corrupt_pack_footer" }), {
      status: 500,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "Access-Control-Allow-Origin": "*",
      },
    });
  }
  const fdv = new DataView(footBuf.buffer, footBuf.byteOffset, footBuf.byteLength);
  const trailerOff = footBuf.length - 20;
  const version = fdv.getUint32(trailerOff + 8, true);
  const packBase = fdv.getUint32(trailerOff + 12, true);
  const packCount = fdv.getUint32(trailerOff + 16, true);
  if (version !== 2 || seq < packBase || seq >= packBase + packCount) {
    return new Response(JSON.stringify({ error: "unsupported_pack_or_oob", version, packBase }), {
      status: 500,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "Access-Control-Allow-Origin": "*",
      },
    });
  }

  const slotOff = (seq - packBase) * 12;
  const offset = Number(fdv.getBigUint64(slotOff, true));
  const length = fdv.getUint32(slotOff + 8, true);
  if (length === 0 || length > MAX_DECOMPRESSED_LEDGER_BYTES + 65_536) {
    return new Response(JSON.stringify({ error: "ledger_missing_or_oversized_in_pack", seq }), {
      status: length === 0 ? 404 : 413,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "Access-Control-Allow-Origin": "*",
      },
    });
  }

  const segRes = await safeArchiveGet(env.ARCHIVE, key, { range: { offset, length } });
  if (!segRes.ok) {
    return makeUpstreamStorageErrorResponse();
  }
  const segObj = segRes.obj;
  if (!segObj) {
    return new Response(JSON.stringify({ error: "r2_range_read_failed" }), {
      status: 502,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "Access-Control-Allow-Origin": "*",
      },
    });
  }
  let parsed;
  try {
    const ds = new DecompressionStream("gzip");
    const plainBuf = await readStreamWithLimit(
      segObj.body.pipeThrough(ds),
      MAX_DECOMPRESSED_LEDGER_BYTES
    );
    parsed = decodeBinaryLedgerJS(plainBuf);
  } catch (err) {
    const exceeded = err?.message === "decompressed_size_exceeded";
    return new Response(
      JSON.stringify({ error: exceeded ? "decompressed_ledger_too_large" : "corrupt_archive_ledger" }),
      {
        status: exceeded ? 413 : 502,
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
          "Access-Control-Allow-Origin": "*",
        },
      }
    );
  }

  const resp = new Response(JSON.stringify({ status: "success", validated: true, result: parsed }), {
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "public, max-age=31536000, immutable",
      "Access-Control-Allow-Origin": "*",
      "X-Challenger-Archive": "r2-range",
      "X-Challenger-Pack": key,
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'",
    },
  });
  if (ctx?.waitUntil) {
    ctx.waitUntil(cache.put(cacheKey, resp.clone()));
  }
  return resp;
}

function isJsonContentType(contentType) {
  if (!contentType) return false;
  const mediaType = contentType.split(";", 1)[0].trim().toLowerCase();
  return mediaType === "application/json" || /^application\/[a-z0-9.+-]+\+json$/.test(mediaType);
}

function finalizeSafeResponse(request, resp) {
  const headers = new Headers(resp.headers);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Content-Security-Policy", "default-src 'none'");
  if (request.method === "HEAD") {
    try { resp.body?.cancel().catch(() => {}); } catch {}
    return new Response(null, {
      status: resp.status,
      statusText: resp.statusText,
      headers,
    });
  }
  return new Response(resp.body, {
    status: resp.status,
    statusText: resp.statusText,
    headers,
  });
}

function parseSingleByteRange(rangeHeader) {
  if (typeof rangeHeader !== "string") return null;
  const m = /^\s*bytes\s*=\s*(\d*)-(\d*)\s*$/i.exec(rangeHeader);
  if (!m) return null;
  const [, startStr, endStr] = m;
  if (!startStr && !endStr) return null;
  if (!startStr) {
    const suffix = Number(endStr);
    if (!Number.isSafeInteger(suffix) || suffix <= 0) return null;
    return { suffix };
  }
  const offset = Number(startStr);
  if (!Number.isSafeInteger(offset) || offset < 0) return null;
  if (!endStr) {
    return { offset };
  }
  const end = Number(endStr);
  if (!Number.isSafeInteger(end) || end < offset) return null;
  const length = end - offset + 1;
  if (!Number.isSafeInteger(length) || length <= 0) return null;
  return { offset, length };
}

function resolveR2ByteRange(obj, parsedRange) {
  const size = obj?.size;
  if (typeof size !== "number" || !Number.isSafeInteger(size) || size <= 0) {
    return null;
  }
  const r = obj.range || parsedRange;
  if (!r || typeof r !== "object") return null;
  if (typeof r.suffix === "number") {
    if (!Number.isSafeInteger(r.suffix) || r.suffix <= 0) return null;
    const length = Math.min(r.suffix, size);
    const start = size - length;
    const end = size - 1;
    return { start, end, length };
  }
  if (typeof r.offset === "number" && typeof r.length === "number") {
    if (!Number.isSafeInteger(r.offset) || !Number.isSafeInteger(r.length)) return null;
    if (r.offset < 0 || r.offset >= size || r.length <= 0) return null;
    const start = r.offset;
    const end = Math.min(start + r.length - 1, size - 1);
    const length = end - start + 1;
    return length > 0 ? { start, end, length } : null;
  }
  if (typeof r.offset === "number") {
    if (!Number.isSafeInteger(r.offset) || r.offset < 0 || r.offset >= size) return null;
    const start = r.offset;
    const end = size - 1;
    const length = end - start + 1;
    return length > 0 ? { start, end, length } : null;
  }
  return null;
}

function makeRangeNotSatisfiableResponse(size) {
  const contentRange =
    typeof size === "number" && Number.isSafeInteger(size) && size >= 0
      ? `bytes */${size}`
      : "bytes */*";
  return new Response(null, {
    status: 416,
    headers: {
      "Access-Control-Allow-Origin": "*",
      "Content-Range": contentRange,
    },
  });
}

function isR2RangeError(err) {
  const msg = String(err?.message || err || "");
  return (
    err?.status === 416 ||
    err?.code === 10039 ||
    /\b416\b|range not satisfiable|invalid range|unsatisfiable/i.test(msg)
  );
}

function makeUpstreamStorageErrorResponse() {
  return new Response(JSON.stringify({ error: "upstream_storage_error" }), {
    status: 502,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*",
    },
  });
}

async function safeArchiveGet(archive, key, options) {
  try {
    const obj = options === undefined
      ? await archive.get(key)
      : await archive.get(key, options);
    return { ok: true, obj };
  } catch {
    return { ok: false, obj: null };
  }
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization",
          "Access-Control-Max-Age": "86400",
        },
      });
    }
    const url = new URL(request.url);
    let decodedPath;
    try {
      decodedPath = decodeURIComponent(url.pathname);
    } catch {
      return new Response("Bad Request", {
        status: 400,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Access-Control-Allow-Origin": "*",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      });
    }
    // Reject double-encoded paths, control characters, and backslashes before normalization.
    if (
      decodedPath.includes("%") ||
      /[\x00-\x1f\x7f]/.test(decodedPath) ||
      decodedPath.includes("\\")
    ) {
      return new Response("Bad Request", {
        status: 400,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Access-Control-Allow-Origin": "*",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      });
    }
    const collapsedPath = decodedPath.replace(/\/+/g, "/");
    // Reject dot-prefixed path segments (/.env, /../metrics, /./, etc.).
    if (collapsedPath.includes("/.")) {
      return new Response("Forbidden", {
        status: 403,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Access-Control-Allow-Origin": "*",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      });
    }
    let normPath;
    try {
      normPath = new URL(
        collapsedPath,
        "https://example.invalid"
      ).pathname;
    } catch {
      return new Response("Bad Request", {
        status: 400,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Access-Control-Allow-Origin": "*",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      });
    }
    const lowerNormPath = normPath.toLowerCase();
    if (lowerNormPath === "/metrics" || lowerNormPath.startsWith("/metrics/")) {
      return new Response("Forbidden", {
        status: 403,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Access-Control-Allow-Origin": "*",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "Content-Security-Policy": "default-src 'none'",
        },
      });
    }

    // Enforce WebSocket-only RPC on mesh.challenger.sh so Worker invocations stay at 1 per WS connection (0 per RPC message).
    if (request.method === "POST" && (normPath === "/" || normPath === "/rpc" || normPath === "/rpc/")) {
      return new Response(
        JSON.stringify({
          result: {
            status: "error",
            error: "websocketRequired",
            error_message:
              "mesh.challenger.sh is WebSocket-only. Connect via wss://mesh.challenger.sh/.",
          },
        }),
        {
          status: 426,
          headers: {
            "Content-Type": "application/json",
            "Upgrade": "websocket",
            "Access-Control-Allow-Origin": "*",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'",
          },
        },
      );
    }

    // Enforce GET/HEAD allowlist before /archive/*, /router/stats, and relay routes.
    const ALLOWED_HTTP_METHODS = new Set(["GET", "HEAD"]);
    if (!ALLOWED_HTTP_METHODS.has(request.method)) {
      return new Response(JSON.stringify({ error: "method_not_allowed" }), {
        status: 405,
        headers: {
          "Content-Type": "application/json",
          "Allow": "GET, HEAD, OPTIONS",
          "Access-Control-Allow-Origin": "*",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "Content-Security-Policy": "default-src 'none'",
        },
      });
    }

    // Native Cloudflare R2 Lakehouse edge endpoints (zero origin hops!)
    if (normPath === "/archive/manifest" && env && env.ARCHIVE) {
      const m3 = await safeArchiveGet(env.ARCHIVE, "manifest_v3.json");
      if (!m3.ok) {
        return finalizeSafeResponse(request, makeUpstreamStorageErrorResponse());
      }
      let m = m3.obj;
      if (!m) {
        const m1 = await safeArchiveGet(env.ARCHIVE, "manifest.json");
        if (!m1.ok) {
          return finalizeSafeResponse(request, makeUpstreamStorageErrorResponse());
        }
        m = m1.obj;
      }
      if (!m) {
        return finalizeSafeResponse(
          request,
          new Response(JSON.stringify({ error: "manifest_not_found" }), {
            status: 404,
            headers: {
              "Content-Type": "application/json",
              "Cache-Control": "no-store",
              "Access-Control-Allow-Origin": "*",
            },
          })
        );
      }
      return finalizeSafeResponse(
        request,
        new Response(m.body, {
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "public, max-age=30",
            "Access-Control-Allow-Origin": "*",
          },
        })
      );
    }
    // Public read-only CHALPACK v3 pack & dictionary mirror routes (for `challenger-archive --from-archive`)
    if (normPath === "/archive/dicts/xrpl-v1.zdict" && env && env.ARCHIVE) {
      const dictRes = await safeArchiveGet(env.ARCHIVE, "dicts/xrpl-v1.zdict");
      if (!dictRes.ok) {
        return finalizeSafeResponse(request, makeUpstreamStorageErrorResponse());
      }
      const obj = dictRes.obj;
      if (!obj) {
        return finalizeSafeResponse(
          request,
          new Response(JSON.stringify({ error: "dict_not_found" }), {
            status: 404,
            headers: {
              "Content-Type": "application/json",
              "Cache-Control": "no-store",
              "Access-Control-Allow-Origin": "*",
            },
          })
        );
      }
      return finalizeSafeResponse(
        request,
        new Response(obj.body, {
          headers: {
            "Content-Type": "application/octet-stream",
            "Cache-Control": "public, max-age=31536000, immutable",
            "Access-Control-Allow-Origin": "*",
          },
        })
      );
    }
    if (normPath.startsWith("/archive/ledgers_v3/") && env && env.ARCHIVE) {
      const name = normPath.slice("/archive/ledgers_v3/".length);
      if (!/^[0-9]{9}\.cpack$/.test(name)) {
        return finalizeSafeResponse(
          request,
          new Response(JSON.stringify({ error: "invalid_pack_name" }), {
            status: 400,
            headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
          })
        );
      }
      const key = `ledgers_v3/${name}`;
      const rangeHeader = request.headers.get("Range");
      const parsedRange = rangeHeader ? parseSingleByteRange(rangeHeader) : null;
      if (rangeHeader && !parsedRange) {
        return finalizeSafeResponse(request, makeRangeNotSatisfiableResponse());
      }
      let obj;
      try {
        obj = parsedRange
          ? await env.ARCHIVE.get(key, { range: parsedRange })
          : await env.ARCHIVE.get(key);
      } catch (err) {
        if (parsedRange && isR2RangeError(err)) {
          return finalizeSafeResponse(request, makeRangeNotSatisfiableResponse());
        }
        return finalizeSafeResponse(request, makeUpstreamStorageErrorResponse());
      }
      if (!obj) {
        return finalizeSafeResponse(
          request,
          new Response(JSON.stringify({ error: "pack_not_found" }), {
            status: 404,
            headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
          })
        );
      }
      const headers = new Headers({
        "Content-Type": "application/octet-stream",
        "Accept-Ranges": "bytes",
        "Cache-Control": "public, max-age=31536000, immutable",
        "Access-Control-Allow-Origin": "*",
      });
      if (parsedRange) {
        const resolved = resolveR2ByteRange(obj, parsedRange);
        if (!resolved) {
          obj.body?.cancel?.().catch(() => {});
          return finalizeSafeResponse(request, makeRangeNotSatisfiableResponse(obj.size));
        }
        headers.set("Content-Range", `bytes ${resolved.start}-${resolved.end}/${obj.size}`);
        headers.set("Content-Length", String(resolved.length));
        return finalizeSafeResponse(request, new Response(obj.body, { status: 206, headers }));
      }
      headers.set("Content-Length", String(obj.size));
      return finalizeSafeResponse(request, new Response(obj.body, { status: 200, headers }));
    }
    // Direct Edge-Native CHALSTATE v1 & CHALBLOOM v1 R2 routes (zero origin hops!)
    if (normPath === "/archive/state_v3/manifest.json" && env && env.ARCHIVE) {
      const stateManifestRes = await safeArchiveGet(env.ARCHIVE, "state_v3/manifest.json");
      if (!stateManifestRes.ok) {
        return finalizeSafeResponse(request, makeUpstreamStorageErrorResponse());
      }
      const m = stateManifestRes.obj;
      if (!m) {
        return finalizeSafeResponse(
          request,
          new Response(JSON.stringify({ error: "state_manifest_not_found" }), {
            status: 404,
            headers: {
              "Content-Type": "application/json",
              "Cache-Control": "no-store",
              "Access-Control-Allow-Origin": "*",
            },
          })
        );
      }
      return finalizeSafeResponse(
        request,
        new Response(m.body, {
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "public, max-age=60",
            "Access-Control-Allow-Origin": "*",
          },
        })
      );
    }
    if (normPath.startsWith("/archive/state_v3/") && env && env.ARCHIVE) {
      const name = normPath.slice("/archive/state_v3/".length);
      if (!/^[0-9]{9}\.(cstate|bloom\.zst)$/.test(name)) {
        return finalizeSafeResponse(
          request,
          new Response(JSON.stringify({ error: "invalid_state_name" }), {
            status: 400,
            headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
          })
        );
      }
      const key = `state_v3/${name}`;
      const rangeHeader = request.headers.get("Range");
      const parsedRange = rangeHeader ? parseSingleByteRange(rangeHeader) : null;
      if (rangeHeader && !parsedRange) {
        return finalizeSafeResponse(request, makeRangeNotSatisfiableResponse());
      }
      const cache = caches.default;
      const isWholeBloom = !rangeHeader && name.endsWith(".bloom.zst");
      const bloomCacheKey = isWholeBloom
        ? new Request(`https://mesh.challenger.sh/archive/state_v3/${name}`, { method: "GET" })
        : null;
      if (bloomCacheKey) {
        const hit = await cache.match(bloomCacheKey);
        if (hit) {
          const out = new Response(hit.body, hit);
          out.headers.set("X-Challenger-Edge-Cache", "HIT");
          return finalizeSafeResponse(request, out);
        }
      }
      let obj;
      try {
        obj = parsedRange
          ? await env.ARCHIVE.get(key, { range: parsedRange })
          : await env.ARCHIVE.get(key);
      } catch (err) {
        if (parsedRange && isR2RangeError(err)) {
          return finalizeSafeResponse(request, makeRangeNotSatisfiableResponse());
        }
        return finalizeSafeResponse(request, makeUpstreamStorageErrorResponse());
      }
      if (!obj) {
        return finalizeSafeResponse(
          request,
          new Response(JSON.stringify({ error: "state_object_not_found" }), {
            status: 404,
            headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
          })
        );
      }
      const headers = new Headers({
        "Content-Type": "application/octet-stream",
        "Accept-Ranges": "bytes",
        "Cache-Control": "public, max-age=31536000, immutable",
        "Access-Control-Allow-Origin": "*",
        "X-Challenger-Edge-Cache": "MISS",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'",
      });
      if (parsedRange) {
        const resolved = resolveR2ByteRange(obj, parsedRange);
        if (!resolved) {
          obj.body?.cancel?.().catch(() => {});
          return finalizeSafeResponse(request, makeRangeNotSatisfiableResponse(obj.size));
        }
        headers.set("Content-Range", `bytes ${resolved.start}-${resolved.end}/${obj.size}`);
        headers.set("Content-Length", String(resolved.length));
        return finalizeSafeResponse(request, new Response(obj.body, { status: 206, headers }));
      }
      headers.set("Content-Length", String(obj.size));
      const resp = new Response(obj.body, { status: 200, headers });
      if (bloomCacheKey && ctx?.waitUntil) {
        ctx.waitUntil(cache.put(bloomCacheKey, resp.clone()));
      }
      return finalizeSafeResponse(request, resp);
    }
    if (normPath.startsWith("/archive/ledger/")) {
      const rawSeq = normPath.slice("/archive/ledger/".length);
      if (/^[1-9][0-9]{0,9}$/.test(rawSeq)) {
        const seq = Number(rawSeq);
        if (Number.isSafeInteger(seq) && seq >= 32570 && seq <= 0xffffffff) {
          return finalizeSafeResponse(request, await handleR2ArchiveLedger(request, env, ctx, seq));
        }
      }
      return finalizeSafeResponse(
        request,
        new Response(JSON.stringify({ error: "invalid_ledger_seq" }), {
          status: 400,
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            "Access-Control-Allow-Origin": "*",
          },
        })
      );
    }
    const nodes = await getNodes(ctx);
    const ranked = rankCandidates(nodes, request.cf);

    // Diagnostic endpoint showing live Mini-Jev bandit weights & ranked pool for caller.
    if (normPath === "/router/stats") {
      return finalizeSafeResponse(
        request,
        new Response(
          JSON.stringify({
            ok: true,
            router: "mini-jev-ucb-geo-v1",
            manifest_age_ms: cachedAt ? Date.now() - cachedAt : null,
            weights: banditWeights.map((v) => Number(v.toFixed(4))),
            caller_region: request.cf?.country || "unknown",
            candidates: ranked.map((c) => ({
              id: c.node.id,
              region: c.node.region,
              kind: c.node.kind,
              tier: c.node.tier,
              geo_km: Math.round(c.geoKm),
              rtt_ewma_ms: Math.round(c.st.rttEwmaMs),
              err_ewma: Number(c.st.errEwma.toFixed(3)),
              obs: c.st.obs,
              score: Number(c.score.toFixed(4)),
            })),
          }, null, 2),
          {
            headers: {
              "Content-Type": "application/json",
              "Access-Control-Allow-Origin": "*",
              "Cache-Control": "no-store",
            },
          }
        )
      );
    }

    const isWs =
      request.method === "GET" &&
      (request.headers.get("Upgrade") || "").toLowerCase() === "websocket";
    const targetPath = isWs && (normPath === "/" || normPath === "")
      ? "/rpc"
      : isWs && normPath === "/light"
        ? "/ws"
        : normPath;

function safeWsCloseArgs(ev) {
  const rawCode = ev && typeof ev.code === "number" ? ev.code : 1000;
  if (rawCode !== 1000 && !(rawCode >= 3000 && rawCode <= 4999)) {
    return [1000, ""];
  }
  let reason = "";
  if (ev && typeof ev.reason === "string" && ev.reason.length > 0) {
    const bytes = textEncoder.encode(ev.reason);
    if (bytes.length <= 123) {
      reason = ev.reason;
    } else {
      let end = 123;
      while (end > 0 && (bytes[end] & 0xc0) === 0x80) end--;
      reason = textDecoder.decode(bytes.subarray(0, end));
    }
  }
  return [rawCode, reason];
}

function sanitizeWsUpgradeResponse(resp, request) {
  const safeHeaders = new Headers();
  if (resp.headers) {
    const allowlist = [
      "sec-websocket-protocol",
      "sec-websocket-extensions",
      "sec-websocket-accept",
      "upgrade",
      "connection",
    ];
    for (const name of allowlist) {
      const val = resp.headers.get(name);
      if (val !== null) safeHeaders.set(name, val);
    }
  }
  safeHeaders.delete("Set-Cookie");
  safeHeaders.delete("Set-Cookie2");
  safeHeaders.set("X-Content-Type-Options", "nosniff");

  if (
    typeof WebSocketPair !== "undefined" &&
    resp.webSocket &&
    typeof resp.webSocket.accept === "function"
  ) {
    const pairHeaders = new Headers();
    pairHeaders.set("X-Content-Type-Options", "nosniff");
    const upstreamProto = resp.headers?.get("sec-websocket-protocol")?.trim();
    const clientProtoHeader = request?.headers?.get("sec-websocket-protocol");
    if (upstreamProto && clientProtoHeader) {
      const requestedProtos = clientProtoHeader
        .split(",")
        .map((p) => p.trim())
        .filter(Boolean);
      if (requestedProtos.includes(upstreamProto)) {
        pairHeaders.set("sec-websocket-protocol", upstreamProto);
      }
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const upstreamWs = resp.webSocket;
    upstreamWs.accept();
    server.accept();
    upstreamWs.addEventListener("message", (ev) => {
      try { server.send(ev.data); } catch {}
    });
    server.addEventListener("message", (ev) => {
      try { upstreamWs.send(ev.data); } catch {}
    });
    upstreamWs.addEventListener("close", (ev) => {
      const [code, reason] = safeWsCloseArgs(ev);
      try { server.close(code, reason); } catch {}
    });
    server.addEventListener("close", (ev) => {
      const [code, reason] = safeWsCloseArgs(ev);
      try { upstreamWs.close(code, reason); } catch {}
    });
    upstreamWs.addEventListener("error", () => {
      try { server.close(1011, "upstream error"); } catch {}
    });
    server.addEventListener("error", () => {
      try { upstreamWs.close(1011, "client error"); } catch {}
    });
    return new Response(null, {
      status: 101,
      webSocket: client,
      headers: pairHeaders,
    });
  }

  return {
    status: 101,
    webSocket: resp.webSocket,
    headers: safeHeaders,
  };
}

function sanitizeWsErrorResponse(resp) {
  const outHeaders = new Headers(resp.headers);
  outHeaders.delete("Set-Cookie");
  outHeaders.delete("Set-Cookie2");
  outHeaders.set("Content-Type", "text/plain; charset=utf-8");
  outHeaders.set("Cache-Control", "no-store");
  outHeaders.set("X-Content-Type-Options", "nosniff");
  outHeaders.set("Content-Security-Policy", "default-src 'none'");
  return new Response(resp.body, {
    status: resp.status,
    statusText: resp.statusText,
    headers: outHeaders,
  });
}

    if (isWs) {
      if (targetPath !== "/rpc" && targetPath !== "/ws") {
        return new Response("Not Found", { status: 404 });
      }
      // MESH-CRIT-01: Restrict /rpc strictly to trusted core origins; community relays
      // may only serve /ws (and /light -> /ws) where clients verify UNL quorum + Merkle proofs.
      // Cap community relay attempts so trusted core FALLBACK_NODES are always reachable.
      const wsCandidates = buildBoundedFailoverCandidates(ranked, {
        coreOnly: targetPath === "/rpc",
        maxCommunity: 3,
      });
      for (const cand of wsCandidates) {
        const base = cand.node.url.replace(/\/$/, "");
        const trustedCore = isTrustedCoreOrigin(base);
        const t0 = Date.now();
        const wsAbort = new AbortController();
        const wsTimer = setTimeout(() => wsAbort.abort(), 3500);
        try {
          const resp = await fetch(`${base}${targetPath}${url.search}`, {
            method: "GET",
            headers: await buildForwardHeaders(request, env, base),
            redirect: "manual",
            signal: wsAbort.signal,
          });
          clearTimeout(wsTimer);
          const rtt = Date.now() - t0;
          if (resp.status === 101 && Boolean(resp.webSocket)) {
            const reward = clamp(1.0 - rtt / 1000, 0.05, 1.0);
            updateBandit(cand.node.url, cand.x, reward, rtt, true);
            return trustedCore ? resp : sanitizeWsUpgradeResponse(resp, request);
          }
          if (resp.status >= 300 && resp.status < 400) {
            try { await resp.body?.cancel(); } catch {}
            updateBandit(cand.node.url, cand.x, -1.0, rtt, false);
            continue;
          }
          if (resp.status >= 400 && resp.status < 500) {
            // Untrusted community relays returning 4xx must not blackhole /ws or inject headers/HTML;
            // penalize the bandit and fail over to the next candidate (ultimately trusted core).
            if (!trustedCore) {
              try { await resp.body?.cancel(); } catch {}
              updateBandit(cand.node.url, cand.x, -1.0, rtt, false);
              continue;
            }
            // Never penalize the bandit or fail over on trusted-core client-induced 4xx,
            // but still sanitize response headers.
            return sanitizeWsErrorResponse(resp);
          }
          try { await resp.body?.cancel(); } catch {}
          updateBandit(cand.node.url, cand.x, -1.0, rtt, false);
        } catch {
          updateBandit(cand.node.url, cand.x, -1.0, Date.now() - t0, false);
        } finally {
          clearTimeout(wsTimer);
        }
      }
      return new Response("All Challenger Mesh relays unreachable", { status: 503 });
    }

    // Standard HTTP (/health, /ready, /unl, /vpn/info) with bounded bandit geo-failover.
    const httpPath =
      normPath === "/"
        ? "/health"
        : (normPath === "/rpc/" ? "/rpc" : normPath);
    const ALLOWED_HTTP_PATHS = new Set(["/health", "/ready", "/unl", "/vpn/info"]);
    if (!ALLOWED_HTTP_PATHS.has(httpPath)) {
      return new Response(JSON.stringify({ error: "not_found" }), {
        status: 404,
        headers: {
          "Content-Type": "application/json",
          "Access-Control-Allow-Origin": "*",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "Content-Security-Policy": "default-src 'none'",
        },
      });
    }
    const isCoreOnlyHttp =
      httpPath === "/rpc" ||
      httpPath.startsWith("/rpc/") ||
      httpPath === "/unl" ||
      httpPath.startsWith("/unl/");
    const httpCandidates = buildBoundedFailoverCandidates(ranked, {
      coreOnly: isCoreOnlyHttp,
      maxCommunity: 3,
    });
    let bodyText = null;
    let rpcCacheKey = null;
    let rpcCacheMode = null;
    let expectedLedgerIndex = null;
    if (request.method === "POST" && httpPath === "/rpc") {
      const MAX_RPC_BODY_BYTES = 65_536;
      const clHeader = request.headers.get("Content-Length");
      if (clHeader !== null && Number(clHeader) > MAX_RPC_BODY_BYTES) {
        return new Response(
          JSON.stringify({ result: { status: "error", error: "payloadTooLarge", error_message: "JSON-RPC body exceeds 64 KiB limit." } }),
          { status: 413, headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*", "Cache-Control": "no-store" } },
        );
      }
      if (request.body) {
        const reader = request.body.getReader();
        const chunks = [];
        let total = 0;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.byteLength;
          if (total > MAX_RPC_BODY_BYTES) {
            try { await reader.cancel(); } catch {}
            return new Response(
              JSON.stringify({ result: { status: "error", error: "payloadTooLarge", error_message: "JSON-RPC body exceeds 64 KiB limit." } }),
              { status: 413, headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*", "Cache-Control": "no-store" } },
            );
          }
          chunks.push(value);
        }
        const merged = new Uint8Array(total);
        let offset = 0;
        for (const chunk of chunks) {
          merged.set(chunk, offset);
          offset += chunk.byteLength;
        }
        bodyText = new TextDecoder().decode(merged);
      } else {
        bodyText = "";
      }
      try {
        if (bodyText.length > 0 && bodyText.length <= 16_384) {
          const parsed = JSON.parse(bodyText);
          const method = String(parsed?.method || parsed?.command || "").toLowerCase();
          const p = Array.isArray(parsed?.params) ? (parsed.params[0] || {}) : parsed;
          const li = p?.ledger_index;
          const rawApiVer = p?.api_version;
          const hasValidApiVer =
            rawApiVer === undefined || rawApiVer === 1 || rawApiVer === 2;
          const isNumericHistorical =
            typeof li === "number" && Number.isInteger(li) && li >= 32570 && li < 1_000_000_000;
          const isBoundedAccountTx =
            method === "account_tx" &&
            typeof p?.ledger_index_min === "number" &&
            typeof p?.ledger_index_max === "number" &&
            p.ledger_index_min >= 32570 &&
            p.ledger_index_max >= p.ledger_index_min &&
            p.ledger_index_max < 1_000_000_000;
          const isImmutableRpc =
            hasValidApiVer &&
            ((method === "tx" && typeof p?.transaction === "string" && /^[0-9a-fA-F]{64}$/.test(p.transaction)) ||
              isBoundedAccountTx ||
              (isNumericHistorical &&
                (method === "account_info" ||
                  method === "account_lines" ||
                  method === "account_objects" ||
                  method === "account_offers" ||
                  method === "ledger_entry" ||
                  method === "amm_info" ||
                  method === "ledger")));
          const isLiveTipMicroCache =
            method === "fee" ||
            method === "server_info" ||
            method === "server_state" ||
            method === "ledger_closed" ||
            method === "ledger_current" ||
            method === "ping";
          if (isImmutableRpc || isLiveTipMicroCache) {
            if (isImmutableRpc) {
              if (isNumericHistorical) expectedLedgerIndex = li;
              const canonical = JSON.stringify({
                m: method,
                v: rawApiVer === 2 ? 2 : 1,
                p: Object.keys(p || {})
                  .sort()
                  .reduce((acc, k) => {
                    if (k !== "id" && k !== "api_version") acc[k] = p[k];
                    return acc;
                  }, {}),
              });
              const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(canonical));
              const hashHex = toHex(new Uint8Array(digest));
              rpcCacheKey = new Request(`https://mesh.challenger.sh/__edge_rpc_cache/v2/${hashHex}`, {
                method: "GET",
              });
              rpcCacheMode = "immutable";
            } else {
              rpcCacheKey = new Request(`https://mesh.challenger.sh/__edge_rpc_cache/v1-tip/${method}`, {
                method: "GET",
              });
              rpcCacheMode = "micro";
            }
            const cachedRpc = await caches.default.match(rpcCacheKey);
            if (cachedRpc) {
              const hit = new Response(cachedRpc.body, cachedRpc);
              hit.headers.set("X-Challenger-Edge-Cache", rpcCacheMode === "micro" ? "HIT-TIP" : "HIT");
              hit.headers.set("X-Challenger-Region", "cf-edge");
              hit.headers.set("X-Challenger-Colo", String(request.cf?.colo || "unknown"));
              hit.headers.set("Access-Control-Allow-Origin", "*");
              return hit;
            }
          }
        }
      } catch {
        // Non-JSON or oversized body: pass straight through to relay.
      }
    }

    for (const cand of httpCandidates) {
      const base = cand.node.url.replace(/\/$/, "");
      const trustedCore = isTrustedCoreOrigin(base);
      const t0 = Date.now();
      try {
        const forwardSearch = httpPath === "/unl" ? "" : url.search;
        const resp = await fetch(`${base}${httpPath}${forwardSearch}`, {
          method: request.method,
          headers: await buildForwardHeaders(request, env, base),
          redirect: "manual",
          body:
            request.method === "GET" || request.method === "HEAD"
              ? undefined
              : bodyText !== null
                ? bodyText
                : request.body,
          signal: AbortSignal.timeout(8000),
        });
        const rtt = Date.now() - t0;
        if (resp.status >= 300 && resp.status < 400) {
          try { await resp.body?.cancel(); } catch {}
          updateBandit(cand.node.url, cand.x, -1.0, rtt, false);
          continue;
        }
        if (resp.status >= 400 && resp.status < 500 && !trustedCore) {
          try { await resp.body?.cancel(); } catch {}
          updateBandit(cand.node.url, cand.x, -1.0, rtt, false);
          continue;
        }
        if (resp.ok || resp.status < 500) {
          if (!isJsonContentType(resp.headers.get("Content-Type"))) {
            try { await resp.body?.cancel(); } catch {}
            updateBandit(cand.node.url, cand.x, -1.0, rtt, false);
            if (!trustedCore) {
              continue;
            }
            return new Response(
              JSON.stringify({ error: "invalid_upstream_content_type" }),
              {
                status: 502,
                headers: {
                  "Content-Type": "application/json",
                  "Access-Control-Allow-Origin": "*",
                  "Cache-Control": "no-store",
                  "X-Content-Type-Options": "nosniff",
                  "Content-Security-Policy": "default-src 'none'",
                },
              }
            );
          }
          if (resp.ok) {
            const reward = clamp(1.0 - rtt / 1000, 0.05, 1.0);
            updateBandit(cand.node.url, cand.x, reward, rtt, true);
          }
          let outHeaders;
          if (trustedCore) {
            outHeaders = new Headers(resp.headers);
            outHeaders.delete("Set-Cookie");
            outHeaders.delete("Set-Cookie2");
          } else {
            outHeaders = new Headers();
            for (const name of ["content-type", "etag", "last-modified"]) {
              const val = resp.headers.get(name);
              if (val !== null) outHeaders.set(name, val);
            }
            outHeaders.set("Cache-Control", "no-store");
          }
          outHeaders.set("X-Content-Type-Options", "nosniff");
          outHeaders.set("Content-Security-Policy", "default-src 'none'");
          let out;
          if (rpcCacheKey && resp.ok) {
            const respText = await resp.text();
            out = new Response(respText, {
              status: resp.status,
              headers: outHeaders,
            });
            out.headers.set("X-Challenger-Edge-Cache", "MISS");
            try {
              const j = JSON.parse(respText);
              const ledgerMatches =
                expectedLedgerIndex === null || j?.result?.ledger_index === expectedLedgerIndex;
              const canCacheImmutable =
                rpcCacheMode === "immutable" &&
                j?.result?.status === "success" &&
                j?.result?.validated === true &&
                ledgerMatches;
              const canCacheMicro = rpcCacheMode === "micro" && j?.result?.status === "success";
              if (canCacheImmutable || canCacheMicro) {
                const toCache = new Response(respText, {
                  status: 200,
                  headers: {
                    "Content-Type": "application/json",
                    "Cache-Control": canCacheMicro ? "public, max-age=2" : "public, max-age=31536000, immutable",
                    "Access-Control-Allow-Origin": "*",
                  },
                });
                if (ctx?.waitUntil) ctx.waitUntil(caches.default.put(rpcCacheKey, toCache));
              }
            } catch {
              // Ignore non-JSON response for edge cache.
            }
          } else {
            out = new Response(resp.body, {
              status: resp.status,
              statusText: resp.statusText,
              headers: outHeaders,
            });
          }
          out.headers.set("X-Challenger-Region", String(cand.node.region || "community"));
          out.headers.set("X-Challenger-Node-Id", String(cand.node.id || "unknown"));
          out.headers.set("X-Challenger-Node-Tier", String(cand.node.tier || "free"));
          out.headers.set("X-Challenger-Bandit-Score", cand.score.toFixed(3));
          out.headers.set("Access-Control-Allow-Origin", "*");
          return out;
        }
        try { await resp.body?.cancel(); } catch {}
        updateBandit(cand.node.url, cand.x, -1.0, rtt, false);
      } catch {
        updateBandit(cand.node.url, cand.x, -1.0, Date.now() - t0, false);
      }
    }

    return new Response(JSON.stringify({ error: "all_relays_unreachable" }), {
      status: 503,
      headers: {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'",
      },
    });
  },
};
