// Challenger Mesh Global Edge Geo-Router (Cloudflare Worker)
// Routes wss://mesh.lukejudges.com & https://mesh.lukejudges.com dynamically across
// core + verified community light relays from /network.json using an online
// contextual-bandit (Mini-Jev linear UCB + EWMA RTT/error tracker + Haversine geo).

const MANIFEST_URL = "https://challenger.lukejudges.com/network.json";
const MANIFEST_TTL_MS = 15_000;

// Mini-Jev contextual-bandit hyperparameters (ported from xrpl-light-relay/src/peer_model.rs)
const EWMA_ALPHA = 0.25;
const SGD_LR = 0.05;
const L2_DECAY = 0.002;
const UCB_ALPHA = 0.35;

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
  { id: "eu-relayer", url: "https://light.lukejudges.com", region: "eu-central", tier: "free", kind: "relay", healthy: true, peers: 10, clients: 0, latest_ledger_seq: 0, lat: 50.11, lon: 8.68 },
  { id: "us-east-relayer", url: "https://us-east.light.lukejudges.com", region: "us-east", tier: "free", kind: "relay", healthy: true, peers: 10, clients: 0, latest_ledger_seq: 0, lat: 39.04, lon: -77.49 },
  { id: "us-west-relayer", url: "https://us-west.light.lukejudges.com", region: "us-west", tier: "free", kind: "relay", healthy: true, peers: 10, clients: 0, latest_ledger_seq: 0, lat: 45.52, lon: -122.68 },
  { id: "apac-relayer", url: "https://apac.light.lukejudges.com", region: "apac", tier: "free", kind: "relay", healthy: true, peers: 10, clients: 0, latest_ledger_seq: 0, lat: 1.35, lon: 103.82 },
  { id: "gcc-relayer", url: "https://gcc.lukejudges.com", region: "gcc", tier: "free", kind: "relay", healthy: true, peers: 10, clients: 0, latest_ledger_seq: 0, lat: 25.20, lon: 55.27 },
];

// Isolate-local manifest cache + online Mini-Jev bandit state.
let cachedNodes = FALLBACK_NODES;
let cachedAt = 0;
let manifestInFlight = null;

// [bias, normGeoDist, normRttEwma, normLag, errEwma, loadRatio]
const banditWeights = [0.25, -0.70, -0.55, -0.80, -1.20, -0.20];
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

function nodeCoords(node) {
  if (typeof node.lat === "number" && typeof node.lon === "number" && Number.isFinite(node.lat) && Number.isFinite(node.lon)) {
    return [node.lat, node.lon];
  }
  const reg = String(node.region || "").toLowerCase();
  if (REGION_COORDS[reg]) return REGION_COORDS[reg];
  for (const [k, coords] of Object.entries(REGION_COORDS)) {
    if (reg.startsWith(k)) return coords;
  }
  return [50.11, 8.68]; // default EU centroid
}

function clientCoords(cf) {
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
  let st = relayStats.get(node.id);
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
    relayStats.set(node.id, st);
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
  // Allow up to 4 ledgers of cross-continent / sequential-poll jitter before disqualifying.
  if (tipSeq > 0 && Number(node.latest_ledger_seq || 0) > 0 && Number(node.latest_ledger_seq) < tipSeq - 4) {
    return false;
  }
  if (Number(node.peers || 0) < 2) {
    return false;
  }
  const tel = node.rpc_telemetry;
  if (tel && Number(tel.samples || 0) >= 10) {
    const total = Math.max(1, Number(tel.total || tel.samples));
    // Prefer relay_errors (internal/upstream faults) over total errors (which include user XRPL errors like actNotFound).
    if (typeof tel.relay_errors === "number") {
      if (tel.relay_errors / total > 0.15) return false;
    } else {
      const errRate = Number(tel.errors || 0) / total;
      if (errRate > 0.50) return false;
    }
    if (Number(tel.p95_ms || 0) > 500) {
      return false;
    }
  }
  return !isToxic(st, now);
}

function nodeSupports(node, cap) {
  if (!cap) return true;
  if (Array.isArray(node.capabilities) && node.capabilities.length > 0) {
    return node.capabilities.includes(cap);
  }
  // Legacy core relays without explicit capabilities list support the full relay surface.
  return node.kind !== "community-relay";
}

function buildFeatures(node, geoKm, tipSeq, st) {
  const normGeo = clamp(geoKm / 10_000, 0, 1.5);
  const normRtt = clamp(st.rttEwmaMs / 1_000, 0, 2.0);
  const lag = tipSeq > 0 && Number(node.latest_ledger_seq || 0) > 0
    ? Math.max(0, tipSeq - Number(node.latest_ledger_seq))
    : 0;
  const normLag = clamp(lag / 5.0, 0, 1.0);
  const maxClients = node.kind === "community-relay" ? 500 : 50_000;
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

function updateBandit(nodeId, x, reward, rttMs, ok) {
  const st = relayStats.get(nodeId);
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
  const err = reward - pred;
  for (let i = 0; i < banditWeights.length; i++) {
    banditWeights[i] = banditWeights[i] * (1 - L2_DECAY) + SGD_LR * err * x[i];
  }
}

async function refreshManifest() {
  try {
    const resp = await fetch(MANIFEST_URL, {
      cf: { cacheTtl: 15, cacheEverything: true },
      headers: { "User-Agent": "challenger-mesh-edge-bandit/1" },
    });
    if (!resp.ok) return;
    const data = await resp.json();
    if (Array.isArray(data?.nodes) && data.nodes.length > 0) {
      cachedNodes = data.nodes.filter((n) => typeof n.url === "string" && n.url.startsWith("https://"));
      cachedAt = Date.now();
    }
  } catch {
    // Keep last good manifest or fallback nodes.
  }
}

async function getNodes(ctx) {
  const now = Date.now();
  if (now - cachedAt > MANIFEST_TTL_MS && !manifestInFlight) {
    // Route cold isolates immediately via FALLBACK_NODES (0ms) and refresh manifest asynchronously.
    manifestInFlight = refreshManifest().finally(() => {
      manifestInFlight = null;
    });
    if (ctx?.waitUntil) ctx.waitUntil(manifestInFlight);
  }
  return cachedNodes.length > 0 ? cachedNodes : FALLBACK_NODES;
}

function rankCandidates(nodes, cf) {
  const now = Date.now();
  const [cLat, cLon] = clientCoords(cf);
  let tipSeq = 0;
  for (const n of nodes) {
    const s = Number(n.latest_ledger_seq || 0);
    if (s > tipSeq) tipSeq = s;
  }

  const eligible = [];
  for (const node of nodes) {
    const [nLat, nLon] = nodeCoords(node);
    const geoKm = haversineKm(cLat, cLon, nLat, nLon);
    const st = getOrInitStats(node, geoKm);
    if (!isEfficient(node, tipSeq, st, now)) continue;
    const x = buildFeatures(node, geoKm, tipSeq, st);
    const score = scoreNode(x, st);
    eligible.push({ node, geoKm, x, score, st });
  }

  eligible.sort((a, b) => b.score - a.score);

  // Append any healthy fallback core relays at the tail as guaranteed failover.
  const seen = new Set(eligible.map((e) => e.node.url.replace(/\/$/, "")));
  for (const fb of FALLBACK_NODES) {
    if (!seen.has(fb.url)) {
      const [nLat, nLon] = nodeCoords(fb);
      const geoKm = haversineKm(cLat, cLon, nLat, nLon);
      const st = getOrInitStats(fb, geoKm);
      const x = buildFeatures(fb, geoKm, tipSeq, st);
      eligible.push({ node: fb, geoKm, x, score: -9.0, st });
    }
  }
  return eligible;
}

function isTrustedCoreOrigin(baseUrl) {
  try {
    const host = new URL(baseUrl).hostname.toLowerCase();
    return host === "lukejudges.com" || host.endsWith(".lukejudges.com");
  } catch {
    return false;
  }
}

function buildForwardHeaders(request, env, baseUrl) {
  const h = new Headers(request.headers);
  // Only forward edge auth + real client IP to our own trusted *.lukejudges.com relays
  // so EDGE_SECRET is never exposed to third-party community relays.
  if (isTrustedCoreOrigin(baseUrl)) {
    const clientIp = request.headers.get("CF-Connecting-IP");
    if (clientIp) h.set("X-Challenger-Client-IP", clientIp);
    if (env && env.EDGE_SECRET) h.set("X-Challenger-Edge-Key", env.EDGE_SECRET);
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

function decodeBinaryLedgerJS(buf) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let pos = 0;
  const seq = dv.getUint32(pos, true); pos += 4;
  const hlen = dv.getUint32(pos, true); pos += 4;
  const headerHex = toHex(buf.subarray(pos, pos + hlen)); pos += hlen;
  const txCount = dv.getUint32(pos, true); pos += 4;
  const transactions = [];
  for (let i = 0; i < txCount; i++) {
    const tlen = dv.getUint32(pos, true); pos += 4;
    const txBlob = toHex(buf.subarray(pos, pos + tlen)); pos += tlen;
    const mlen = dv.getUint32(pos, true); pos += 4;
    const metaBlob = toHex(buf.subarray(pos, pos + mlen)); pos += mlen;
    transactions.push({ tx_blob: txBlob, meta: metaBlob });
  }
  return { ledger_index: seq, header_hex: headerHex, tx_count: txCount, transactions };
}

async function handleR2ArchiveLedger(request, env, ctx, seq) {
  if (!env || !env.ARCHIVE) {
    return new Response(JSON.stringify({ error: "r2_archive_not_bound" }), {
      status: 503,
      headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
    });
  }
  const cache = caches.default;
  const cacheKey = new Request(`https://mesh.lukejudges.com/archive/ledger/${seq}`, { method: "GET" });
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

  const footObj = await env.ARCHIVE.get(key, { range: { suffix: footerBytes } });
  if (!footObj) {
    return new Response(JSON.stringify({ error: "ledger_not_archived", seq, pack: key }), {
      status: 404,
      headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
    });
  }
  const footBuf = new Uint8Array(await footObj.arrayBuffer());
  if (footBuf.length < footerBytes) {
    return new Response(JSON.stringify({ error: "corrupt_pack_footer" }), { status: 500 });
  }
  const fdv = new DataView(footBuf.buffer, footBuf.byteOffset, footBuf.byteLength);
  const trailerOff = footBuf.length - 20;
  const version = fdv.getUint32(trailerOff + 8, true);
  const packBase = fdv.getUint32(trailerOff + 12, true);
  const packCount = fdv.getUint32(trailerOff + 16, true);
  if (version !== 2 || seq < packBase || seq >= packBase + packCount) {
    return new Response(JSON.stringify({ error: "unsupported_pack_or_oob", version, packBase }), { status: 500 });
  }

  const slotOff = (seq - packBase) * 12;
  const offset = Number(fdv.getBigUint64(slotOff, true));
  const length = fdv.getUint32(slotOff + 8, true);
  if (length === 0) {
    return new Response(JSON.stringify({ error: "ledger_missing_in_pack", seq }), { status: 404 });
  }

  const segObj = await env.ARCHIVE.get(key, { range: { offset, length } });
  if (!segObj) {
    return new Response(JSON.stringify({ error: "r2_range_read_failed" }), { status: 502 });
  }
  const ds = new DecompressionStream("gzip");
  const plainBuf = new Uint8Array(await new Response(segObj.body.pipeThrough(ds)).arrayBuffer());
  const parsed = decodeBinaryLedgerJS(plainBuf);

  const resp = new Response(JSON.stringify({ status: "success", validated: true, result: parsed }), {
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "public, max-age=31536000, immutable",
      "Access-Control-Allow-Origin": "*",
      "X-Challenger-Archive": "r2-range",
      "X-Challenger-Pack": key,
    },
  });
  ctx.waitUntil(cache.put(cacheKey, resp.clone()));
  return resp;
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

    // Native Cloudflare R2 Lakehouse edge endpoints (zero origin hops!)
    if (url.pathname === "/archive/manifest") {
      if (!env || !env.ARCHIVE) {
        return new Response(JSON.stringify({ error: "r2_archive_not_bound" }), {
          status: 503,
          headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
        });
      }
      const m = await env.ARCHIVE.get("manifest.json");
      if (!m) return new Response(JSON.stringify({ error: "manifest_not_found" }), { status: 404 });
      return new Response(m.body, {
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "public, max-age=30",
          "Access-Control-Allow-Origin": "*",
        },
      });
    }
    if (url.pathname.startsWith("/archive/ledger/")) {
      const seq = Number(url.pathname.slice("/archive/ledger/".length));
      if (Number.isInteger(seq) && seq >= 32570) {
        return handleR2ArchiveLedger(request, env, ctx, seq);
      }
      return new Response(JSON.stringify({ error: "invalid_ledger_seq" }), { status: 400 });
    }
    const nodes = await getNodes(ctx);
    const ranked = rankCandidates(nodes, request.cf);

    // Diagnostic endpoint showing live Mini-Jev bandit weights & ranked pool for caller.
    if (url.pathname === "/router/stats") {
      return new Response(
        JSON.stringify({
          ok: true,
          router: "mini-jev-ucb-geo-v1",
          manifest_age_ms: cachedAt ? Date.now() - cachedAt : null,
          weights: banditWeights.map((v) => Number(v.toFixed(4))),
          caller_region: request.cf?.country || "unknown",
          candidates: ranked.map((c) => ({
            id: c.node.id,
            url: c.node.url,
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
      );
    }

    const isWs = (request.headers.get("Upgrade") || "").toLowerCase() === "websocket";
    const targetPath = isWs && (url.pathname === "/" || url.pathname === "")
      ? "/rpc"
      : url.pathname;

    if (isWs) {
      const requiredCap = targetPath === "/ws" ? "compact_ws" : null;
      const wsCandidates = requiredCap
        ? ranked.filter((c) => nodeSupports(c.node, requiredCap))
        : ranked;
      const pool = wsCandidates.length > 0 ? wsCandidates : ranked;
      for (const cand of pool) {
        const base = cand.node.url.replace(/\/$/, "");
        const t0 = Date.now();
        try {
          const resp = await fetch(`${base}${targetPath}${url.search}`, {
            method: request.method,
            headers: buildForwardHeaders(request, env, base),
          });
          const rtt = Date.now() - t0;
          if (resp.status === 101 || resp.webSocket) {
            const reward = clamp(1.0 - rtt / 1000, 0.05, 1.0);
            updateBandit(cand.node.id, cand.x, reward, rtt, true);
            return resp;
          }
          updateBandit(cand.node.id, cand.x, -1.0, rtt, false);
        } catch {
          updateBandit(cand.node.id, cand.x, -1.0, Date.now() - t0, false);
        }
      }
      return new Response("All Challenger Mesh relays unreachable", { status: 503 });
    }

    // Standard HTTP (/health, /ready, /unl, /rpc POST, etc.) with bandit geo-failover
    const httpPath = url.pathname === "/" ? "/health" : url.pathname;
    const isBodyMethod = request.method !== "GET" && request.method !== "HEAD";
    let bodyBuf = undefined;
    if (isBodyMethod) {
      bodyBuf = await request.arrayBuffer();
      if (bodyBuf.byteLength > 256 * 1024) {
        return new Response(JSON.stringify({ error: "payload_too_large" }), {
          status: 413,
          headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
        });
      }
    }
    const requiredHttpCap = httpPath === "/unl"
      ? "unl"
      : (isBodyMethod && (httpPath === "/rpc" || httpPath === "/") ? "http_rpc" : null);
    const httpCandidates = requiredHttpCap
      ? ranked.filter((c) => nodeSupports(c.node, requiredHttpCap))
      : ranked;
    const httpPool = httpCandidates.length > 0 ? httpCandidates : ranked;

    for (const cand of httpPool) {
      const base = cand.node.url.replace(/\/$/, "");
      const t0 = Date.now();
      try {
        const resp = await fetch(`${base}${httpPath}${url.search}`, {
          method: request.method,
          headers: buildForwardHeaders(request, env, base),
          body: bodyBuf,
          signal: AbortSignal.timeout(3000),
        });
        const rtt = Date.now() - t0;
        if (resp.status === 405 && isBodyMethod) {
          // Relay doesn't support HTTP POST RPC yet; fail over without penalizing WS health.
          continue;
        }
        if (resp.ok || resp.status < 500) {
          const reward = clamp(1.0 - rtt / 1000, 0.05, 1.0);
          updateBandit(cand.node.id, cand.x, reward, rtt, true);
          const out = new Response(resp.body, resp);
          out.headers.set("X-Challenger-Region", String(cand.node.region || "community"));
          out.headers.set("X-Challenger-Relay", base);
          out.headers.set("X-Challenger-Node-Id", String(cand.node.id || "unknown"));
          out.headers.set("X-Challenger-Node-Tier", String(cand.node.tier || "free"));
          out.headers.set("X-Challenger-Bandit-Score", cand.score.toFixed(3));
          out.headers.set("Access-Control-Allow-Origin", "*");
          return out;
        }
        updateBandit(cand.node.id, cand.x, -1.0, rtt, false);
      } catch {
        updateBandit(cand.node.id, cand.x, -1.0, Date.now() - t0, false);
      }
    }

    return new Response(JSON.stringify({ error: "all_relays_unreachable" }), {
      status: 503,
      headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
    });
  },
};
