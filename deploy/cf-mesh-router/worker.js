// Challenger Mesh Global Edge Geo-Router (Cloudflare Worker)
// Routes wss://mesh.lukejudges.com & https://mesh.lukejudges.com to the nearest healthy relayer.

const RELAYS = {
  eu: "https://light.lukejudges.com",
  usEast: "https://us-east.light.lukejudges.com",
  usWest: "https://us-west.light.lukejudges.com",
  apac: "https://apac.light.lukejudges.com",
  gcc: "https://gcc.lukejudges.com",
};

const GCC_COUNTRIES = new Set([
  "AE", "SA", "QA", "KW", "BH", "OM", "JO", "EG", "LB", "IQ", "IL", "YE", "PS",
]);

function orderedRelays(cf) {
  const country = (cf?.country || "").toUpperCase();
  const continent = (cf?.continent || "").toUpperCase();
  const lon = Number(cf?.longitude ?? 0);

  if (GCC_COUNTRIES.has(country)) {
    return [["gcc", RELAYS.gcc], ["eu", RELAYS.eu], ["apac", RELAYS.apac]];
  }
  if (continent === "AS" || continent === "OC") {
    return [["apac", RELAYS.apac], ["gcc", RELAYS.gcc], ["us-west", RELAYS.usWest], ["eu", RELAYS.eu]];
  }
  if (continent === "NA" && lon < -100) {
    return [["us-west", RELAYS.usWest], ["us-east", RELAYS.usEast], ["eu", RELAYS.eu]];
  }
  if (continent === "NA" || continent === "SA") {
    return [["us-east", RELAYS.usEast], ["us-west", RELAYS.usWest], ["eu", RELAYS.eu]];
  }
  return [["eu", RELAYS.eu], ["gcc", RELAYS.gcc], ["us-east", RELAYS.usEast]];
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const isWs = (request.headers.get("Upgrade") || "").toLowerCase() === "websocket";
    const candidates = orderedRelays(request.cf);

    // Map root WebSocket `/` directly to `/rpc` for drop-in xrpl.js compatibility
    const targetPath = isWs && (url.pathname === "/" || url.pathname === "")
      ? "/rpc"
      : url.pathname;

    if (isWs) {
      for (const [region, base] of candidates) {
        try {
          const target = `${base}${targetPath}${url.search}`;
          const resp = await fetch(target, request);
          if (resp.status === 101 || resp.webSocket) return resp;
        } catch {
          // try next closest regional relayer
        }
      }
      return new Response("All Challenger Mesh relays unreachable", { status: 503 });
    }

    // Standard HTTP (/health, /ready, /unl, etc.) with automatic regional failover
    for (const [region, base] of candidates) {
      try {
        const target = `${base}${url.pathname === "/" ? "/health" : url.pathname}${url.search}`;
        const resp = await fetch(target, {
          method: request.method,
          headers: request.headers,
        });
        if (resp.ok || resp.status < 500) {
          const out = new Response(resp.body, resp);
          out.headers.set("X-Challenger-Region", region);
          out.headers.set("X-Challenger-Relay", base);
          out.headers.set("Access-Control-Allow-Origin", "*");
          return out;
        }
      } catch {
        // try next closest regional relayer
      }
    }
    return new Response(JSON.stringify({ error: "all_relays_unreachable" }), {
      status: 503,
      headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
    });
  },
};
