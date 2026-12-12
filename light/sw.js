const CACHE_NAME = "challenger-light-v82";
const SHELL = [
  "./",
  "./index.html",
  "./terms.html",
  "./app.js?v=79",
  "./pay.js?v=77",
  "./qr.js?v=60",
  "./worker.js",
  "./challenger-light.js",
  "./pkg/xrpl_light_wasm.js",
  "./pkg/xrpl_light_wasm_bg.wasm",
  "./manifest.webmanifest",
  "./icon-192.png",
  "./icon-512.png",
  "./apple-touch-icon.png",
  "./hero.jpg",
];
const SHELL_URLS = new Set(SHELL.map((u) => new URL(u, self.location.href).href));
const STATIC_ASSET_RE = /\.(?:js|wasm|png|jpe?g|svg|ico|css|woff2)$/i;

function isCacheFirstAsset(url) {
  if (url.pathname.endsWith("/manifest.webmanifest")) return false;
  return SHELL_URLS.has(url.href)
    ? STATIC_ASSET_RE.test(url.pathname)
    : !url.search && STATIC_ASSET_RE.test(url.pathname);
}

function isCacheableRequest(req, url) {
  if (SHELL_URLS.has(url.href)) return true;
  if (url.search) return false;
  return (
    req.mode === "navigate" ||
    url.pathname.endsWith("/manifest.webmanifest") ||
    STATIC_ASSET_RE.test(url.pathname)
  );
}

function safeSameOriginUrl(relUrl) {
  const fallback = new URL("./", self.location.href).href;
  try {
    const parsed = new URL(String(relUrl || "./"), self.location.href);
    if (parsed.origin !== self.location.origin) return fallback;
    return parsed.href;
  } catch {
    return fallback;
  }
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) =>
        Promise.all(
          SHELL.map(async (url) => {
            const res = await fetch(url, { cache: "reload" });
            if (!res.ok || res.status !== 200) {
              throw new Error(`Precache failed for ${url}: HTTP ${res.status}`);
            }
            await cache.put(url, res);
          })
        )
      )
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener("message", (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;
  if (msg.type === "SKIP_WAITING") {
    self.skipWaiting();
  } else if (msg.type === "GET_VERSION") {
    const reply = { type: "sw_version", version: CACHE_NAME };
    if (event.ports && event.ports[0]) {
      event.ports[0].postMessage(reply);
    } else if (event.source && event.source.postMessage) {
      event.source.postMessage(reply);
    }
  }
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;

  let url;
  try {
    url = new URL(req.url);
  } catch {
    return;
  }

  if (
    url.origin !== self.location.origin ||
    url.pathname === "/api" ||
    url.pathname.startsWith("/api/") ||
    url.pathname.endsWith("/ws") ||
    url.pathname.endsWith("/unl") ||
    url.pathname.endsWith("/health")
  ) {
    return;
  }

  const shouldCache = isCacheableRequest(req, url);

  if (isCacheFirstAsset(url)) {
    event.respondWith(
      (async () => {
        const cached = await caches.match(req);
        if (cached) return cached;
        const fresh = await fetch(req);
        if (shouldCache && fresh && fresh.ok && fresh.status === 200 && fresh.type === "basic") {
          const copy = fresh.clone();
          event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.put(req, copy)));
        }
        return fresh;
      })()
    );
    return;
  }

  event.respondWith(
    (async () => {
      try {
        const fresh = await fetch(req);
        if (shouldCache && fresh && fresh.ok && fresh.status === 200 && fresh.type === "basic") {
          const copy = fresh.clone();
          event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.put(req, copy)));
        }
        return fresh;
      } catch (err) {
        const cached = await caches.match(req);
        if (cached) return cached;
        if (req.mode === "navigate") {
          const fallback = await caches.match("./index.html");
          if (fallback) return fallback;
        }
        throw err;
      }
    })()
  );
});

self.addEventListener("push", (event) => {
  let data = {};
  if (event.data) {
    try {
      data = event.data.json();
    } catch {
      try {
        data = { body: event.data.text() };
      } catch {
        data = {};
      }
    }
  }
  const title = data.title || "Challenger Light";
  const body = data.body || "New verified XRPL Light alert.";
  const url = data.url || "./";
  const opts = {
    body,
    icon: new URL("./icon-192.png", self.location.href).href,
    data: { url },
  };
  if (data.tag) {
    opts.tag = data.tag;
  }

  event.waitUntil(
    (async () => {
      let showErr = null;
      try {
        await self.registration.showNotification(title, opts);
      } catch (err) {
        showErr = String(err && err.message ? err.message : err);
        try {
          await self.registration.showNotification(title, { body, data: { url } });
          showErr = null;
        } catch (err2) {
          showErr = String(err2 && err2.message ? err2.message : err2);
        }
      }
      try {
        const clients = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
        for (const c of clients) {
          c.postMessage({
            type: showErr ? "push_error" : "push_received",
            title,
            body,
            error: showErr,
            version: CACHE_NAME,
          });
        }
      } catch {}
    })()
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const relUrl = (event.notification.data && event.notification.data.url) || "./";
  const targetUrl = safeSameOriginUrl(relUrl);

  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((windowClients) => {
      for (const client of windowClients) {
        if (client.url.startsWith(self.location.origin) && "focus" in client) {
          client.postMessage({ type: "push_navigate", url: targetUrl });
          return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
      return undefined;
    })
  );
});
