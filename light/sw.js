const CACHE = "challenger-light-v18";
const SHELL = [
  "./",
  "./index.html",
  "./app.js",
  "./pay.js",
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

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (
    event.request.method !== "GET" ||
    url.origin !== self.location.origin ||
    url.pathname.endsWith("/ws") ||
    url.pathname.endsWith("/unl") ||
    url.pathname.endsWith("/health")
  ) {
    return;
  }
  event.respondWith(fetch(event.request).catch(() => caches.match(event.request)));
});
