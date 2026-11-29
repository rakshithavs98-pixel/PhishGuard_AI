/* Cache the app shell and versioned same-origin assets only. Never cache API, input or result traffic. */
const CACHE_NAME = "phishguard-shell-v2";
const SHELL = ["/", "/icon.svg", "/icon-192.png", "/icon-512.png", "/manifest.webmanifest"];
self.addEventListener("install", event => {
  event.waitUntil(caches.open(CACHE_NAME).then(cache => cache.addAll(SHELL)).catch(() => undefined));
  self.skipWaiting();
});
self.addEventListener("activate", event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(key => key.startsWith("phishguard-shell-") && key !== CACHE_NAME).map(key => caches.delete(key)))));
  self.clients.claim();
});
self.addEventListener("fetch", event => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== "GET" || url.origin !== self.location.origin || url.pathname.startsWith("/api/")) return;
  const isVersionedAsset = url.pathname.startsWith("/_next/static/") || url.pathname === "/icon.svg" || url.pathname === "/icon-192.png" || url.pathname === "/icon-512.png" || url.pathname === "/manifest.webmanifest";
  if (isVersionedAsset) {
    event.respondWith(caches.open(CACHE_NAME).then(async cache => {
      const cached = await cache.match(request);
      const network = fetch(request).then(response => {
        if (response.ok && response.type === "basic") cache.put(request, response.clone()).catch(() => undefined);
        return response;
      }).catch(() => null);
      return cached || await network || Response.error();
    }));
    return;
  }
  if (request.mode === "navigate") {
    event.respondWith(fetch(request).then(response => {
      if (response.ok && url.pathname === "/") caches.open(CACHE_NAME).then(cache => cache.put("/", response.clone())).catch(() => undefined);
      return response;
    }).catch(() => caches.match("/").then(response => response || Response.error())));
  }
});
