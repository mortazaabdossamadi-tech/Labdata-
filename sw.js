/* Merso PWA — static app shell only; clinical logic and license code remain untouched. */
const CACHE_NAME = "merso-vip-v15-shell-v2";
const APP_SHELL = [
  "/merso-vip-v15.html",
  "/manifest.webmanifest",
  "/icon.svg",
  "/apple-touch-icon.png"
];

self.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_NAME);
    await cache.addAll(APP_SHELL);
    await self.skipWaiting();
  })());
});

self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    const names = await caches.keys();
    await Promise.all(names.filter((name) => name.startsWith("merso-vip-v15-shell-") && name !== CACHE_NAME).map((name) => caches.delete(name)));
    await self.clients.claim();
  })());
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  if (request.mode === "navigate") {
    event.respondWith((async () => {
      try {
        const response = await fetch(request);
        if (response && response.ok) {
          const cache = await caches.open(CACHE_NAME);
          await cache.put("/merso-vip-v15.html", response.clone());
        }
        return response;
      } catch (_) {
        const cached = await caches.match("/merso-vip-v15.html");
        return cached || new Response("برای بارگذاری اولیه، یک‌بار به اینترنت وصل شوید.", {
          status: 503,
          headers: { "Content-Type": "text/plain; charset=utf-8" }
        });
      }
    })());
    return;
  }

  event.respondWith((async () => {
    const cached = await caches.match(request);
    if (cached) return cached;
    return fetch(request);
  })());
});
