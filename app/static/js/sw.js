// Service Worker: speichert nur die App-Hülle (CSS, JS, Icons, Offline-Seite).
// Seiten und Daten kommen immer frisch vom Server – ein veralteter
// Sicherheitsstand soll nie angezeigt werden.
const VERSION = "__VERSION__";
const CACHE = `moni-shell-${VERSION}`;
const SHELL = [
  "/offline",
  `/static/css/app.css?v=${VERSION}`,
  `/static/js/theme.js?v=${VERSION}`,
  `/static/js/app.js?v=${VERSION}`,
  "/static/js/htmx.min.js?v=2.0.4",
  "/static/icons/icon.svg",
  "/static/icons/apple-touch-icon.png",
  "/static/icons/icon-192.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k.startsWith("moni-shell-") && k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  if (req.mode === "navigate") {
    event.respondWith(fetch(req).catch(() => caches.match("/offline")));
    return;
  }

  if (url.pathname.startsWith("/static/")) {
    event.respondWith(
      caches.match(req).then((hit) => hit || fetch(req).then((res) => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put(req, copy));
        }
        return res;
      }))
    );
  }
});
