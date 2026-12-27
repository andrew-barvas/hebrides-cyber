// Shows /offline.html when a page can't be reached. That file is the only thing
// ever stored: no page, no answer from the API, nothing about a customer. Don't
// add caching here: old results shown as today's are worse than none.
// Registered by src/components/app-shell/OfflineSupport.tsx, which also takes it
// away when OFFLINE_PAGE_OFF=true.
const CACHE = "hc-offline-v1";
const PAGE = "/offline.html";

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.add(new Request(PAGE, { cache: "reload" }))));
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((names) => Promise.all(names.filter((n) => n.startsWith("hc-") && n !== CACHE).map((n) => caches.delete(n))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  if (event.request.mode !== "navigate") return;
  event.respondWith(fetch(event.request).catch(async () => (await caches.match(PAGE)) ?? Response.error()));
});
