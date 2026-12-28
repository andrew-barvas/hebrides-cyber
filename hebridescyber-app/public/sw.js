// Shows /offline.html when a page can't be reached, and urgent alerts to someone
// who asked for them (src/lib/webPush.ts). The offline page is the only thing
// ever stored: no page, no answer from the API, nothing about a customer. Don't
// add caching here: old results shown as today's are worse than none.
// An alert never says which site or what is wrong: it can show on a locked phone.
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

self.addEventListener("push", (event) => {
  let url = "/dashboard";
  try {
    url = event.data.json().url;
  } catch {
    // Still shown: a browser takes the permission away from a push that shows nothing.
  }
  event.waitUntil(
    self.registration.showNotification("Something needs your attention", {
      body: "Open Hebrides Cyber to see what it is.",
      icon: "/icon-192.png",
      tag: "hc-urgent", // a second one replaces the first instead of piling up
      renotify: true,
      data: { url },
    }),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const page = new URL(event.notification.data?.url ?? "/dashboard", self.location.origin);
  // Only ever our own site.
  event.waitUntil(self.clients.openWindow(page.origin === self.location.origin ? page.href : "/dashboard"));
});
