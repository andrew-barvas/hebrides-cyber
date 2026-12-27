"use client";

// Registers public/sw.js, which shows an offline page and stores nothing else.
// Only in the signed-in area, so a visitor to the public site gets nothing put
// on their device. OFFLINE_PAGE_OFF=true removes it from each device on its next
// visit to the dashboard.
import { useEffect } from "react";

export default function OfflineSupport({ on }: { on: boolean }) {
  useEffect(() => {
    if (!("serviceWorker" in navigator)) return;
    const work = on ? navigator.serviceWorker.register("/sw.js") : remove();
    // Nothing on the page depends on it.
    work.catch((err: unknown) => console.warn("offline page:", err));
  }, [on]);
  return null;
}

async function remove() {
  for (const r of await navigator.serviceWorker.getRegistrations()) await r.unregister();
  for (const name of await caches.keys()) if (name.startsWith("hc-")) await caches.delete(name);
}
