// The address someone checked at /check before creating an account (CM-06), so
// they needn't type it again to verify it. Kept in their own browser for a day
// and only when they press "Create a free account". Both ways of signing up
// finish in the browser they started in, so the server never needs it. It is
// a typed-in address and nothing more: the site still has to be verified.
const KEY = "hc-checked-site";
const KEEP_MS = 24 * 60 * 60 * 1000;

export function rememberCheckedSite(url: string, now = Date.now()): void {
  try {
    localStorage.setItem(KEY, JSON.stringify({ url, at: now }));
  } catch {
    // Blocked storage: they type it again, as before.
  }
}

export function forgetCheckedSite(): void {
  try {
    localStorage.removeItem(KEY);
  } catch {
    // Nothing was kept.
  }
}

/** The site's origin, or null when there's none, it's over a day old, or it isn't a web address. */
export function checkedSite(now = Date.now()): string | null {
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return null;
    const { url, at } = JSON.parse(raw) as { url?: unknown; at?: unknown };
    const age = typeof at === "number" ? now - at : NaN;
    const site = new URL(String(url));
    if (age >= 0 && age < KEEP_MS && /^https?:$/.test(site.protocol)) return site.origin;
  } catch {
    // Unreadable, so no use to anyone.
  }
  forgetCheckedSite();
  return null;
}
