// Android's offer to install the site as an app (beforeinstallprompt). It comes
// once per page load, on whichever page loaded first, so it is kept here for the
// dashboard's hint (InstallHint) to use.
export type InstallEvent = Event & { prompt: () => Promise<unknown> };

const DISMISSED = "hc-install-hint";
let offer: InstallEvent | null = null;
const listeners = new Set<() => void>();

export const getOffer = () => offer;

export function setOffer(next: InstallEvent | null) {
  offer = next;
  for (const l of listeners) l();
}

export function subscribeOffer(listener: () => void) {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}

export const installed = () => window.matchMedia("(display-mode: standalone)").matches || (navigator as Navigator & { standalone?: boolean }).standalone === true;

export function dismissedBefore() {
  try {
    return localStorage.getItem(DISMISSED) !== null;
  } catch {
    return false;
  }
}

export function rememberDismissed() {
  try {
    localStorage.setItem(DISMISSED, "dismissed");
  } catch {
    // Private browsing: it will be offered again.
  }
}
