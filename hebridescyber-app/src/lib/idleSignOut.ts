// Signing out of a device nobody has used for a while (MB-08). Off unless the
// person chooses it, for this browser only: the choice is kept here, not on the
// account, because it is about where the device is. IdleCover.tsx hides the
// page after 15 minutes either way; this ends the sign-in, so whoever picks the
// device up can't just press a button.
import { signedInAt } from "./signInAge";

/** When somebody last used a signed-in page in this browser, shared by its tabs. */
export const LAST_USED_KEY = "hc-last-used";
export const IDLE_SIGN_OUT_KEY = "hc-idle-sign-out";
/** Minutes. Each is longer than the cover's 15, which comes first. */
export const IDLE_SIGN_OUT_CHOICES = [30, 60, 240] as const;

function read(key: string): number {
  try {
    return Number(localStorage.getItem(key)) || 0;
  } catch {
    return 0; // Storage is off, so there is no choice to follow.
  }
}

/** The minutes chosen in this browser, or null when it is off. */
export function idleSignOutMinutes(): number | null {
  const minutes = read(IDLE_SIGN_OUT_KEY);
  return (IDLE_SIGN_OUT_CHOICES as readonly number[]).includes(minutes) ? minutes : null;
}

/** False when the browser wouldn't keep it. */
export function setIdleSignOut(minutes: number | null): boolean {
  try {
    if (minutes === null) localStorage.removeItem(IDLE_SIGN_OUT_KEY);
    else localStorage.setItem(IDLE_SIGN_OUT_KEY, String(minutes));
    return idleSignOutMinutes() === minutes;
  } catch {
    return false;
  }
}

/** Has nobody used it for the time chosen? Never true with no last use on record: that is a new sign-in. */
export function idleSignOutDue(lastUsed: number, now: number): boolean {
  const minutes = idleSignOutMinutes();
  return minutes !== null && lastUsed > 0 && now - lastUsed >= minutes * 60_000;
}

/** The same for a page being opened. A sign-in since the last use is a use. */
export function signInLeftIdle(token: string, now: number = Date.now()): boolean {
  const lastUsed = read(LAST_USED_KEY);
  return idleSignOutDue(lastUsed, now) && (signedInAt(token)?.getTime() ?? 0) <= lastUsed;
}

/** After a sign-out, so the next sign-in isn't measured from before it. */
export function forgetLastUse(): void {
  try {
    localStorage.removeItem(LAST_USED_KEY);
  } catch {
    // Nothing was kept.
  }
}
