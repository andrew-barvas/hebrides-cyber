// When an API key stops working (migration 194). No end date means it works
// until it's revoked. Safe for the browser: it reads no data.

/** What a customer can choose, in days. */
export const KEY_LIFETIMES = [30, 90, 180, 365] as const;
export const DEFAULT_KEY_LIFETIME = 365;
/** How long before the end we write, and the dashboard points it out. */
export const ENDING_SOON_DAYS = 14;
export const DAY_MS = 86_400_000;

export type KeyEndState = "none" | "ahead" | "soon" | "ended";

/** An end date that can't be read counts as past, so a damaged one never lets a key in. */
export function keyEndState(expiresAt: string | null | undefined, now: Date = new Date()): KeyEndState {
  if (expiresAt === null || expiresAt === undefined) return "none";
  const left = Date.parse(expiresAt) - now.getTime();
  if (!(left > 0)) return "ended";
  return left <= ENDING_SOON_DAYS * DAY_MS ? "soon" : "ahead";
}

export const keyEndsAt = (days: number | null, now: Date = new Date()): string | null => (days === null ? null : new Date(now.getTime() + days * DAY_MS).toISOString());
