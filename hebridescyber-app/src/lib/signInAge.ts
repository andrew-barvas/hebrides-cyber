// How long one sign-in lasts (MB-08). After this it stops working, however
// often it was used: the API refuses it (sessionAssurance.ts) and so does the
// database (migration 155, the same number of days). Pure, so the dashboard can
// say why before a request fails.
export const SIGN_IN_DAYS = 30;

/** What a token says about itself. Only decodes: it never vouches for the token. */
function claims(token: string): { amr?: unknown; iat?: unknown } | null {
  try {
    return JSON.parse(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"))) as { amr?: unknown; iat?: unknown } | null;
  } catch {
    return null;
  }
}

/**
 * When the sign-in behind an access token began: the earliest entry in its
 * "amr" list. Two-step sign-in adds a later one, which doesn't start it again.
 * Null when the token doesn't say.
 */
export function signedInAt(token: string): Date | null {
  const amr = claims(token)?.amr;
  const times = (Array.isArray(amr) ? amr : [])
    .map((a: unknown) => (a as { timestamp?: unknown } | null)?.timestamp)
    .filter((t): t is number => typeof t === "number" && Number.isFinite(t) && t > 0);
  return times.length > 0 ? new Date(Math.min(...times) * 1000) : null;
}

const DAY = 24 * 60 * 60 * 1000;

/** When the server made this token, or null when it doesn't say. */
function issuedAt(token: string): number | null {
  const iat = claims(token)?.iat;
  return typeof iat === "number" && Number.isFinite(iat) && iat > 0 ? iat * 1000 : null;
}

/**
 * The same limit, asked in a browser. It goes by when the server made the token,
 * not the device's clock: a phone set to next year would otherwise end every
 * sign-in as it began. A token is up to an hour old, so this ends an hour
 * early rather than keep a sign-in the server already refuses.
 */
export function signInEnded(token: string): boolean {
  return signInTooOld(token, new Date((issuedAt(token) ?? Date.now()) + 60 * 60 * 1000));
}

/** A token that doesn't say when it began is left to the database, which knows. */
export function signInTooOld(token: string, now: Date = new Date()): boolean {
  const began = signedInAt(token);
  return began !== null && now.getTime() - began.getTime() >= SIGN_IN_DAYS * DAY;
}
