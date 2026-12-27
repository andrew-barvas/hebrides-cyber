// How long one sign-in lasts (MB-08). After this it stops working, however
// often it was used: the API refuses it (sessionAssurance.ts) and so does the
// database (migration 155, the same number of days). Pure, so the dashboard can
// say why before a request fails.
export const SIGN_IN_DAYS = 30;

/**
 * When the sign-in behind an access token began: the earliest entry in its
 * "amr" list. Two-step sign-in adds a later one, which doesn't start it again.
 * Null when the token doesn't say. Only decodes: it never vouches for the token.
 */
export function signedInAt(token: string): Date | null {
  try {
    const payload = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    const amr = (JSON.parse(atob(payload)) as { amr?: unknown }).amr;
    const times = (Array.isArray(amr) ? amr : [])
      .map((a: unknown) => (a as { timestamp?: unknown } | null)?.timestamp)
      .filter((t): t is number => typeof t === "number" && Number.isFinite(t) && t > 0);
    return times.length > 0 ? new Date(Math.min(...times) * 1000) : null;
  } catch {
    return null;
  }
}

/** A token that doesn't say when it began is left to the database, which knows. */
export function signInTooOld(token: string, now: Date = new Date()): boolean {
  const began = signedInAt(token);
  return began !== null && now.getTime() - began.getTime() >= SIGN_IN_DAYS * 24 * 60 * 60 * 1000;
}
