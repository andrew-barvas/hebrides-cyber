import type { User } from "@supabase/supabase-js";

/**
 * The `aal` claim of a Supabase access token ("aal1" = one factor, "aal2" = a
 * TOTP factor was also verified this session), or null when the token can't be
 * read. This only decodes the payload: it never vouches for the token, so call
 * it on a token `auth.getUser` has already accepted, as every caller does.
 */
export function tokenAssuranceLevel(token: string): string | null {
  const payload = token.split(".")[1];
  if (!payload) return null;
  try {
    const json = JSON.parse(Buffer.from(payload.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8")) as {
      aal?: unknown;
    };
    return typeof json.aal === "string" ? json.aal : null;
  } catch {
    return null;
  }
}

/**
 * Whether a session may act for its account. Someone who turned on two-step
 * sign-in must have completed it in this session; the pages ask for it, but a
 * token taken straight from the sign-in service would otherwise skip the ask.
 * Call it after `auth.getUser` has accepted the token. The factor list comes
 * from that same answer, so it is the server's record, not the browser's.
 */
export function sessionMeetsTwoFactor(user: Pick<User, "factors">, token: string): boolean {
  const enrolled = user.factors?.some((f) => f.status === "verified") ?? false;
  return !enrolled || tokenAssuranceLevel(token) === "aal2";
}
