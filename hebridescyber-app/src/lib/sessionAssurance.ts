import type { User } from "@supabase/supabase-js";
import { signInTooOld } from "./signInAge";

/**
 * One claim of a Supabase access token, or null when it can't be read. This
 * only decodes the payload: it never vouches for the token, so call it on a
 * token `auth.getUser` has already accepted, as every caller does.
 */
function tokenClaim(token: string, name: "aal" | "session_id"): string | null {
  const payload = token.split(".")[1];
  if (!payload) return null;
  try {
    const json = JSON.parse(Buffer.from(payload.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8")) as Record<string, unknown>;
    const value = json[name];
    return typeof value === "string" ? value : null;
  } catch {
    return null;
  }
}

/** "aal1" = one factor, "aal2" = a TOTP factor was also verified this session. */
export const tokenAssuranceLevel = (token: string): string | null => tokenClaim(token, "aal");

/** Which sign-in the token belongs to (auth.sessions.id). */
export const tokenSessionId = (token: string): string | null => tokenClaim(token, "session_id");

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

/** The two things every request made with a sign-in needs: its second step, if there is one, and not to be too old. */
export function sessionMayAct(user: Pick<User, "factors">, token: string): boolean {
  return sessionMeetsTwoFactor(user, token) && !signInTooOld(token);
}
