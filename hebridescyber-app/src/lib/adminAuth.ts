import type { NextApiRequest } from "next";
import { tokenAssuranceLevel } from "./sessionAssurance";
import { signInTooOld } from "./signInAge";
import { supabaseAdmin } from "./supabaseAdmin";

export { supabaseAdmin, tokenAssuranceLevel };

function bearerToken(req: NextApiRequest): string | null {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith("Bearer ")) return null;
  return authHeader.slice("Bearer ".length);
}

/**
 * Admin powers need a two-factor session (audit gap G-02). A password or a
 * magic link alone must not reach the admin panel: it can publish Threat Watch
 * alerts to every customer, erase accounts and read every tenant's data. An
 * admin without TOTP enrols at /account/security, which isn't an admin route,
 * so this can't lock anyone out for good.
 */
export async function requireAdmin(req: NextApiRequest): Promise<string | null> {
  const token = bearerToken(req);
  if (!token) return null;
  // A missing SUPABASE_URL/SERVICE_ROLE_KEY now throws inside supabaseAdmin's
  // lazy getter rather than at import — catch it here so that surfaces as
  // "not an admin" (null) instead of an unhandled 500 in every admin route.
  try {
    const { data, error } = await supabaseAdmin.auth.getUser(token);
    if (error || !data.user) return null;
    if (tokenAssuranceLevel(token) !== "aal2" || signInTooOld(token)) return null;
    const { data: profile } = await supabaseAdmin
      .from("users")
      .select("is_admin")
      .eq("id", data.user.id)
      .maybeSingle();
    return profile?.is_admin ? data.user.id : null;
  } catch {
    return null;
  }
}

/**
 * Who is signed in, on the terms requireAdmin asks of an admin (a session, never
 * an API key, with two-step sign-in used and a recent sign-in), but without
 * asking whether they are one. It opens nothing by itself: engagementStaff.ts
 * goes on to check that the person is assigned to the engagement.
 */
export async function twoStepUser(req: NextApiRequest): Promise<string | null> {
  const token = bearerToken(req);
  if (!token) return null;
  const { data, error } = await supabaseAdmin.auth.getUser(token);
  if (error || !data.user) return null;
  return tokenAssuranceLevel(token) !== "aal2" || signInTooOld(token) ? null : data.user.id;
}

/**
 * For a non-admin route that lets an admin reach past their own tenant (for
 * example reading another owner's report): true only for a session, not an
 * API key, whose token carries aal2. Call it after the route has already
 * authenticated the caller with the same bearer token.
 */
export function hasTwoFactorSession(req: NextApiRequest, via: "key" | "session"): boolean {
  if (via !== "session") return false;
  const token = bearerToken(req);
  return token !== null && tokenAssuranceLevel(token) === "aal2";
}
