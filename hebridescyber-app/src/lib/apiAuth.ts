// Shared caller resolution for the public REST API (/api/v1/*).
//
// Accepts two credential types against the same routes:
//   - an API key   (Authorization: Bearer hc_live_…) — CI, scripts, the Action
//   - a session JWT (Authorization: Bearer <supabase jwt>) — the dashboard
//
// Both resolve to the same { ownerId } so route handlers never branch on how
// the caller authenticated.
//
// An API key with an IP allowlist only authenticates from those addresses.
// From anywhere else it gets null — the same 401 as an unknown key — so a
// leaked key doesn't confirm to whoever holds it that it's real. The refusal
// is recorded on the key (last_blocked_ip/at) for its owner to see instead.
// Session JWTs are never IP-restricted: the allowlist is a property of a key.
import type { NextApiRequest, NextApiResponse } from "next";
import { recordUsage } from "./accountUsage";
import { keyAllows, LEGACY_SCOPES, type ApiScope, type RequiredScope } from "./apiScopes";
import { looksLikeApiKey, recordBlockedApiKeyUse, resolveApiKey } from "./apiKeys";
import { isIpAllowed } from "./ipAllowlist";
import { getClientIp } from "./rateLimit";
import { sessionMayAct } from "./sessionAssurance";
import { getSupabaseAdmin, supabaseAdmin } from "./supabaseAdmin";

export { supabaseAdmin };

export type ApiCaller = {
  ownerId: string;
  /** How the caller authenticated — used to gate key management to sessions. */
  via: "key" | "session";
  /** The key's scopes; absent for a session, which may do anything its account can. */
  scopes?: readonly ApiScope[] | null;
};

export type ScopedAuth =
  | { ok: true; caller: ApiCaller }
  | { ok: false; status: 401 }
  | { ok: false; status: 403; code: "insufficient_scope"; scope: RequiredScope };

/**
 * Resolves the caller and checks an API key holds `scope` (docs/THREAT-WATCH.md
 * §7.1). A bad credential is 401; a real key without the scope is 403
 * insufficient_scope. Sessions are never scope-limited.
 */
export async function authenticateApiScope(req: NextApiRequest, scope: RequiredScope): Promise<ScopedAuth> {
  const caller = await resolveCaller(req);
  if (!caller) return { ok: false, status: 401 };
  if (caller.scopes && !keyAllows(caller.scopes, scope)) return { ok: false, status: 403, code: "insufficient_scope", scope };
  return { ok: true, caller };
}

/** Answers a failed authenticateApiScope(). */
export function respondAuthFailure(res: NextApiResponse, auth: Exclude<ScopedAuth, { ok: true }>): void {
  if (auth.status === 401) {
    res.status(401).json({ error: "Missing or invalid Authorization header. Use: Authorization: Bearer <api-key>" });
    return;
  }
  const needed = auth.scope === "legacy" ? LEGACY_SCOPES.join(", ") : auth.scope;
  res.status(403).json({ error: `This API key doesn't have the ${needed} scope. Add it to the key under Integrations, API keys.`, code: "insufficient_scope" });
}

/** For /api/v1 routes: the caller, or null once the 401 or 403 has been sent. */
export async function requireApiScope(req: NextApiRequest, res: NextApiResponse, scope: RequiredScope): Promise<ApiCaller | null> {
  const auth = await authenticateApiScope(req, scope);
  if (auth.ok) return auth.caller;
  respondAuthFailure(res, auth);
  return null;
}

/**
 * The caller, or null when unauthenticated. `scope` defaults to "legacy":
 * routes that predate scopes need a key with every legacy scope, so a key
 * narrowed to (say) threats:read gets the same 401 here as an unknown key.
 * Routes that must answer 403 for a missing scope use requireApiScope.
 */
export async function authenticateApiRequest(req: NextApiRequest, scope: RequiredScope = "legacy"): Promise<ApiCaller | null> {
  const auth = await authenticateApiScope(req, scope);
  return auth.ok ? auth.caller : null;
}

async function resolveCaller(req: NextApiRequest): Promise<ApiCaller | null> {
  const auth = req.headers.authorization;
  if (!auth?.startsWith("Bearer ")) return null;
  const token = auth.slice(7).trim();
  if (!token) return null;

  // A bad credential is a 401, never a 500 — so a malformed token, an unknown
  // key, or an unreachable Supabase all resolve to "not authenticated" rather
  // than surfacing an exception (and a stack trace) to the caller.
  try {
    if (looksLikeApiKey(token)) {
      const resolved = await resolveApiKey(getSupabaseAdmin(), token);
      if (!resolved) return null;
      if (resolved.allowedCidrs.length > 0) {
        const ip = getClientIp(req);
        if (!isIpAllowed(ip, resolved.allowedCidrs)) {
          await recordBlockedApiKeyUse(getSupabaseAdmin(), resolved.keyId, ip);
          return null;
        }
      }
      // Started, not awaited: counting must not slow or fail the call.
      void recordUsage(getSupabaseAdmin(), resolved.ownerId, "api_call");
      return { ownerId: resolved.ownerId, via: "key", scopes: resolved.scopes };
    }

    const { data, error } = await getSupabaseAdmin().auth.getUser(token);
    if (error || !data.user) return null;
    if (!sessionMayAct(data.user, token)) return null;
    return { ownerId: data.user.id, via: "session" };
  } catch {
    return null;
  }
}
