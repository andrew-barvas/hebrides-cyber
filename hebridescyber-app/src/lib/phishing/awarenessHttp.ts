// Shared front door for the customer's /api/awareness/* routes: a signed-in
// session (not an API key), access to the account (access.ts), and the
// account owner on Pro or above (planAccess.ts).
import type { NextApiRequest, NextApiResponse } from "next";
import { supabaseAdmin, type ApiCaller } from "../apiAuth";
import { respondInternalError } from "../apiError";
import { planGate } from "../planAccess";
import { resolveAwarenessAccess, type AwarenessAccess, type AwarenessPermissions } from "./access";
import { PHISHING_TIER } from "./config";

export const AWARENESS_NOT_READY = "Phishing awareness isn't switched on yet.";

/** `caller` is the route's own `authenticateApiRequest(req)` result, so each route visibly identifies its caller (LIVE-1). */
export async function awarenessCaller(req: NextApiRequest, res: NextApiResponse, route: string, caller: ApiCaller | null, need?: keyof AwarenessPermissions): Promise<AwarenessAccess | null> {
  if (!caller) {
    res.status(401).json({ error: "Missing or invalid Authorization header" });
    return null;
  }
  if (caller.via !== "session") {
    res.status(403).json({ error: "Phishing awareness can only be managed from a logged-in session." });
    return null;
  }
  const account = typeof req.query.account === "string" ? req.query.account : null;
  let access: AwarenessAccess;
  try {
    const r = await resolveAwarenessAccess(supabaseAdmin, caller.ownerId, account);
    if (!r.ok) {
      res.status(r.status).json({ error: r.error });
      return null;
    }
    access = r.access;
  } catch (err) {
    respondInternalError(res, route, err as { message?: string });
    return null;
  }
  const gate = await planGate(supabaseAdmin, access.ownerId, PHISHING_TIER);
  if (gate === "error") {
    respondInternalError(res, route, { message: "plan lookup failed" }, { publicMessage: "Could not check the plan. Try again." });
    return null;
  }
  if (gate === "denied") {
    res.status(403).json({ error: "Phishing awareness is on the Pro plan and above.", code: "plan_required" });
    return null;
  }
  if (need && !access.can[need]) {
    res.status(403).json({ error: "You don't have permission to do that on this account." });
    return null;
  }
  return access;
}
