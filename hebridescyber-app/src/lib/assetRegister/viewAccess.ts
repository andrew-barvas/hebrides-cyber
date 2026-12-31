// Who is asking for register views, on which account: the register's own rules
// (http.ts), plus a signed-in session and the edit limit for a change. Answers
// the request itself and returns null when they may not.
import type { NextApiRequest, NextApiResponse } from "next";
import { supabaseAdmin, type ApiCaller } from "../apiAuth";
import { checkRateLimit } from "../rateLimit";
import type { ViewScope } from "../savedViews";
import { firstQueryValue, REGISTER_EDIT_POLICY, REGISTER_READ_POLICY, resolveRegisterContext } from "./http";

export async function registerViewAccess(req: NextApiRequest, res: NextApiResponse, route: string, caller: ApiCaller | null, account: string | string[] | undefined): Promise<ViewScope | null> {
  if (!caller) {
    res.status(401).json({ error: "Unauthorized" });
    return null;
  }
  if (caller.via !== "session") {
    res.status(403).json({ error: "Saved views are used from a logged-in session." });
    return null;
  }
  const reading = req.method === "GET";
  const limit = await checkRateLimit(caller.ownerId, reading ? "asset-register-read" : "asset-register-edit", reading ? REGISTER_READ_POLICY : REGISTER_EDIT_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    res.status(429).json({ error: "Too many requests. Please try again shortly." });
    return null;
  }
  const ctx = await resolveRegisterContext(supabaseAdmin, res, route, caller.ownerId, firstQueryValue(account));
  return ctx && { ownerId: ctx.ownerId, callerId: caller.ownerId, role: ctx.role };
}
