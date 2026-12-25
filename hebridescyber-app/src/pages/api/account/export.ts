// GET /api/account/export: the signed-in person's own account as one JSON file
// (/privacy: data portability). What it holds is decided in accountExport.ts.
//
// Session only, because a leaked API key must not hand over the account. It
// takes no account parameter: the only account it can read is the caller's, so
// a team member gets their own data, never the owner's.
import type { NextApiRequest, NextApiResponse } from "next";
import { buildAccountExport } from "@/lib/accountExport";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { checkRateLimit } from "@/lib/rateLimit";

// Next warns about answers over 4 MB; an account with many sites can pass that.
export const config = { api: { responseLimit: false } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Sign in to download your data. An API key can't." });

  // It reads every table, so not often; more than once, so a failure can be retried.
  const limit = await checkRateLimit(caller.ownerId, "account-export", { max: 3, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "You can download your data three times an hour. Try again later." });
  }

  const result = await buildAccountExport(supabaseAdmin, caller.ownerId);
  if (!result.ok) return respondInternalError(res, "account/export", result.error, { publicMessage: "We couldn't prepare your data. Please try again." });

  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: caller.ownerId,
    action: "account.data_exported",
    resourceType: "user",
    resourceId: caller.ownerId,
  });

  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="hebrides-cyber-data-${new Date().toISOString().slice(0, 10)}.json"`);
  res.setHeader("Cache-Control", "no-store");
  return res.status(200).send(JSON.stringify(result.export, null, 2));
}
