// POST /api/account/two-factor { change: "enabled" | "removed", factorId }
// Records a change to the caller's own two-factor sign-in in their activity log.
// The change itself happens between the browser and Supabase, which we don't
// see, so the browser says what it did and Supabase's list of the person's
// authenticators has to agree. It is a record, not a control: a change made
// without our page isn't recorded.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { checkRateLimit } from "@/lib/rateLimit";
import { parseBody } from "@/lib/validate";

const schema = z.object({ change: z.enum(["enabled", "removed"]), factorId: z.string().uuid() }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Only available from a logged-in session." });
  const body = parseBody(schema, req.body, res);
  if (!body) return;
  const limit = await checkRateLimit(caller.ownerId, "two-factor-record", { max: 20, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many changes. Try again later." });
  }

  const { data, error } = await supabaseAdmin.auth.admin.mfa.listFactors({ userId: caller.ownerId });
  if (error) return respondInternalError(res, "account/two-factor", error);
  const factors = data?.factors ?? [];
  const factor = factors.find((f) => f.id === body.factorId);
  const agrees = body.change === "enabled" ? factor?.status === "verified" : factor === undefined;
  if (!agrees) return res.status(409).json({ error: "That isn't how your sign-in is set up." });

  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: caller.ownerId,
    action: body.change === "enabled" ? "two_factor.enabled" : "two_factor.removed",
    resourceType: "user",
    resourceId: caller.ownerId,
    metadata: { authenticators: factors.filter((f) => f.status === "verified").length },
  });
  return res.status(200).json({ recorded: true });
}
