// POST /api/account/scan-frequency { targetUrl, everyDays: null | 3 | 7 } — scan
// one of the caller's own sites less often than their plan allows (migration
// 147). null goes back to the plan's schedule.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { SITE_INTERVAL_CHOICES } from "@/lib/scanCadence";
import { parseBody } from "@/lib/validate";

const bodySchema = z.object({
  targetUrl: z.string().url(),
  everyDays: z.union(SITE_INTERVAL_CHOICES.map((d) => z.literal(d)) as [z.ZodLiteral<3>, z.ZodLiteral<7>]).nullable(),
});

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;

  const { data, error } = await supabaseAdmin
    .from("monitored_targets")
    .update({ scan_every_days: body.everyDays })
    .eq("owner", caller.ownerId)
    .eq("target_url", body.targetUrl)
    .select("id");
  if (error) return respondInternalError(res, "account/scan-frequency", error);
  if (!data?.length) return res.status(404).json({ error: "That site isn't one of your monitored sites." });

  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: caller.ownerId,
    action: "scan_frequency.updated",
    resourceType: "monitored_target",
    resourceId: (data[0] as { id: string }).id,
    metadata: { every_days: body.everyDays },
  });
  return res.status(200).json({ ok: true });
}
