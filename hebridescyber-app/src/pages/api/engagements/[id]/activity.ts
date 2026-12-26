// POST /api/engagements/{id}/activity — the customer's answer for one entry in
// the shared test log: did their own defences block it, raise an alert, only
// record it, or miss it? (The defence check, src/lib/engagementDefence.ts.)
// The engagement's owner only, session only: an admin can read the answers but
// not give them. An entry that isn't shared answers 404. A database write only.
//
// GET gives the shared entries as a CSV file (engagementTimeline.ts).
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { resolveEngagementAccess } from "@/lib/engagementAccess";
import { DEFENCE_RESPONSES } from "@/lib/engagementDefence";
import { loadActivity } from "@/lib/engagementProgress";
import { timelineCsv } from "@/lib/engagementTimeline";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements/[id]/activity";
const NOT_FOUND = { error: "That entry isn't in the shared test log." };

const bodySchema = z.object({
  activityId: z.string().uuid(),
  response: z.enum(DEFENCE_RESPONSES),
  noticedAt: z.string().datetime().nullable().optional(),
  note: z.string().trim().max(2000).optional(),
});

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST" && req.method !== "GET") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveEngagementAccess(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  if (req.method === "GET") {
    const loaded = await loadActivity(supabaseAdmin, access.engagement.id, "customer");
    if (!loaded.ok) return respondInternalError(res, ROUTE, loaded.error, { publicMessage: "Could not produce the file. Try again in a minute." });
    res.setHeader("Cache-Control", "private, no-store");
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="test-timeline-${String(access.engagement.reference ?? "").replace(/[^A-Za-z0-9-]/g, "")}.csv"`);
    return res.status(200).send(timelineCsv(loaded.data));
  }
  if (!access.isOwner) return res.status(403).json({ error: "Only the customer can answer the defence check." });
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  if (holdsSecret(body.note)) return res.status(400).json({ error: HOLDS_SECRET });

  const { data, error } = await supabaseAdmin
    .from("engagement_activity")
    .select("id, started_at")
    .eq("id", body.activityId)
    .eq("engagement_id", access.engagement.id)
    .not("shared_at", "is", null)
    .maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error, { publicMessage: "Could not load that entry" });
  if (!data) return res.status(404).json(NOT_FOUND);

  // A time only means something when somebody, or something, was told.
  const noticedAt = body.response === "blocked" || body.response === "alerted" ? (body.noticedAt ?? null) : null;
  if (noticedAt && Date.parse(noticedAt) < Date.parse((data as { started_at: string }).started_at)) {
    return res.status(400).json({ error: "The time it was noticed can't be before the test started." });
  }
  if (noticedAt && Date.parse(noticedAt) > Date.now() + 60_000) return res.status(400).json({ error: "The time it was noticed can't be in the future." });

  const now = new Date().toISOString();
  const { error: saveError } = await supabaseAdmin
    .from("engagement_activity")
    .update({ response: body.response, noticed_at: noticedAt, response_note: body.note ?? "", responded_by: access.callerId, responded_at: now })
    .eq("id", body.activityId)
    .eq("engagement_id", access.engagement.id);
  if (saveError) return respondInternalError(res, ROUTE, saveError, { publicMessage: "Could not save your answer" });
  await logAuditEvent(supabaseAdmin, { actorId: access.callerId, ownerId: access.engagement.owner, action: "engagement_activity.answered", resourceType: "engagement", resourceId: access.engagement.id, metadata: { activity_id: body.activityId, response: body.response } });
  return res.status(200).json({ ok: true });
}
