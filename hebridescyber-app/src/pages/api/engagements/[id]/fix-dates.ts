// /api/engagements/<id>/fix-dates — agreeing when each finding will be fixed
// (src/lib/engagementFixDates.ts, migration 139).
//   GET  → { findings }: each confirmed finding, its agreed date, the offer still
//          waiting for an answer, and every date before
//   POST { action: "propose", findingIds, dueOn, note? } a reason is needed to
//          move a date already agreed
//   POST { action: "agree", proposalIds } the other side's newest offers only
// The engagement's owner and admins, session only. An admin acts as the testing
// team, and each time one opens it is audited (resolveEngagementAccess).
// Records only: nothing here starts a test.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { resolveEngagementAccess } from "@/lib/engagementAccess";
import { evidenceDeleteDate } from "@/lib/engagementHandling";
import { FIX_DATE_MAX_DAYS, FIX_DATE_NOTE_CHARS, agreeFixDates, loadFixDates, offerFixDate } from "@/lib/engagementFixDates";
import { notifyCustomer, notifyTeam } from "@/lib/engagementNotify";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements/[id]/fix-dates";
const ids = z.array(z.uuid()).min(1).max(500).transform((v) => [...new Set(v)]);
const dayFromNow = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
const bodySchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("propose"),
    findingIds: ids,
    dueOn: z.iso
      .date("choose a date")
      .refine((d) => d >= dayFromNow(0), "can't be in the past")
      .refine((d) => d <= dayFromNow(FIX_DATE_MAX_DAYS), "must be within two years"),
    note: z.string().trim().max(FIX_DATE_NOTE_CHARS).default(""),
  }),
  z.object({ action: z.literal("agree"), proposalIds: ids }),
]);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveEngagementAccess(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const { engagement, callerId, isOwner } = access;
  const fail = (error: { code?: string; message: string }, publicMessage: string) =>
    isMissingSchemaError(error) ? res.status(503).json({ error: "Fix dates aren't available yet." }) : respondInternalError(res, ROUTE, error, { publicMessage });
  res.setHeader("Cache-Control", "private, no-store");

  if (req.method === "GET") {
    const loaded = await loadFixDates(supabaseAdmin, engagement);
    return loaded.ok ? res.status(200).json({ findings: loaded.data }) : fail(loaded.error, "Could not load the fix dates");
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const audit = (action: string, metadata: Record<string, unknown>) => logAuditEvent(supabaseAdmin, { actorId: callerId, ownerId: engagement.owner, action, resourceType: "engagement", resourceId: engagement.id, metadata });

  if (body.action === "propose") {
    if (holdsSecret(body.note)) return res.status(400).json({ error: HOLDS_SECRET });
    // A reason goes with the evidence, so none is taken once that date has come:
    // it would be deleted the same night, and move the date the report gives.
    const kept = await supabaseAdmin.from("engagements").select("evidence_retention_days").eq("id", engagement.id).maybeSingle();
    if (kept.error || !kept.data) return fail(kept.error ?? { message: "no engagement row" }, "Could not save the date");
    const deleteOn = evidenceDeleteDate(engagement, (kept.data as { evidence_retention_days: number }).evidence_retention_days, new Date());
    if (deleteOn !== null && Date.parse(deleteOn) <= Date.now()) return res.status(409).json({ error: "Dates for this engagement can't be changed here any more. Please email us instead." });
    const r = await offerFixDate(supabaseAdmin, engagement, { findingIds: body.findingIds, dueOn: body.dueOn, note: body.note, fromTeam: !isOwner, by: callerId });
    if (!r.ok) return fail(r.error, "Could not save the date");
    if ("refused" in r.data) return res.status(409).json({ error: r.data.refused });
    await audit("engagement_fix_date.proposed", { findings: r.data.offered, due_on: body.dueOn, from_team: !isOwner });
    // One email until it is answered, however many dates follow.
    if (r.data.firstWaiting) {
      if (isOwner) await notifyTeam(engagement.reference, "The customer suggested a date for fixing something");
      else await notifyCustomer(supabaseAdmin, engagement, "a fix date to agree", "The testing team suggested a date for fixing something they found. You can agree to it, or suggest another, on your engagement page.");
    }
    return res.status(201).json({ proposed: r.data.offered });
  }

  const r = await agreeFixDates(supabaseAdmin, engagement, { offerIds: body.proposalIds, byTeam: !isOwner, by: callerId });
  if (!r.ok) return fail(r.error, "Could not save your answer");
  if ("refused" in r.data) return res.status(409).json({ error: r.data.refused });
  await audit("engagement_fix_date.agreed", { findings: r.data.agreed, from_team: !isOwner });
  return res.status(200).json(r.data);
}
