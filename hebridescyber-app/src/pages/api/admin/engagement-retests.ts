// /api/admin/engagement-retests — the analyst's side of retests (migration 112).
//   GET  ?engagementId=<id> → { terms: { retests_included, retest_days }, retests }
//   POST { engagementId, action, ... }:
//     record  { retestId, testedAt, results: [{ itemId, result, note }], answer? }
//             a result for every finding in it. The latest retest can be recorded
//             again to correct a mistake. Each time, a copy of the report with the
//             results in it is kept (engagementReportVersions.ts). If that fails the
//             results still stand, the answer says so, and recording them again
//             keeps one
//             "partly_fixed" and "could_not_retest" (200) don't count as fixed. If
//             nothing could be tested, that is a decline, which uses up no retest
//     plan    { retestId, plannedFor } the date we plan to test again, or null. The
//             customer is told. It must fall inside their permission
//     decline { retestId, answer } with the reason, which the customer sees
//     terms   { retestsIncluded, retestDays }
//
// Admins only. Records only: nothing here is sent to a target. A test must have
// taken place while the customer's permission lasted, so testedAt outside it is
// refused.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { queueRetestRecorded } from "@/lib/engagementEvents";
import { followTestTicketsNow } from "@/lib/engagementTickets";
import { auditEvidenceRead } from "@/lib/engagementHandling";
import { notifyCustomer } from "@/lib/engagementNotify";
import { keepReportVersion } from "@/lib/engagementReportVersions";
import { RETEST_RESULTS } from "@/lib/engagementReportRules";
import { closeRetest, loadRetests, planRetest, recordRetest, unprovedHosts } from "@/lib/engagementRetests";
import type { Loaded } from "@/lib/engagementProgress";
import { loadEngagement } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";

const engagementId = z.string().uuid();
const retestId = z.string().uuid();
const bodySchema = z.discriminatedUnion("action", [
  z.object({
    engagementId,
    action: z.literal("record"),
    retestId,
    testedAt: z.string().datetime(),
    results: z.array(z.object({ itemId: z.string().uuid(), result: z.enum(RETEST_RESULTS), note: z.string().trim().min(1, "Say what you checked and saw.").max(4000) })).min(1).max(200),
    answer: z.string().trim().max(2000).default(""),
  }),
  z.object({ engagementId, action: z.literal("plan"), retestId, plannedFor: z.string().datetime().nullable() }),
  z.object({ engagementId, action: z.literal("decline"), retestId, answer: z.string().trim().min(1, "Give the customer a reason.").max(2000) }),
  z.object({ engagementId, action: z.literal("terms"), retestsIncluded: z.number().int().min(0).max(20), retestDays: z.number().int().min(1).max(365) }),
]);

/** Keeps the report as it stands with the results in it. Only a report the customer can read has copies. */
async function keepCopy(engagementId: string, adminId: string): Promise<Loaded<{ version: number; sha256: string } | null>> {
  const { data, error } = await supabaseAdmin.from("engagement_reports").select("id, status").eq("engagement_id", engagementId).maybeSingle();
  if (error) return { ok: false, error };
  const report = data as { id: string; status: string } | null;
  if (!report || report.status === "draft") return { ok: true, data: null };
  return keepReportVersion(supabaseAdmin, report.id, adminId);
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const body = req.method === "POST" ? parseBody(bodySchema, req.body, res) : null;
  if (req.method === "POST" && !body) return;
  const id = body ? body.engagementId : req.query.engagementId;
  if (!isUuid(id)) return res.status(400).json({ error: "engagementId is required" });

  const loaded = await loadEngagement(supabaseAdmin, id);
  if (loaded.status === "not_found") return res.status(404).json({ error: "Engagement not found" });
  if (loaded.status !== "ok") return res.status(500).json({ error: loaded.status === "error" ? (loaded.error.message ?? "Could not load the engagement") : "Engagements aren't available yet." });
  const engagement = loaded.data;
  const audit = (action: string, metadata: Record<string, unknown>) => logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId: engagement.owner, action, resourceType: "engagement", resourceId: id, metadata });

  if (body?.action === "terms") {
    const { error } = await supabaseAdmin.from("engagements").update({ retests_included: body.retestsIncluded, retest_days: body.retestDays }).eq("id", id);
    if (error) return res.status(500).json({ error: error.message });
    await audit("engagement_retest.terms_set", { retests_included: body.retestsIncluded, retest_days: body.retestDays });
    return res.status(200).json({ ok: true });
  }

  const retests = await loadRetests(supabaseAdmin, id);
  if (!retests.ok) return res.status(500).json({ error: retests.error.message });

  if (!body) {
    const { data, error } = await supabaseAdmin.from("engagements").select("retests_included, retest_days").eq("id", id).maybeSingle();
    if (error) return res.status(500).json({ error: error.message });
    await auditEvidenceRead(supabaseAdmin, adminId, id, "retests");
    // Proof can run out while a request waits, and nobody may test without it.
    const waiting = retests.data.find((r) => r.status === "requested");
    const unproved = waiting ? await unprovedHosts(supabaseAdmin, engagement.owner, [...new Set(waiting.items.map((i) => i.host))]) : [];
    return res.status(200).json({ terms: data, retests: retests.data, unproved });
  }

  if (body.action === "plan") {
    const waiting = retests.data.find((r) => r.id === body.retestId && r.status === "requested");
    if (!waiting) return res.status(409).json({ error: "That retest isn't waiting any more. Reload to see where it is." });
    const when = body.plannedFor ? Date.parse(body.plannedFor) : null;
    if (when !== null && (when < Date.now() || when > Date.parse(waiting.authorised_until))) return res.status(400).json({ error: "Choose a time from now until the customer's permission ends." });
    const planned = await planRetest(supabaseAdmin, id, body.retestId, body.plannedFor);
    if (!planned.ok) return res.status(500).json({ error: planned.error.message });
    if (!planned.data) return res.status(409).json({ error: "That retest isn't waiting any more. Reload to see where it is." });
    await audit("engagement_retest.planned", { retest_id: body.retestId, planned_for: body.plannedFor });
    await notifyCustomer(supabaseAdmin, engagement, "about your retest", body.plannedFor ? "We've set a date to test your chosen findings again. It's on your engagement page. If it doesn't suit you, send us a message there, or cancel the retest." : "We've taken back the date we gave for your retest. We'll set another. You can see the retest on your engagement page.");
    return res.status(200).json({ ok: true });
  }

  if (holdsSecret(body.answer, ...(body.action === "record" ? body.results.map((r) => r.note) : []))) return res.status(400).json({ error: HOLDS_SECRET });

  if (body.action === "decline") {
    const closed = await closeRetest(supabaseAdmin, id, body.retestId, "declined", adminId, body.answer);
    if (!closed.ok) return res.status(500).json({ error: closed.error.message });
    if (!closed.data) return res.status(409).json({ error: "That retest isn't waiting any more. Reload to see where it is." });
    await audit("engagement_retest.declined", { retest_id: body.retestId });
    await notifyCustomer(supabaseAdmin, engagement, "about your retest", "We couldn't carry out the retest you asked for. The reason is on your engagement page. It hasn't used up one of your retests.");
    return res.status(200).json({ ok: true });
  }

  const retest = retests.data.find((r) => r.id === body.retestId);
  if (!retest) return res.status(404).json({ error: "Retest not found" });
  // A correction to an older one would overwrite what a newer one found.
  const correcting = retest.status === "done";
  if (!(retest.status === "requested" || (correcting && retests.data[0].id === retest.id))) return res.status(409).json({ error: correcting ? "Only the latest retest can be corrected." : `This retest was ${retest.status}, so nothing can be recorded.` });
  const wanted = new Set(retest.items.map((i) => i.item_id));
  const given = new Set(body.results.map((r) => r.itemId));
  if (given.size !== body.results.length || given.size !== wanted.size || [...given].some((g) => !wanted.has(g))) return res.status(400).json({ error: "Give one result for each finding in the retest." });
  if (body.results.every((r) => r.result === "could_not_retest")) return res.status(400).json({ error: "If nothing could be tested again, decline it and say why. That doesn't use up one of the customer's retests." });
  const tested = Date.parse(body.testedAt);
  if (tested < Date.parse(retest.requested_at) || tested > Date.parse(retest.authorised_until)) return res.status(400).json({ error: "That time is outside the customer's permission to test again." });
  if (engagement.aborted_at && tested > Date.parse(engagement.aborted_at)) return res.status(400).json({ error: "The engagement was stopped before that time." });
  if (tested > Date.now() + 60_000) return res.status(400).json({ error: "The test time can't be in the future." });

  const saved = await recordRetest(supabaseAdmin, retest, body.results, { adminId, testedAt: body.testedAt, answer: body.answer });
  if (!saved.ok) return res.status(500).json({ error: saved.error.message });
  if (!saved.data) return res.status(409).json({ error: "The retest changed while you were recording it (the customer may have cancelled it). Reload and try again." });
  const fixed = body.results.filter((r) => r.result === "fixed").length;
  const kept = await keepCopy(id, adminId);
  await audit(correcting ? "engagement_retest.corrected" : "engagement_retest.recorded", { retest_id: retest.id, findings: body.results.length, fixed, could_not_retest: body.results.filter((r) => r.result === "could_not_retest").length, ...(kept.ok ? (kept.data ?? {}) : { copy_kept: false }) });
  if (!correcting) await notifyCustomer(supabaseAdmin, engagement, "your retest is done", "We've tested the findings you chose again. The results are on your engagement page, and your report now includes them.");
  // Before any refusal below: the results stand, and recording them again is a correction, which sends nothing.
  if (!correcting) await queueRetestRecorded(supabaseAdmin, engagement, retest.id);
  await followTestTicketsNow(supabaseAdmin, id, "results");
  if (!kept.ok) return res.status(500).json({ error: `The results are saved and the customer can see them, but no copy of the updated report was kept (${kept.error.message}). To keep one, record them again with "Correct a mistake".` });
  return res.status(200).json({ ok: true });
}
