// /api/admin/engagement-reports/<id> — read and edit one engagement report
// (migration 106).
//   GET   → { report, items } (every item, in priority order)
//   PATCH { summary?, status?: "published" | "draft", items?: [{ id, included?,
//           priority?, outcome?, evidence?, business_impact?, remediation?,
//           analyst_note?, retest_status?, retested_at? }], seen_updated_at? }
// Publishing needs a finished engagement (reported, closed or stopped), an
// executive summary, and every test area accounted for (engagementCoverage.ts). A
// published report can go back to draft until the customer acknowledges it, asks
// for a retest or issues a letter from it. Once acknowledged it is frozen, except
// for what a retest records (engagement-retests.ts). Each publication, and each
// change to a published report, keeps an exact copy (engagementReportVersions.ts):
// a report that can't be kept isn't published. A second person can be required to
// publish it (reportSignOff.ts), who sends the updated_at they read. Admins only.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { checklistProblem } from "@/lib/engagementChecklist";
import { loadChecklist } from "@/lib/engagementChecklistStore";
import { coverageProblem } from "@/lib/engagementCoverage";
import { alertCustomer } from "@/lib/engagementAlerts";
import { auditEvidenceRead } from "@/lib/engagementHandling";
import { loadCoverage } from "@/lib/engagementProgress";
import { keepReportVersion } from "@/lib/engagementReportVersions";
import { reportReliedOn } from "@/lib/engagementRetests";
import { loadEngagement } from "@/lib/engagements";
import { ENGAGEMENT_OUTCOMES, MAX_REPORT_ITEMS, RETEST_STATUSES, publishProblem } from "@/lib/engagementReports";
import { isUuid } from "@/lib/exploitabilityApi";
import { canTransition, type ReportStatus } from "@/lib/lookoutReports";
import { BEING_SAVED, endSave, isBeingSaved, startSave } from "@/lib/reportSave";
import { isSecondPerson, secondReviewerRequired, signOffProblem } from "@/lib/reportSignOff";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";

const itemSchema = z.object({
  id: z.string().uuid(),
  included: z.boolean().optional(),
  priority: z.number().int().min(1).max(1000).optional(),
  outcome: z.enum(ENGAGEMENT_OUTCOMES).optional(),
  evidence: z.string().max(4000).optional(),
  business_impact: z.string().max(2000).optional(),
  remediation: z.string().max(6000).optional(),
  analyst_note: z.string().max(5000).optional(),
  retest_status: z.enum(RETEST_STATUSES).optional(),
  retested_at: z.string().datetime().nullable().optional(),
});
const patchSchema = z.object({
  summary: z.string().max(20000).optional(),
  items: z.array(itemSchema).max(MAX_REPORT_ITEMS).optional(),
  status: z.enum(["published", "draft"]).optional(),
  seen_updated_at: z.string().max(40).optional(),
});

type ReportRow = { id: string; engagement_id: string; owner: string; status: ReportStatus; summary: string; updated_at?: string | null; last_edited_by?: string | null; save_started_at?: string | null };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  const id = req.query.id;
  if (!isUuid(id)) return res.status(404).json({ error: "Report not found" });

  const { data, error } = await supabaseAdmin.from("engagement_reports").select("*").eq("id", id).maybeSingle();
  if (error) return res.status(500).json({ error: error.message });
  if (!data) return res.status(404).json({ error: "Report not found" });
  const report = data as ReportRow;

  if (req.method === "GET") {
    const { data: items, error: itemsError } = await supabaseAdmin.from("engagement_report_items").select("*").eq("report_id", id).order("priority", { ascending: true });
    if (itemsError) return res.status(500).json({ error: itemsError.message });
    await auditEvidenceRead(supabaseAdmin, adminId, report.engagement_id, "report");
    return res.status(200).json({ report, items: items ?? [] });
  }

  if (req.method === "PATCH") {
    const body = parseBody(patchSchema, req.body, res);
    if (!body) return;
    if (holdsSecret(body.summary, ...(body.items ?? []).flatMap((i) => [i.evidence, i.business_impact, i.remediation, i.analyst_note]))) return res.status(400).json({ error: HOLDS_SECRET });
    if (report.status === "acknowledged") return res.status(409).json({ error: "The customer has acknowledged this report, so it can't be changed." });
    const moving = body.status !== undefined && body.status !== report.status;
    if (moving && !canTransition(report.status, body.status!, "admin")) return res.status(409).json({ error: `A ${report.status} report can't move to ${body.status}.` });
    const editing = body.summary !== undefined || (body.items ?? []).length > 0;
    const unsigned = signOffProblem({ required: secondReviewerRequired(), report, adminId, moving, status: body.status, current: report.status, editing, seen: body.seen_updated_at });
    if (unsigned) return res.status(409).json({ error: unsigned });
    if (moving && body.status === "published") {
      const loaded = await loadEngagement(supabaseAdmin, report.engagement_id);
      if (loaded.status !== "ok") return res.status(500).json({ error: loaded.status === "error" ? (loaded.error.message ?? "Could not load the engagement") : "Could not load the engagement" });
      const coverage = await loadCoverage(supabaseAdmin, report.engagement_id);
      if (!coverage.ok) return res.status(500).json({ error: coverage.error.message });
      const checklist = await loadChecklist(supabaseAdmin, report.engagement_id);
      if (!checklist.ok) return res.status(500).json({ error: checklist.error.message });
      // Checked again here: an area and its tests can be saved at the same moment.
      const done = coverage.data.filter((c) => c.status === "done").map((c) => c.area);
      const problem = publishProblem(loaded.data.state, body.summary ?? report.summary) ?? coverageProblem(loaded.data.state, coverage.data) ?? checklistProblem(done, checklist.data);
      if (problem) return res.status(409).json({ error: problem, state: loaded.data.state });
    }

    // Whatever others already rely on can't be rewritten under them, by an edit
    // as much as by going back to draft.
    if (report.status === "published" && (editing || moving)) {
      const relied = await reportReliedOn(supabaseAdmin, report.engagement_id);
      if (!relied.ok) return res.status(500).json({ error: relied.error.message });
      if (relied.data) return res.status(409).json({ error: relied.data });
    }

    // Held from here to endSave, and only if it is still as read above: a customer
    // acknowledging meanwhile freezes it, and this must not undo that.
    if (isBeingSaved(report)) return res.status(409).json({ error: BEING_SAVED });
    const held = await startSave(supabaseAdmin, "engagement_reports", id, report, { ...(body.summary !== undefined ? { summary: body.summary } : {}), ...(editing ? { last_edited_by: adminId } : {}) });
    if (!held.ok) return res.status(500).json({ error: held.error.message });
    const token = held.data;
    if (!token) return res.status(409).json({ error: "The report changed while you were editing it (the customer may have acknowledged it). Reload and try again." });
    const stop = async (message: string) => {
      await endSave(supabaseAdmin, "engagement_reports", id, token);
      return res.status(500).json({ error: message });
    };
    for (const item of body.items ?? []) {
      const { id: itemId, ...changes } = item;
      if (Object.keys(changes).length === 0) continue;
      // A result set by hand is dated now, or the date of the last one would stand for it.
      if (changes.retest_status !== undefined && changes.retested_at === undefined) {
        const { error: dateError } = await supabaseAdmin.from("engagement_report_items").update({ retested_at: changes.retest_status === "not_retested" ? null : new Date().toISOString() }).eq("id", itemId).eq("report_id", id).neq("retest_status", changes.retest_status);
        if (dateError) return stop(dateError.message);
      }
      const { error: itemError } = await supabaseAdmin.from("engagement_report_items").update(changes).eq("id", itemId).eq("report_id", id);
      if (itemError) return stop(itemError.message);
    }
    // Kept before it is published: what the customer reads must be what we hold.
    const publishing = moving && body.status === "published";
    const publishedAt = new Date().toISOString();
    let kept: { version: number; sha256: string } | null = null;
    if (publishing || (report.status === "published" && editing && !moving)) {
      const copy = await keepReportVersion(supabaseAdmin, id, adminId, publishing ? { publishedAt } : {});
      if (!copy.ok) return stop(publishing ? `The report wasn't published, because a copy of it couldn't be kept (${copy.error.message}). It is still a draft.` : `Your changes were saved, but no copy of the corrected report was kept (${copy.error.message}). Save again to keep one.`);
      kept = copy.data;
    }
    const done = await endSave(supabaseAdmin, "engagement_reports", id, token, moving ? { status: body.status, published_at: publishing ? publishedAt : null } : {});
    if (!done.ok) return res.status(500).json({ error: done.error.message });
    const saved = done.data;
    if (editing && report.status === "published") {
      await logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId: report.owner, action: "engagement_report.edited", resourceType: "engagement_report", resourceId: id, metadata: { engagement_id: report.engagement_id, items: (body.items ?? []).length, summary: body.summary !== undefined, ...(kept ?? {}) } });
    }
    if (moving) {
      await logAuditEvent(supabaseAdmin, {
        actorId: adminId,
        ownerId: report.owner,
        action: body.status === "published" ? "engagement_report.published" : "engagement_report.unpublished",
        resourceType: "engagement_report",
        resourceId: id,
        metadata: { engagement_id: report.engagement_id, ...(body.status === "published" ? { second_person: !editing && isSecondPerson(report, adminId) } : {}), ...(kept ?? {}) },
      });
      if (body.status === "published") {
        const loaded = await loadEngagement(supabaseAdmin, report.engagement_id);
        // Published again after a correction is news too, so each time counts.
        if (loaded.status === "ok") await alertCustomer(supabaseAdmin, loaded.data, "report_published", publishedAt);
      }
    }
    return res.status(200).json({ report: saved });
  }

  res.setHeader("Allow", "GET, PATCH");
  return res.status(405).json({ error: "Method not allowed" });
}
