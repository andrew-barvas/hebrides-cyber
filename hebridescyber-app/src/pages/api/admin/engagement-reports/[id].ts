// /api/admin/engagement-reports/<id> — read and edit one engagement report
// (migration 106).
//   GET   → { report, items } (every item, in priority order)
//   PATCH { summary?, status?: "published" | "draft", items?: [{ id, included?,
//           priority?, outcome?, evidence?, business_impact?, remediation?,
//           analyst_note?, retest_status?, retested_at? }], seen_updated_at? }
// Publishing needs a finished engagement (reported, closed or stopped), an
// executive summary, every test area accounted for (engagementCoverage.ts) and nothing the
// check calls "must fix" (engagementReportCheck.ts). Correcting a report that is
// already published is refused only for a problem the change itself would add. A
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
import { coverageProblem } from "@/lib/engagementCoverage";
import { alertCustomer } from "@/lib/engagementAlerts";
import { queueReportPublished } from "@/lib/engagementEvents";
import { auditEvidenceRead } from "@/lib/engagementHandling";
import { leftBehind, type LeftBehind } from "@/lib/engagementLeftovers";
import { addedProblems, checkReport, describeProblems, loadCheckInput } from "@/lib/engagementReportCheck";
import { keepReportVersion } from "@/lib/engagementReportVersions";
import { reportReliedOn } from "@/lib/engagementRetests";
import { loadEngagement } from "@/lib/engagements";
import { ENGAGEMENT_OUTCOMES, MAX_REPORT_ITEMS, RETEST_STATUSES, publishProblem } from "@/lib/engagementReports";
import { isUuid } from "@/lib/exploitabilityApi";
import { canTransition, type ReportStatus } from "@/lib/lookoutReports";
import { BEING_SAVED, endSave, isBeingSaved, startSave } from "@/lib/reportSave";
import { isSecondPerson, secondReviewerRequired, signOffProblem } from "@/lib/reportSignOff";
import { countScannerResults, type ScannerResults } from "@/lib/ruleOut";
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

type ReportRow = { id: string; engagement_id: string; owner: string; status: ReportStatus; summary: string; created_at?: string | null; updated_at?: string | null; last_edited_by?: string | null; save_started_at?: string | null };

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
    const publishing = moving && body.status === "published";
    const correcting = report.status === "published" && editing && !moving;
    /** "Worth a look" rules the analyst saw and passed. */
    let passed: string[] = [];
    /** What became of everything a scanner reported, as it stands at this moment. The report keeps it. */
    let counted: ScannerResults | null = null;
    /** What we added to their systems and what became of it, kept the same way. */
    let added: LeftBehind[] | null = null;
    if (publishing || correcting) {
      const loaded = await loadEngagement(supabaseAdmin, report.engagement_id);
      if (loaded.status !== "ok") return res.status(500).json({ error: loaded.status === "error" ? (loaded.error.message ?? "Could not load the engagement") : "Could not load the engagement" });
      const read = await loadCheckInput(supabaseAdmin, report, loaded.data);
      if (!read.ok) return res.status(500).json({ error: `The report couldn't be checked, so it wasn't ${publishing ? "published" : "changed"} (${read.error.message}). Try again.` });
      const stored = read.data;
      // As it would be with the changes in this request.
      const changes = new Map((body.items ?? []).map((i) => [i.id, i]));
      const next = { ...stored, summary: body.summary ?? stored.summary, items: stored.items.map((i) => ({ ...i, ...changes.get(i.id) })) };
      const check = checkReport(next);
      if (publishing) {
        const problem = publishProblem(next.state, next.summary) ?? coverageProblem(next.state, next.coverage);
        if (problem) return res.status(409).json({ error: problem, state: next.state });
        if (check.must_fix.length > 0) return res.status(409).json({ error: `The report can't be published yet. ${describeProblems(check.must_fix)}`, check });
        counted = countScannerResults(next);
        added = leftBehind(next.leftovers);
        passed = [...new Set(check.worth_a_look.map((p) => p.rule))];
      } else {
        const worse = addedProblems(checkReport(stored), check);
        if (worse.length > 0) return res.status(409).json({ error: `The customer can already read this report, and this change would add a problem to it. ${describeProblems(worse)}` });
      }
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
    const held = await startSave(supabaseAdmin, "engagement_reports", id, report, { ...(body.summary !== undefined ? { summary: body.summary } : {}), ...(editing ? { last_edited_by: adminId } : {}), ...(publishing ? { scanner_results: counted, left_behind: added } : {}) });
    if (!held.ok) return res.status(500).json({ error: held.error.message });
    const token = held.data;
    if (!token) return res.status(409).json({ error: "The report changed while you were editing it (the customer may have acknowledged it). Reload and try again." });
    const stop = async (message: string) => {
      await endSave(supabaseAdmin, "engagement_reports", id, token, publishing ? { scanner_results: null, left_behind: null } : {});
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
    const publishedAt = new Date().toISOString();
    let kept: { version: number; sha256: string } | null = null;
    if (publishing || correcting) {
      const copy = await keepReportVersion(supabaseAdmin, id, adminId, publishing ? { publishedAt } : {});
      if (!copy.ok) return stop(publishing ? `The report wasn't published, because a copy of it couldn't be kept (${copy.error.message}). It is still a draft.` : `Your changes were saved, but no copy of the corrected report was kept (${copy.error.message}). Save again to keep one.`);
      kept = copy.data;
    }
    const done = await endSave(supabaseAdmin, "engagement_reports", id, token, moving ? { status: body.status, published_at: publishing ? publishedAt : null, ...(publishing ? {} : { scanner_results: null, left_behind: null }) } : {});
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
        metadata: { engagement_id: report.engagement_id, ...(body.status === "published" ? { second_person: !editing && isSecondPerson(report, adminId), ...(passed.length > 0 ? { passed } : {}) } : {}), ...(kept ?? {}) },
      });
      if (body.status === "published") {
        const loaded = await loadEngagement(supabaseAdmin, report.engagement_id);
        // Published again after a correction is news too, so each time counts.
        if (loaded.status === "ok") await alertCustomer(supabaseAdmin, loaded.data, "report_published", publishedAt);
        if (loaded.status === "ok") await queueReportPublished(supabaseAdmin, loaded.data, id, publishedAt);
      }
    }
    return res.status(200).json({ report: saved });
  }

  res.setHeader("Allow", "GET, PATCH");
  return res.status(405).json({ error: "Method not allowed" });
}
