// /api/admin/engagement-reports — the engagement report (migration 106).
//   GET  ?engagementId=<id>             → { report, items, sign_off, check } or { report: null, items: [] }
//        `check` is what a reviewer would send back (engagementReportCheck.ts), or
//        { error } when that couldn't be read. Null once acknowledged. `scanner_results`
//        is what the report would say about them if it were published now.
//   POST { engagementId, replace? }     → 201 { report, items: <count>, dropped }
//        a draft from the findings of completed scans of the engagement's
//        in-scope hosts inside its window (engagementReports.ts), with the
//        findings the analyst confirmed first (engagementProgress.ts). One report
//        per engagement: a second POST is a 409, unless `replace` rebuilds a
//        report that is still a draft (200).
// Admins only (requireAdmin). Admin routes keep raw error text on purpose
// (CLAUDE.md rule 31). Audit metadata carries ids and counts, never hostnames.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { auditEvidenceRead } from "@/lib/engagementHandling";
import { logAuditEvent } from "@/lib/audit";
import { loadLiveFindings, mergeLiveFindings } from "@/lib/engagementProgress";
import { checkReport, loadCheckInput, type ReportCheck } from "@/lib/engagementReportCheck";
import { loadEngagement } from "@/lib/engagements";
import { canDraftReport, draftReportItems, draftReportSummary, loadEngagementFindings } from "@/lib/engagementReports";
import { isUuid } from "@/lib/exploitabilityApi";
import { BEING_SAVED, endSave, isBeingSaved, startSave } from "@/lib/reportSave";
import { signOffState } from "@/lib/reportSignOff";
import { countScannerResults, type ScannerResults } from "@/lib/ruleOut";
import { parseBody } from "@/lib/validate";

const createSchema = z.object({ engagementId: z.string().uuid(), replace: z.boolean().optional() });

const EXISTS = "This engagement already has a report. Open it, or rebuild it while it is still a draft.";

/** A failed read is said to be one, never "nothing to fix". The report itself still opens. */
type Stored = { id: string; summary: string; status: string; created_at?: string | null };
async function checkNow(report: Stored, engagementId: string): Promise<{ check: ReportCheck | { error: string } | null; scanner_results: ScannerResults | null }> {
  const failed = (error: string) => ({ check: { error }, scanner_results: null });
  if (report.status === "acknowledged") return { check: null, scanner_results: null };
  const loaded = await loadEngagement(supabaseAdmin, engagementId);
  if (loaded.status !== "ok") return failed(loaded.status === "error" ? (loaded.error.message ?? "the engagement could not be read") : "the engagement could not be read");
  const read = await loadCheckInput(supabaseAdmin, report, loaded.data);
  return read.ok ? { check: checkReport(read.data), scanner_results: countScannerResults(read.data) } : failed(read.error.message);
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });

  if (req.method === "GET") {
    const engagementId = req.query.engagementId;
    if (!isUuid(engagementId)) return res.status(400).json({ error: "engagementId must be an engagement id" });
    const { data: report, error } = await supabaseAdmin.from("engagement_reports").select("*").eq("engagement_id", engagementId).maybeSingle();
    if (error) return res.status(500).json({ error: error.message });
    if (!report) return res.status(200).json({ report: null, items: [] });
    const { data: items, error: itemsError } = await supabaseAdmin.from("engagement_report_items").select("*").eq("report_id", (report as { id: string }).id).order("priority", { ascending: true });
    if (itemsError) return res.status(500).json({ error: itemsError.message });
    await auditEvidenceRead(supabaseAdmin, adminId, engagementId, "report");
    return res.status(200).json({ report, items: items ?? [], sign_off: signOffState(report, adminId), ...(await checkNow(report as Stored, engagementId)) });
  }

  if (req.method === "POST") {
    const body = parseBody(createSchema, req.body, res);
    if (!body) return;

    const loaded = await loadEngagement(supabaseAdmin, body.engagementId);
    if (loaded.status !== "ok") {
      if (loaded.status === "error") return res.status(500).json({ error: loaded.error.message ?? "Could not load the engagement" });
      return loaded.status === "not_found" ? res.status(404).json({ error: "Engagement not found." }) : res.status(503).json({ error: "Engagements aren't available yet." });
    }
    const engagement = loaded.data;
    if (!canDraftReport(engagement.state)) {
      return res.status(409).json({ error: "Nothing has been tested yet: a report can be drafted once the engagement's testing window is open.", state: engagement.state });
    }

    const { data: existing, error: existingError } = await supabaseAdmin.from("engagement_reports").select("id, status, updated_at, save_started_at").eq("engagement_id", engagement.id).maybeSingle();
    if (existingError) return res.status(500).json({ error: existingError.message });
    const current = existing as { id: string; status: string; updated_at: string | null; save_started_at: string | null } | null;
    if (current && !body.replace) return res.status(409).json({ error: EXISTS, reportId: current.id });
    if (current && current.status !== "draft") return res.status(409).json({ error: "Only a draft can be rebuilt. Take the report back to draft first.", reportId: current.id });

    const found = await loadEngagementFindings(supabaseAdmin, engagement);
    if (!found.ok) return res.status(500).json({ error: found.error });
    const live = await loadLiveFindings(supabaseAdmin, engagement.id, "analyst");
    if (!live.ok) return res.status(500).json({ error: live.error.message });
    const { items, dropped } = mergeLiveFindings(draftReportItems(found.findings), live.data);
    const summary = draftReportSummary(items, found.includedHosts.length);

    // Held while the findings are written, so a half-built report can't be published.
    let reportId: string;
    let token: string;
    if (current) {
      if (isBeingSaved(current)) return res.status(409).json({ error: BEING_SAVED });
      const held = await startSave(supabaseAdmin, "engagement_reports", current.id, current, { last_edited_by: adminId });
      if (!held.ok) return res.status(500).json({ error: held.error.message });
      if (!held.data) return res.status(409).json({ error: "The report changed while you were rebuilding it. Reload and try again.", reportId: current.id });
      reportId = current.id;
      token = held.data;
    } else {
      token = new Date().toISOString();
      const { data: created, error: createError } = await supabaseAdmin
        .from("engagement_reports")
        .insert({ engagement_id: engagement.id, owner: engagement.owner, summary, created_by: adminId, last_edited_by: adminId, updated_at: token, save_started_at: token })
        .select("id")
        .single();
      // Two "Draft report" clicks race to the unique engagement_id.
      if (createError?.code === "23505") return res.status(409).json({ error: EXISTS });
      if (createError || !created) return res.status(500).json({ error: createError?.message ?? "Could not create the report" });
      reportId = (created as { id: string }).id;
    }

    const table = () => supabaseAdmin.from("engagement_report_items");
    const cleared = current ? await table().delete().eq("report_id", reportId) : { error: null };
    const written = cleared.error || items.length === 0 ? cleared : await table().insert(items.map((i) => ({ ...i, report_id: reportId })));
    const done = await endSave(supabaseAdmin, "engagement_reports", reportId, token, written.error ? {} : { summary });
    if (written.error) return res.status(500).json({ error: written.error.message });
    if (!done.ok) return res.status(500).json({ error: done.error.message });
    const report = done.data;
    await logAuditEvent(supabaseAdmin, {
      actorId: adminId,
      ownerId: engagement.owner,
      action: current ? "engagement_report.redrafted" : "engagement_report.created",
      resourceType: "engagement_report",
      resourceId: reportId,
      metadata: { engagement_id: engagement.id, items: items.length },
    });
    return res.status(current ? 200 : 201).json({ report, items: items.length, dropped });
  }

  res.setHeader("Allow", "GET, POST");
  return res.status(405).json({ error: "Method not allowed" });
}
