// /api/admin/engagement-reports — the engagement report (migration 106).
//   GET  ?engagementId=<id>             → { report, items } or { report: null, items: [] }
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
import { loadEngagement } from "@/lib/engagements";
import { canDraftReport, draftReportItems, draftReportSummary, loadEngagementFindings } from "@/lib/engagementReports";
import { isUuid } from "@/lib/exploitabilityApi";
import { signOffState } from "@/lib/reportSignOff";
import { parseBody } from "@/lib/validate";

const createSchema = z.object({ engagementId: z.string().uuid(), replace: z.boolean().optional() });

const EXISTS = "This engagement already has a report. Open it, or rebuild it while it is still a draft.";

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
    return res.status(200).json({ report, items: items ?? [], sign_off: signOffState(report, adminId) });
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

    const { data: existing, error: existingError } = await supabaseAdmin.from("engagement_reports").select("id, status").eq("engagement_id", engagement.id).maybeSingle();
    if (existingError) return res.status(500).json({ error: existingError.message });
    const current = existing as { id: string; status: string } | null;
    if (current && !body.replace) return res.status(409).json({ error: EXISTS, reportId: current.id });
    if (current && current.status !== "draft") return res.status(409).json({ error: "Only a draft can be rebuilt. Take the report back to draft first.", reportId: current.id });

    const found = await loadEngagementFindings(supabaseAdmin, engagement);
    if (!found.ok) return res.status(500).json({ error: found.error });
    const live = await loadLiveFindings(supabaseAdmin, engagement.id, "analyst");
    if (!live.ok) return res.status(500).json({ error: live.error.message });
    const { items, dropped } = mergeLiveFindings(draftReportItems(found.findings), live.data);
    const summary = draftReportSummary(items, found.includedHosts.length);

    let report: Record<string, unknown>;
    if (current) {
      const { error: deleteError } = await supabaseAdmin.from("engagement_report_items").delete().eq("report_id", current.id);
      if (deleteError) return res.status(500).json({ error: deleteError.message });
      const { data: saved, error: saveError } = await supabaseAdmin
        .from("engagement_reports")
        .update({ summary, updated_at: new Date().toISOString(), last_edited_by: adminId })
        .eq("id", current.id)
        .select("*")
        .single();
      if (saveError || !saved) return res.status(500).json({ error: saveError?.message ?? "Could not rebuild the report" });
      report = saved as Record<string, unknown>;
    } else {
      const { data: created, error: createError } = await supabaseAdmin
        .from("engagement_reports")
        .insert({ engagement_id: engagement.id, owner: engagement.owner, summary, created_by: adminId, last_edited_by: adminId })
        .select("*")
        .single();
      // Two "Draft report" clicks race to the unique engagement_id.
      if (createError?.code === "23505") return res.status(409).json({ error: EXISTS });
      if (createError || !created) return res.status(500).json({ error: createError?.message ?? "Could not create the report" });
      report = created as Record<string, unknown>;
    }

    const reportId = report.id as string;
    if (items.length > 0) {
      const { error: itemsError } = await supabaseAdmin.from("engagement_report_items").insert(items.map((i) => ({ ...i, report_id: reportId })));
      if (itemsError) return res.status(500).json({ error: itemsError.message });
    }
    await logAuditEvent(supabaseAdmin, {
      actorId: adminId,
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
