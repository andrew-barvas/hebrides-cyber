// /api/lookout/reports/<id> — one of the signed-in customer's reports.
//   GET  → { report, items, galleryScanId, versions, ... } (included items only,
//          in priority order; galleryScanId = the scan whose screenshots form
//          the gallery). A published report is read from the copy kept when it
//          was published (lookoutReportVersions.ts), not from today's data.
//   POST { action: "acknowledge", version } → records "I've read this report"
//          once, for the kept copy they had open (keptVersion from GET).
// Drafts and other customers' reports answer 404, so their existence isn't
// revealed. Acknowledging is not acceptance of any risk (OT-35 wording).
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { parseBody } from "@/lib/validate";
import { canTransition, type ReportStatus } from "@/lib/lookoutReports";
import { LOOKOUT_VERSIONS, loadLookoutReport } from "@/lib/lookoutReportVersions";
import { listVersions } from "@/lib/reportVersions";

const ackSchema = z.object({ action: z.literal("acknowledge"), version: z.number().int().nullable().optional() });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  const id = String(req.query.id ?? "");

  const { data: report, error } = await supabaseAdmin
    .from("lookout_reports")
    .select("id, customer, period_start, period_end, status, summary, published_at, acknowledged_at, updated_at")
    .eq("id", id)
    .maybeSingle();
  if (error) return respondInternalError(res, "lookout/reports/id", error);
  const row = report as { customer: string; status: ReportStatus; updated_at: string } | null;
  if (!row || row.customer !== caller.ownerId || row.status === "draft") return res.status(404).json({ error: "Report not found" });

  if (req.method === "GET") {
    const loaded = await loadLookoutReport(supabaseAdmin, id);
    if (!loaded.ok) return respondInternalError(res, "lookout/reports/id", loaded.error);
    if (!loaded.data) return res.status(404).json({ error: "Report not found" });
    const versions = await listVersions(supabaseAdmin, LOOKOUT_VERSIONS, id);
    if (!versions.ok) return respondInternalError(res, "lookout/reports/id", versions.error);
    const { customer: _customer, ...publicReport } = loaded.data.report;
    void _customer;
    const { summary, items, galleryScanId, lookalikes, breaches, trends, threats, lastReport, checked } = loaded.data.content;
    return res.status(200).json({ report: { ...publicReport, summary }, items, galleryScanId, lookalikes, breaches, trends, threats, lastReport, checked, keptVersion: loaded.data.keptVersion, versions: versions.data });
  }

  if (req.method === "POST") {
    if (caller.via !== "session") return res.status(403).json({ error: "Reports are acknowledged from a logged-in session." });
    const body = parseBody(ackSchema, req.body, res);
    if (!body) return;
    if (row.status === "acknowledged") return res.status(200).json({ acknowledged: true });
    if (!canTransition(row.status, "acknowledged", "customer")) return res.status(409).json({ error: "This report can't be acknowledged." });
    const now = new Date().toISOString();
    const CHANGED = "This report has been updated since you opened it. Reload the page to read the latest version.";
    const kept = await listVersions(supabaseAdmin, LOOKOUT_VERSIONS, id);
    if (!kept.ok) return respondInternalError(res, "lookout/reports/id", kept.error);
    if ((kept.data[0]?.version ?? null) !== (body.version ?? null)) return res.status(409).json({ error: CHANGED });
    // Only as read above, and not while a correction is being saved.
    const { data: saved, error: ackError } = await supabaseAdmin.from("lookout_reports").update({ status: "acknowledged", acknowledged_at: now, acknowledged_by: caller.ownerId }).eq("id", id).eq("status", "published").eq("updated_at", row.updated_at).is("save_started_at", null).select("id").maybeSingle();
    if (ackError) return respondInternalError(res, "lookout/reports/id", ackError);
    if (!saved) return res.status(409).json({ error: CHANGED });
    await logAuditEvent(supabaseAdmin, { actorId: caller.ownerId, ownerId: caller.ownerId, action: "lookout_report.acknowledged", resourceType: "lookout_report", resourceId: id, metadata: {} });
    return res.status(200).json({ acknowledged: true, acknowledged_at: now });
  }

  res.setHeader("Allow", "GET, POST");
  return res.status(405).json({ error: "Method not allowed" });
}
