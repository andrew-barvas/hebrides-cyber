// GET /api/engagements/<id>/report-json — the engagement's published report as
// data, for its owner (or an admin), from a logged-in session. The same access
// rules and content as /report-pdf. It says which kept copy it matches, as it is
// made from the record as it stands (engagementReportVersions.ts).
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { auditReportDownload, resolveCustomerReport } from "@/lib/engagementReportAccess";
import { engagementJsonFileName, engagementReportJson } from "@/lib/engagementReportJson";
import { loadEngagementReportForPdf } from "@/lib/engagementReportPdf";
import { versionOf } from "@/lib/engagementReportVersions";

const ROUTE = "engagements/[id]/report-json";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveCustomerReport(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;

  try {
    const loaded = await loadEngagementReportForPdf(supabaseAdmin, access.report.id);
    if (!loaded) return res.status(404).json({ error: "Report not found" });
    const kept = await versionOf(supabaseAdmin, access.report.id, loaded);
    if (!kept.ok) return respondInternalError(res, ROUTE, kept.error, { publicMessage: "Could not produce the file. Try again in a minute." });
    await auditReportDownload(access, "json", "full");
    res.setHeader("Cache-Control", "private, no-store");
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="${engagementJsonFileName(loaded.engagement.reference)}"`);
    return res.status(200).send(JSON.stringify(engagementReportJson({ ...loaded, keptVersion: kept.data }), null, 2));
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not produce the file. Try again in a minute." });
  }
}
