// GET /api/engagements/<id>/report-pdf[?version=board] — the engagement's published report as a
// PDF, for its owner (or an admin), from a logged-in session. The same access
// rules as /report (engagementReportAccess.ts) and the same renderer as the
// admin preview (engagementReportPdf.ts via htmlPdf.ts, no browser), with the
// owner's Agency branding when their plan grants it.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { auditReportDownload, resolveCustomerReport } from "@/lib/engagementReportAccess";
import { engagementPdfFileName, loadEngagementReportForPdf, loadReportBranding, readReportVersionFor, renderReportFor, withPictures } from "@/lib/engagementReportPdf";
import { versionOf } from "@/lib/engagementReportVersions";
import { renderHtmlPdf } from "@/lib/htmlPdf";

const ROUTE = "engagements/[id]/report-pdf";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const version = readReportVersionFor(req.query.version);
  if (!version) return res.status(400).json({ error: "version must be full or board" });
  const access = await resolveCustomerReport(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;

  try {
    const loaded = await loadEngagementReportForPdf(supabaseAdmin, access.report.id);
    if (!loaded) return res.status(404).json({ error: "Report not found" });
    const kept = await versionOf(supabaseAdmin, access.report.id, loaded);
    if (!kept.ok) return respondInternalError(res, ROUTE, kept.error, { publicMessage: "Could not produce the PDF. Try again in a minute." });
    const branding = await loadReportBranding(supabaseAdmin, loaded.owner);
    const pdf = await renderHtmlPdf(renderReportFor(version, { ...(version === "full" ? await withPictures(supabaseAdmin, loaded) : loaded), branding, keptVersion: kept.data }));
    await auditReportDownload(access, "pdf", version);
    res.setHeader("Cache-Control", "private, no-store");
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename="${engagementPdfFileName(loaded.engagement.reference, version)}"`);
    return res.status(200).send(pdf);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not produce the PDF. Try again in a minute." });
  }
}
