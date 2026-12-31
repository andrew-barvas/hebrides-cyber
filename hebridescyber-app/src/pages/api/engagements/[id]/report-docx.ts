// GET /api/engagements/<id>/report-docx[?version=board] — the engagement's published report as a
// Word document, for its owner (or an admin), from a logged-in session. The
// same access rules, content and branding as /report-pdf: it is made from the
// same HTML (htmlDocx.ts). A Word file can be edited, so it says so.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { auditReportDownload, resolveCustomerReport } from "@/lib/engagementReportAccess";
import { engagementPdfFileName, loadEngagementReportForPdf, loadReportBranding, readReportVersionFor, renderReportFor, withPictures } from "@/lib/engagementReportPdf";
import { versionOf } from "@/lib/engagementReportVersions";
import { renderHtmlDocx } from "@/lib/htmlDocx";

const ROUTE = "engagements/[id]/report-docx";
const NOTE = "This is a copy you can edit. Check anything you rely on against the PDF from the engagement's page.";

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
    if (!kept.ok) return respondInternalError(res, ROUTE, kept.error, { publicMessage: "Could not produce the Word file. Try again in a minute." });
    const branding = await loadReportBranding(supabaseAdmin, loaded.owner);
    const docx = await renderHtmlDocx(renderReportFor(version, { ...(version === "full" ? await withPictures(supabaseAdmin, loaded) : loaded), branding, keptVersion: kept.data }), { note: NOTE });
    await auditReportDownload(access, "docx", version);
    res.setHeader("Cache-Control", "private, no-store");
    res.setHeader("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document");
    res.setHeader("Content-Disposition", `attachment; filename="${engagementPdfFileName(loaded.engagement.reference, version).replace(/\.pdf$/, ".docx")}"`);
    return res.status(200).send(docx);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not produce the Word file. Try again in a minute." });
  }
}
