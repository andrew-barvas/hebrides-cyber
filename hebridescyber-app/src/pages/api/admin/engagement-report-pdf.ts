// GET /api/admin/engagement-report-pdf?id=<report id>[&version=board][&format=html] — an
// admin's preview of an engagement report as the customer will get it, drafts
// included (marked DRAFT). Same renderer as /api/engagements/<id>/report-pdf
// (htmlPdf.ts, no browser). Admin routes keep raw error text (CLAUDE.md rule 31).
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { renderHtmlPdf } from "@/lib/htmlPdf";
import { auditEvidenceRead } from "@/lib/engagementHandling";
import { engagementPdfFileName, loadEngagementReportForPdf, loadReportBranding, readReportVersionFor, renderReportFor, withPictures } from "@/lib/engagementReportPdf";
import { versionOf } from "@/lib/engagementReportVersions";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  const id = String(req.query.id ?? "");
  const version = readReportVersionFor(req.query.version);
  if (!version) return res.status(400).json({ error: "version must be full or board" });

  let loaded;
  try {
    loaded = await loadEngagementReportForPdf(supabaseAdmin, id);
  } catch (err) {
    return res.status(500).json({ error: (err as Error).message });
  }
  if (!loaded) return res.status(404).json({ error: "Report not found" });

  await auditEvidenceRead(supabaseAdmin, adminId, loaded.engagementId, "report_pdf");
  const kept = loaded.report.status === "draft" ? ({ ok: true, data: undefined } as const) : await versionOf(supabaseAdmin, id, loaded);
  if (!kept.ok) return res.status(500).json({ error: kept.error.message });
  let branding: Awaited<ReturnType<typeof loadReportBranding>>;
  try {
    branding = await loadReportBranding(supabaseAdmin, loaded.owner);
  } catch (err) {
    return res.status(500).json({ error: (err as Error).message });
  }
  const html = renderReportFor(version, { ...(version === "full" ? await withPictures(supabaseAdmin, loaded) : loaded), branding, keptVersion: kept.data });
  res.setHeader("Cache-Control", "no-store");
  if (req.query.format === "html") {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    return res.status(200).send(html);
  }
  try {
    const pdf = await renderHtmlPdf(html);
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename="${loaded.report.status === "draft" ? "draft-" : ""}${engagementPdfFileName(loaded.engagement.reference, version)}"`);
    return res.status(200).send(pdf);
  } catch (err) {
    return res.status(500).json({ error: `PDF render failed: ${(err as Error).message}` });
  }
}
