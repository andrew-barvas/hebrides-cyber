// GET /api/engagements/<id>/report-versions — each copy of the published report we
// kept (migration 121), newest first: { versions }. With ?version=<n>, that
// version's file exactly as it was published. The same access rules as /report.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { auditReportDownload, resolveCustomerReport } from "@/lib/engagementReportAccess";
import { engagementJsonFileName } from "@/lib/engagementReportJson";
import { listReportVersions, openReportVersion } from "@/lib/engagementReportVersions";

const ROUTE = "engagements/[id]/report-versions";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveCustomerReport(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  res.setHeader("Cache-Control", "private, no-store");

  if (req.query.version === undefined) {
    const versions = await listReportVersions(supabaseAdmin, access.report.id);
    if (!versions.ok) return respondInternalError(res, ROUTE, versions.error, { publicMessage: "Could not load the earlier copies" });
    return res.status(200).json({ versions: versions.data });
  }

  const version = Number(req.query.version);
  if (!Number.isInteger(version) || version < 1) return res.status(400).json({ error: "version must be a whole number" });
  const file = await openReportVersion(supabaseAdmin, access.report.id, version);
  if (!file.ok) return respondInternalError(res, ROUTE, file.error, { publicMessage: "Could not open that copy" });
  if (!file.data) return res.status(404).json({ error: "That copy isn't kept any more, or never existed." });
  await auditReportDownload(access, "json", version);
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="${engagementJsonFileName(access.engagement.reference).replace(/\.json$/, `-v${version}.json`)}"`);
  return res.status(200).send(file.data.content);
}
