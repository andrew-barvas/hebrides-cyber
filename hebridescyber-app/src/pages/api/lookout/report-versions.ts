// GET /api/lookout/report-versions?id=<report id> — each copy of the published
// report we kept (migration 124), newest first: { versions }. With &version=<n>,
// that copy exactly as it was published. For the customer it was written for,
// while it is published.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { LOOKOUT_VERSIONS } from "@/lib/lookoutReportVersions";
import { listVersions, openVersion } from "@/lib/reportVersions";

const ROUTE = "lookout/report-versions";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  const id = String(req.query.id ?? "");
  if (!/^[0-9a-f-]{36}$/i.test(id)) return res.status(404).json({ error: "Report not found" });

  const { data, error } = await supabaseAdmin.from("lookout_reports").select("customer, status, period_end").eq("id", id).maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error);
  const report = data as { customer: string; status: string; period_end: string } | null;
  if (!report || report.customer !== caller.ownerId || report.status === "draft") return res.status(404).json({ error: "Report not found" });
  res.setHeader("Cache-Control", "private, no-store");

  if (req.query.version === undefined) {
    const versions = await listVersions(supabaseAdmin, LOOKOUT_VERSIONS, id);
    if (!versions.ok) return respondInternalError(res, ROUTE, versions.error, { publicMessage: "Could not load the earlier copies" });
    return res.status(200).json({ versions: versions.data });
  }

  const version = Number(req.query.version);
  if (!Number.isInteger(version) || version < 1) return res.status(400).json({ error: "version must be a whole number" });
  const file = await openVersion(supabaseAdmin, LOOKOUT_VERSIONS, id, version);
  if (!file.ok) return respondInternalError(res, ROUTE, file.error, { publicMessage: "Could not open that copy" });
  if (!file.data) return res.status(404).json({ error: "There is no copy with that number." });
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="lookout-report-${report.period_end}-v${version}.json"`);
  return res.status(200).send(file.data.content);
}
