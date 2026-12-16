// GET /api/threats/[slug]/timeline — how one threat went for this account
// (docs/THREAT-WATCH.md §3.6): when it was disclosed, listed on KEV, alerted,
// patched and confirmed, per asset, with the times between them.
//   → { report: ThreatReportItem | null }  null: it never affected you
//   ?account=<owner id>: a team's, for anyone on that team
// Same gates as /api/threats/[slug]/exposures (Pro and up). Measured history,
// not a promise (OT-75).
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { threatAccount, threatBoardGate, threatBoardOpen, threatExposuresGate } from "@/lib/threatWatch/http";
import { loadThreatReport } from "@/lib/threatWatch/tracker";

const ROUTE = "threats/[slug]/timeline";
const SLUG_RE = /^[a-z0-9][a-z0-9-]{1,79}$/;

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res)) return;
  const caller = await authenticateApiRequest(req);
  const ownerId = await threatAccount(req, res, caller);
  if (ownerId === null || !(await threatBoardGate(res, ROUTE, caller, ownerId))) return;
  if (!(await threatExposuresGate(res, ROUTE, ownerId))) return;

  const slug = typeof req.query.slug === "string" ? req.query.slug : "";
  if (!SLUG_RE.test(slug)) return res.status(404).json({ error: "Threat not found" });
  const { data: threat, error } = await supabaseAdmin.from("threats").select("id").eq("slug", slug).eq("status", "published").maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error);
  if (!threat) return res.status(404).json({ error: "Threat not found" });

  const report = await loadThreatReport(supabaseAdmin, ownerId, { threatId: (threat as { id: string }).id });
  if (!report.ok) return respondInternalError(res, ROUTE, { message: report.error });
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ report: report.threats[0] ?? null });
}
