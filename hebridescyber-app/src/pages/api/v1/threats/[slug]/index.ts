// GET /api/v1/threats/{slug} — one published threat: summary, CVEs with KEV
// and EPSS, the fix, sources, the current version and the caller's counts
// (docs/THREAT-WATCH.md §7.2, docs/API.md). 404 for a draft, retired or
// unknown slug. Scope threats:read, Agency and Lookout Assured.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { apiThreatDetail, SLUG_RE, threatsApiGate, threatsApiOpen } from "@/lib/threatWatch/apiV1";
import { loadPublishedThreat } from "@/lib/threatWatch/board";

const ROUTE = "v1/threats/[slug]";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatsApiOpen(req, res, ["GET"])) return;
  const caller = await threatsApiGate(res, ROUTE, await authenticateApiScope(req, "threats:read"));
  if (!caller) return;

  const slug = typeof req.query.slug === "string" ? req.query.slug : "";
  if (!SLUG_RE.test(slug)) return res.status(404).json({ error: "Threat not found" });
  const result = await loadPublishedThreat(supabaseAdmin, slug, caller.ownerId);
  if (!result.ok) {
    if (result.status === 503) return res.status(503).json({ error: "Threat Watch isn't available yet." });
    return respondInternalError(res, ROUTE, { message: result.error });
  }
  if (!result.threat) return res.status(404).json({ error: "Threat not found" });
  return res.status(200).json({ threat: apiThreatDetail(result.threat) });
}
