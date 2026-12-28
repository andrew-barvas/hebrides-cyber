// /api/threats/[slug] — one published threat for its detail page
// (docs/THREAT-WATCH.md §3.2). Same gates as /api/threats.
//   GET → { threat: ThreatCard, check } (check as in /api/threats) with the caller's yourStatus counts, 404 for
//         a draft, retired or unknown slug. The per-asset rows are
//         /api/threats/[slug]/exposures (Pro and up).
//   ?account=<owner id>: a team's status, for anyone on that team
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { loadPublishedThreat } from "@/lib/threatWatch/board";
import { readCustomerCheckRun } from "@/lib/threatWatch/watermark";
import { threatAccount, threatBoardGate, threatBoardOpen } from "@/lib/threatWatch/http";

const ROUTE = "threats/[slug]";
const SLUG_RE = /^[a-z0-9][a-z0-9-]{1,79}$/;

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res)) return;
  const caller = await authenticateApiRequest(req);
  const ownerId = await threatAccount(req, res, caller);
  if (ownerId === null || !(await threatBoardGate(res, ROUTE, caller, ownerId))) return;
  const slug = typeof req.query.slug === "string" ? req.query.slug : "";
  if (!SLUG_RE.test(slug)) return res.status(404).json({ error: "Threat not found" });
  const [found, check] = await Promise.all([loadPublishedThreat(supabaseAdmin, slug, ownerId), readCustomerCheckRun(supabaseAdmin)]);
  if (!found.ok) {
    if (found.status === 503) return res.status(503).json({ error: "The threat board isn't available yet." });
    return respondInternalError(res, ROUTE, { message: found.error });
  }
  if (!found.threat) return res.status(404).json({ error: "Threat not found" });
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ threat: found.threat, check });
}
