// /api/threats/[slug]/exposures — "Am I affected?" for one published threat
// (docs/THREAT-WATCH.md §3.2, E-80 phase 2): one row per asset, with the
// verdict, confidence and reason in words, and the evidence.
//   GET ?cursor=&limit= → { exposures: ExposureView[], nextCursor }
//       newest change first, limit ≤ 100 (src/lib/threatWatch/exposures.ts)
//   ?account=<owner id>: a team's assets, for anyone on that team
// Same gates as /api/threats (flag, session, every paid plan, board switch),
// then Pro and up (§14): 403 { code: "plan_required" } on Basic. 404 for a
// draft, retired or unknown slug. Reads only; the engine writes the rows.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { loadExposurePage } from "@/lib/threatWatch/exposures";
import { threatAccount, threatBoardGate, threatBoardOpen, threatExposuresGate } from "@/lib/threatWatch/http";

const ROUTE = "threats/[slug]/exposures";
const SLUG_RE = /^[a-z0-9][a-z0-9-]{1,79}$/;

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res)) return;
  const caller = await authenticateApiRequest(req);
  const ownerId = await threatAccount(req, res, caller);
  if (ownerId === null || !(await threatBoardGate(res, ROUTE, caller, ownerId))) return;
  if (!(await threatExposuresGate(res, ROUTE, ownerId))) return;

  const slug = typeof req.query.slug === "string" ? req.query.slug : "";
  if (!SLUG_RE.test(slug)) return res.status(404).json({ error: "Threat not found" });
  const cursor = typeof req.query.cursor === "string" && req.query.cursor ? req.query.cursor : null;
  const limit = typeof req.query.limit === "string" && /^\d{1,3}$/.test(req.query.limit) ? Number(req.query.limit) : undefined;

  const { data: threat, error } = await supabaseAdmin.from("threats").select("id").eq("slug", slug).eq("status", "published").maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error);
  if (!threat) return res.status(404).json({ error: "Threat not found" });

  const page = await loadExposurePage(supabaseAdmin, ownerId, (threat as { id: string }).id, { cursor, limit });
  if (!page.ok) {
    if (page.status === 400) return res.status(400).json({ error: page.error });
    if (page.status === 503) return res.status(503).json({ error: "Exposure checks aren't available yet." });
    return respondInternalError(res, ROUTE, { message: page.error });
  }
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ exposures: page.exposures, nextCursor: page.nextCursor });
}
