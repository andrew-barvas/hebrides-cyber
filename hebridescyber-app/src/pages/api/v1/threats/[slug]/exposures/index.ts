// GET /api/v1/threats/{slug}/exposures — the caller's exposures to one
// published threat: asset, verdict, confidence, reason in words, evidence
// summary, status and dates (docs/THREAT-WATCH.md §7.2, docs/API.md).
//   ?verdict=exposed|possibly_exposed|not_seen|error
//   ?status=open|in_progress|patched_unverified|verified_fixed|no_longer_seen|risk_requested|risk_accepted|not_affected
//   ?asset_kind=web_host|service|device|kit_item
//   ?limit=1..100&cursor=   newest change first
// Scope threats:read, Agency and Lookout Assured. Only the caller's account.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { apiExposure, readLimit, SLUG_RE, threatsApiGate, threatsApiOpen } from "@/lib/threatWatch/apiV1";
import { loadExposurePage, type ExposureFilters } from "@/lib/threatWatch/exposures";
import { ASSET_KINDS, VERDICTS } from "@/lib/threatWatch/reasons";
import { EXPOSURE_STATUSES } from "@/lib/threatWatch/transitions";

const ROUTE = "v1/threats/[slug]/exposures";

function pick<T extends string>(value: unknown, allowed: readonly T[]): T | undefined | null {
  if (value === undefined || value === "") return undefined;
  return typeof value === "string" && (allowed as readonly string[]).includes(value) ? (value as T) : null;
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatsApiOpen(req, res, ["GET"])) return;
  const caller = await threatsApiGate(res, ROUTE, await authenticateApiScope(req, "threats:read"));
  if (!caller) return;

  const slug = typeof req.query.slug === "string" ? req.query.slug : "";
  if (!SLUG_RE.test(slug)) return res.status(404).json({ error: "Threat not found" });
  const verdict = pick(req.query.verdict, VERDICTS);
  const status = pick(req.query.status, EXPOSURE_STATUSES);
  const assetKind = pick(req.query.asset_kind, ASSET_KINDS);
  if (verdict === null) return res.status(400).json({ error: `verdict must be one of ${VERDICTS.join(", ")}` });
  if (status === null) return res.status(400).json({ error: `status must be one of ${EXPOSURE_STATUSES.join(", ")}` });
  if (assetKind === null) return res.status(400).json({ error: `asset_kind must be one of ${ASSET_KINDS.join(", ")}` });
  const limit = readLimit(req.query.limit);
  if (limit === null) return res.status(400).json({ error: "limit must be a number from 1 to 100" });
  const cursor = typeof req.query.cursor === "string" && req.query.cursor ? req.query.cursor : null;

  const { data: threat, error } = await supabaseAdmin.from("threats").select("id").eq("slug", slug).eq("status", "published").maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error);
  if (!threat) return res.status(404).json({ error: "Threat not found" });

  const filters: ExposureFilters = { verdict, status, assetKind };
  const page = await loadExposurePage(supabaseAdmin, caller.ownerId, (threat as { id: string }).id, { cursor, limit, filters });
  if (!page.ok) {
    if (page.status === 400) return res.status(400).json({ error: "That cursor isn't valid." });
    if (page.status === 503) return res.status(503).json({ error: "Exposure checks aren't available yet." });
    return respondInternalError(res, ROUTE, { message: page.error });
  }
  return res.status(200).json({ exposures: page.exposures.map(apiExposure), next_cursor: page.nextCursor });
}
