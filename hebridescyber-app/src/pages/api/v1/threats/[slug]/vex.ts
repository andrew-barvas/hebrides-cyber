// GET /api/v1/threats/{slug}/vex — a CycloneDX 1.5 VEX document for one
// published threat: for each of the caller's assets it ever affected (or
// couldn't check), whether it's affected, fixed, under investigation or not
// affected by an approved statement (docs/THREAT-WATCH.md §3.8, §7.2,
// docs/API.md, src/lib/threatWatch/vex.ts).
// Scope threats:read, Agency and Lookout Assured. Only the caller's account.
// A read that fails is a 500, never an empty document.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { SLUG_RE, threatsApiGate, threatsApiOpen } from "@/lib/threatWatch/apiV1";
import { buildThreatVex, loadThreatVex } from "@/lib/threatWatch/vex";

const ROUTE = "v1/threats/[slug]/vex";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatsApiOpen(req, res, ["GET"])) return;
  const caller = await threatsApiGate(res, ROUTE, await authenticateApiScope(req, "threats:read"));
  if (!caller) return;
  const slug = typeof req.query.slug === "string" ? req.query.slug : "";
  if (!SLUG_RE.test(slug)) return res.status(404).json({ error: "Threat not found" });

  const loaded = await loadThreatVex(supabaseAdmin, caller.ownerId, slug);
  if (!loaded.ok) {
    if (loaded.status === 404) return res.status(404).json({ error: "Threat not found" });
    if (loaded.status === 503) return res.status(503).json({ error: "Exposure checks aren't available yet." });
    return respondInternalError(res, ROUTE, { message: loaded.error });
  }
  const bom = buildThreatVex({ threat: loaded.threat, exposures: loaded.exposures, generatedAt: new Date().toISOString(), siteUrl: process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk" });
  res.setHeader("Content-Type", "application/vnd.cyclonedx+json; version=1.5");
  res.setHeader("Content-Disposition", `attachment; filename="threat-${slug}-vex.cdx.json"`);
  return res.status(200).send(JSON.stringify(bom));
}
