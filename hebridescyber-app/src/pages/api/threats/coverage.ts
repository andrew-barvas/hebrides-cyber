// GET /api/threats/coverage → Coverage & { sources } — "What we can't see"
// (docs/THREAT-WATCH.md §3.8, src/lib/threatWatch/coverage.ts): websites with
// no scan in 14 days, devices silent for 7, office kit with no version, and
// assets we couldn't check. A list that couldn't be read has total null.
// `sources` says how old the lists behind the answers are (sourceFreshness.ts).
//   ?account=<owner id> for a team's
// Session only, Pro and up.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { loadCoverage } from "@/lib/threatWatch/coverage";
import { loadSourceFreshness } from "@/lib/threatWatch/sourceFreshness";
import { threatAccountAccess, threatBoardOpen } from "@/lib/threatWatch/http";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res)) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatAccountAccess(req, res, "threats/coverage", caller, "view");
  if (!access) return;
  const [coverage, sources] = await Promise.all([loadCoverage(supabaseAdmin, access.ownerId), loadSourceFreshness(supabaseAdmin)]);
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ ...coverage, sources });
}
