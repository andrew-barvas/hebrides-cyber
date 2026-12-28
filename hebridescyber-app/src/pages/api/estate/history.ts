// GET /api/estate/history?days=7|30|90: what changed on the caller's sites
// between scans (src/lib/siteChanges.ts): hostnames, certificates, DNS,
// software and open ports, newest first, with the scans that couldn't check
// something. Same access as GET /api/estate/changes: the signed-in owner's own
// data, no plan gate.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { parseDriftWindow } from "@/lib/estateDrift";
import { loadSiteChanges } from "@/lib/siteChanges";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") return res.status(405).json({ error: "Method not allowed" });
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });

  const days = parseDriftWindow(req.query.days);
  const loaded = await loadSiteChanges(supabaseAdmin, caller.ownerId, days);
  if (!loaded.ok) return respondInternalError(res, "estate/history", loaded.error);
  const { changes, gaps, since, truncated } = loaded;
  return res.status(200).json({ days, since, truncated, changes, gaps });
}
