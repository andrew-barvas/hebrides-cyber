// GET /api/engagements/<id>/system-map → { map }: which of the customer's systems
// probably share a server or a certificate with one being tested
// (src/lib/engagementSystemMap.ts). Reads kept scans and sends nothing to any
// system. The engagement's owner and admins, session only.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { resolveEngagementAccess } from "@/lib/engagementAccess";
import { loadSystemMap } from "@/lib/engagementSystemMap";

const ROUTE = "engagements/[id]/system-map";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveEngagementAccess(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const loaded = await loadSystemMap(supabaseAdmin, access.engagement);
  if (!loaded.ok) return respondInternalError(res, ROUTE, loaded.error, { publicMessage: "Could not work out how these systems connect" });
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ map: loaded.data });
}
