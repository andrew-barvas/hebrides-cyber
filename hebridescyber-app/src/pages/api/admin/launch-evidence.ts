// GET /api/admin/launch-evidence → { checks }: what has really happened on the
// live site, for the launch list (src/lib/launchEvidence.ts). Admins only. It
// reads only, and names a site only when it wasn't scanned in time.
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { launchEvidence } from "@/lib/launchEvidence";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!(await requireAdmin(req))) return res.status(403).json({ error: "Admin access required" });
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ checks: await launchEvidence(supabaseAdmin) });
}
