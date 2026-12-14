// GET /api/admin/threats/[id]/dry-run → { counts }
// Counts only (§4.1): how many assets the saved draft's rules would make
// Exposed and Possibly exposed, across how many accounts, from the exposure
// engine run against every recorded asset (src/lib/threatWatch/dryRun.ts).
// Admins only; raw error text on purpose (rule 31).
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { dryRunCounts } from "@/lib/threatWatch/dryRun";
import { loadThreatForAdmin } from "@/lib/threatWatch/store";
import { THREAT_ID_RE as UUID_RE } from "@/lib/threatWatch/catalogue";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const id = typeof req.query.id === "string" ? req.query.id : "";
  if (!UUID_RE.test(id)) return res.status(400).json({ error: "id must be a threat id" });
  const loaded = await loadThreatForAdmin(supabaseAdmin, id);
  if (!loaded.ok) return res.status(loaded.status).json({ error: loaded.error });
  const result = await dryRunCounts(supabaseAdmin, { rules: loaded.draft.rules });
  if (!result.ok) return res.status(result.status).json({ error: result.error });
  return res.status(200).json({ counts: result.counts });
}
