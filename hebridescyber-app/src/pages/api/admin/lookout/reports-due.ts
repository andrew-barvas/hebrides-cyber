// GET /api/admin/lookout/reports-due — every active Lookout customer's next
// report, soonest first (lookoutReportDue.ts). Admins only.
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { loadDueReports } from "@/lib/lookoutReportDue";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  if (!(await requireAdmin(req))) return res.status(403).json({ error: "Admin access required" });
  try {
    return res.status(200).json({ due: await loadDueReports(supabaseAdmin) });
  } catch (err) {
    return res.status(500).json({ error: (err as Error).message });
  }
}
