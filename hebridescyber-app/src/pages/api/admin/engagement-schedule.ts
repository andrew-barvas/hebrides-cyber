// GET /api/admin/engagement-schedule → { entries }: every test and retest still to
// be done, in date order, with what needs sorting out (src/lib/engagementSchedule.ts).
// Admins only. Reads only: it books, moves and starts nothing.
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { loadSchedule } from "@/lib/engagementSchedule";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  res.setHeader("Cache-Control", "private, no-store");
  const loaded = await loadSchedule(supabaseAdmin);
  if (loaded.ok) return res.status(200).json({ entries: loaded.data });
  return isMissingSchemaError(loaded.error) ? res.status(503).json({ error: "The schedule isn't available on this server yet." }) : res.status(500).json({ error: loaded.error.message });
}
