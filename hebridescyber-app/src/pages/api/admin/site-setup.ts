// GET /api/admin/site-setup → { checks }: the set-up steps the site can check for
// itself (src/lib/siteSetup.ts). Admins only. Changes nothing and shows no key.
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { siteSetup } from "@/lib/siteSetup";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  if (!(await requireAdmin(req))) return res.status(403).json({ error: "Admin access required" });
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ checks: await siteSetup(supabaseAdmin) });
}
