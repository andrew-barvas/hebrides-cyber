// POST /api/admin/threats/[id]/retire { reason? } → { ok: true }
// Takes a published threat off the board (threat.retired). Its versions are
// kept; publishing again brings it back. Admins only (rule 31: raw errors).
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { parseBody } from "@/lib/validate";
import { retireThreat } from "@/lib/threatWatch/store";
import { THREAT_ID_RE as UUID_RE } from "@/lib/threatWatch/catalogue";

const schema = z.object({ reason: z.string().trim().max(500).optional().nullable() }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const id = typeof req.query.id === "string" ? req.query.id : "";
  if (!UUID_RE.test(id)) return res.status(400).json({ error: "id must be a threat id" });
  const body = parseBody(schema, req.body ?? {}, res);
  if (!body) return;
  const retired = await retireThreat(supabaseAdmin, id, adminId, body.reason ?? null);
  if (!retired.ok) return res.status(retired.status).json({ error: retired.error });
  return res.status(200).json({ ok: true });
}
