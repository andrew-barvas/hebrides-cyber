// POST /api/admin/threats/[id]/publish { changeNote? } → { version }
// Snapshots the saved draft as the next immutable version and puts it on the
// board. Audited as threat.published (first version) or threat.updated.
// 400 with the reasons when the draft isn't ready; 409 if another publish
// got there first. Admins only; raw error text on purpose (rule 31).
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { parseBody } from "@/lib/validate";
import { publishThreat } from "@/lib/threatWatch/store";
import { THREAT_ID_RE as UUID_RE } from "@/lib/threatWatch/catalogue";

const schema = z.object({ changeNote: z.string().trim().max(500).optional().nullable() }).strict();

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
  const published = await publishThreat(supabaseAdmin, id, adminId, body.changeNote ?? null);
  if (!published.ok) return res.status(published.status).json({ error: published.error });
  return res.status(200).json({ version: published.version });
}
