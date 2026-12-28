// PATCH /api/admin/threats/switches { name, disabled } → { ok: true }
// Flips one Threat Watch kill switch (src/lib/threatWatch/config.ts), stored
// in tool_kill_switches like the scan-tool switches, and audited the same
// way (admin.tool_disabled / admin.tool_enabled). The list is part of
// GET /api/admin/threats. Admins only; raw error text on purpose (rule 31).
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { isThreatSwitch } from "@/lib/threatWatch/config";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  if (req.method !== "PATCH") {
    res.setHeader("Allow", "PATCH");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const name = req.body?.name;
  const disabled = req.body?.disabled;
  if (!isThreatSwitch(name)) return res.status(400).json({ error: "Unknown switch" });
  if (typeof disabled !== "boolean") return res.status(400).json({ error: "disabled must be a boolean" });

  const { error } = await supabaseAdmin
    .from("tool_kill_switches")
    .upsert({ tool_name: name, disabled, updated_by: adminId, updated_at: new Date().toISOString() }, { onConflict: "tool_name" });
  if (error) return res.status(500).json({ error: error.message });

  await logAuditEvent(supabaseAdmin, {
    actorId: adminId,
    ownerId: null,
    action: disabled ? "admin.tool_disabled" : "admin.tool_enabled",
    resourceType: "threat_watch_switch",
    resourceId: name,
  });
  return res.status(200).json({ ok: true });
}
