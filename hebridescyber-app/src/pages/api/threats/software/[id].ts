// /api/threats/software/<id>: one of the caller's software parts lists.
//   POST   → { list }: check it again now
//   DELETE → 204
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { checkRateLimit } from "@/lib/rateLimit";
import type { SoftwarePart } from "@/lib/softwareListParse";
import { SOFTWARE_CHECK_POLICY, checkAndSave } from "@/lib/softwareLists";
import { threatBoardGate, threatBoardOpen, threatExposuresGate } from "@/lib/threatWatch/http";

const ROUTE = "threats/software/[id]";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NOT_FOUND = { error: "That list wasn't found." };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["POST", "DELETE"])) return;
  const caller = await authenticateApiRequest(req);
  if (!(await threatBoardGate(res, ROUTE, caller)) || !caller) return;
  if (!(await threatExposuresGate(res, ROUTE, caller.ownerId))) return;
  const id = typeof req.query.id === "string" ? req.query.id : "";
  if (!UUID_RE.test(id)) return res.status(404).json(NOT_FOUND);

  if (req.method === "DELETE") {
    const { data, error } = await supabaseAdmin.from("software_lists").delete().eq("id", id).eq("owner", caller.ownerId).select("id, name");
    if (error) return respondInternalError(res, ROUTE, error);
    const [gone] = (data ?? []) as Array<{ name: string }>;
    if (!gone) return res.status(404).json(NOT_FOUND);
    await logAuditEvent(supabaseAdmin, { actorId: caller.ownerId, ownerId: caller.ownerId, action: "software_list.deleted", resourceType: "software_list", resourceId: id, metadata: { name: gone.name } });
    return res.status(204).end();
  }

  const { data, error } = await supabaseAdmin.from("software_lists").select("id, components").eq("id", id).eq("owner", caller.ownerId).maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error);
  if (!data) return res.status(404).json(NOT_FOUND);
  const limit = await checkRateLimit(caller.ownerId, "software-list-check", SOFTWARE_CHECK_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many checks. Try again later.", retryAfterSeconds: limit.retryAfterSeconds });
  }
  const checked = await checkAndSave(supabaseAdmin, { id, owner: caller.ownerId, components: (data as { components: SoftwarePart[] }).components }, new Date());
  if (checked.failed) console.warn(`[${ROUTE}] check failed: ${checked.failed}`);
  if (checked.error) return respondInternalError(res, ROUTE, checked.error);
  if (!checked.row) return res.status(404).json(NOT_FOUND);
  return res.status(200).json({ list: checked.row });
}
