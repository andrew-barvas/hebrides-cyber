// /api/awareness/assignments/{id} — waive a person's training, with a reason
// (for example long-term leave). The account owner or the named compliance
// contact only (design §6.8).
//   POST { action: "waive", reason } → { assignment }
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { awarenessCaller } from "@/lib/phishing/awarenessHttp";
import { UUID_RE } from "@/lib/phishing/http";
import { waiveAssignment } from "@/lib/phishing/trainingAdmin";
import { parseBody } from "@/lib/validate";

const ROUTE = "awareness/assignments/[id]";
const schema = z.object({ action: z.literal("waive"), reason: z.string().max(1000) });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await awarenessCaller(req, res, ROUTE, await authenticateApiRequest(req), "waive");
  if (!access) return;
  const id = String(req.query.id ?? "");
  if (!UUID_RE.test(id)) return res.status(400).json({ error: "Not an assignment id" });
  const body = parseBody(schema, req.body, res);
  if (!body) return;
  const r = await waiveAssignment(supabaseAdmin, access.ownerId, id, { reason: body.reason, actorId: access.callerId, canWaive: access.can.waive });
  if (!r.ok) return r.status >= 500 ? respondInternalError(res, ROUTE, { message: r.error }) : res.status(r.status).json({ error: r.error });
  await logAuditEvent(supabaseAdmin, {
    actorId: access.callerId,
    ownerId: access.ownerId,
    action: "training_assignment.waived",
    resourceType: "training_assignment",
    resourceId: id,
    metadata: { owner: access.ownerId, reason: r.value.waived_reason, course_id: r.value.course_id, by_compliance_contact: !access.isOwner },
  });
  return res.status(200).json({ assignment: r.value });
}
