// /api/threats/exposures/[id]/mitigations — a compensating control on one
// exposure (docs/THREAT-WATCH.md §3.8, src/lib/threatWatch/mitigations.ts).
//   POST   { description } → 201 { id }
//   DELETE { id }          → { ok }   kept on the record as removed
// Owner, team admin or developer. A mitigation isn't a fix: the status and
// the deadline don't change. GET /api/threats/exposures/[id] lists them.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondFailure, threatBoardOpen, threatExposureAccess } from "@/lib/threatWatch/http";
import { addMitigation, mitigationSchema, removeMitigation } from "@/lib/threatWatch/mitigations";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/exposures/[id]/mitigations";
const removeSchema = z.object({ id: z.string().uuid() }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["POST", "DELETE"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatExposureAccess(req, res, ROUTE, caller, "act");
  if (!access) return;
  const common = { ownerId: access.ownerId, actorId: access.callerId, exposureId: access.exposure.id, threatId: access.exposure.threatId };
  if (req.method === "POST") {
    const body = parseBody(mitigationSchema, req.body, res);
    if (!body) return;
    const result = await addMitigation(supabaseAdmin, { ...common, description: body.description });
    return result.ok ? res.status(201).json({ id: result.id }) : respondFailure(res, ROUTE, result);
  }
  const body = parseBody(removeSchema, req.body, res);
  if (!body) return;
  const result = await removeMitigation(supabaseAdmin, { ...common, mitigationId: body.id });
  return result.ok ? res.status(200).json({ ok: true }) : respondFailure(res, ROUTE, result);
}
