// /api/threats/exposures/[id]/notes — notes on one exposure
// (src/lib/threatWatch/notes.ts).
//   POST   { body } → 201 { id }
//   DELETE { id }   → { ok }   its author only
// Owner, team admin or developer; an auditor reads them.
// GET /api/threats/exposures/[id] lists them.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { normaliseCommentBody } from "@/lib/findingWork";
import { respondFailure, threatBoardOpen, threatExposureAccess } from "@/lib/threatWatch/http";
import { addNote, deleteNote } from "@/lib/threatWatch/notes";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/exposures/[id]/notes";
const addSchema = z.object({ body: z.string().max(10_000) }).strict();
const deleteSchema = z.object({ id: z.string().uuid() }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["POST", "DELETE"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatExposureAccess(req, res, ROUTE, caller, "act");
  if (!access) return;
  const common = { ownerId: access.ownerId, actorId: access.callerId, exposureId: access.exposure.id, threatId: access.exposure.threatId };
  if (req.method === "POST") {
    const input = parseBody(addSchema, req.body, res);
    if (!input) return;
    const text = normaliseCommentBody(input.body);
    if (!text.ok) return res.status(400).json({ error: text.error });
    const result = await addNote(supabaseAdmin, { ...common, body: text.body });
    return result.ok ? res.status(201).json({ id: result.id }) : respondFailure(res, ROUTE, result);
  }
  const input = parseBody(deleteSchema, req.body, res);
  if (!input) return;
  const result = await deleteNote(supabaseAdmin, { ...common, noteId: input.id });
  return result.ok ? res.status(200).json({ ok: true }) : respondFailure(res, ROUTE, result);
}
