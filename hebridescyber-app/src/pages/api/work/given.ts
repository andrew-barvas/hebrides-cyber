// /api/work/given — the penetration-test findings a team member was given and may
// see (src/lib/givenFindings.ts).
//   GET                   → { findings }
//   PATCH { id, status }  → how far they are: open, in_progress or fixed. "Fixed"
//                           is their word: only a retest makes it confirmed.
// Session only. Anything not given to the caller, or not agreed to, is a 404.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { TEST_WORK_STATUSES } from "@/lib/fixState";
import { loadGiven, type Given } from "@/lib/givenFindings";
import { parseBody } from "@/lib/validate";
import { workCaller } from "@/lib/workAccess";
import { saveTestWork } from "@/lib/workList";

const ROUTE = "work/given";
const schema = z.object({ id: z.string().uuid(), status: z.enum(TEST_WORK_STATUSES) }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "PATCH") {
    res.setHeader("Allow", "GET, PATCH");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const me = await workCaller(req, res, req.method, await authenticateApiRequest(req), { max: 300, windowSeconds: 60 * 60 });
  if (!me) return;
  const body = req.method === "PATCH" ? parseBody(schema, req.body, res) : null;
  if (req.method === "PATCH" && !body) return;

  let given: Given[];
  try {
    given = await loadGiven(supabaseAdmin, me);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not load what you've been given." });
  }
  if (!body) {
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).json({ findings: given.map((g) => g.shown) });
  }

  const g = given.find((x) => x.shown.id === body.id);
  if (!g) return res.status(404).json({ error: "You don't have that finding any more. Reload the page." });
  if (!g.shown.canUpdate) return res.status(403).json({ error: "Your role on that team is read-only. Tell the account owner how far you are." });
  const { engagementId, host, check_id } = g.finding;
  const saved = await saveTestWork(supabaseAdmin, { owner: g.owner, engagementId, host, checkId: check_id, by: me, change: { status: body.status } });
  if (!saved.ok) return respondInternalError(res, ROUTE, saved.error, { publicMessage: "Could not save that change." });
  await logAuditEvent(supabaseAdmin, { actorId: me, ownerId: g.owner, action: "engagement_finding.updated", resourceType: "engagement", resourceId: engagementId, metadata: { finding: body.id, status: body.status } });
  return res.status(200).json({ ok: true });
}
