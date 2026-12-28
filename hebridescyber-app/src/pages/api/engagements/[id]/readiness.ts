// /api/engagements/<id>/readiness — what the customer has sorted out before a
// test (src/lib/engagementReadiness.ts, migration 171).
//   GET  → { items, canAnswer }
//   POST { item, status: "todo" | "ready" | "not_needed", note? }
// The engagement's owner and admins, session only. An admin can read the answers
// but not give them. Records only: it never authorises, starts or stops a test.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { resolveEngagementAccess } from "@/lib/engagementAccess";
import { notifyTeam } from "@/lib/engagementNotify";
import { takesNotes } from "@/lib/engagementOpen";
import { READINESS_IDS, READINESS_NOTE_CHARS, answerReadiness, loadReadiness, readinessOpen, type ReadinessAnswer } from "@/lib/engagementReadiness";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements/[id]/readiness";
const bodySchema = z
  .object({ item: z.enum(READINESS_IDS), status: z.enum(["todo", "ready", "not_needed"]), note: z.string().trim().max(READINESS_NOTE_CHARS).default("") })
  .refine((b) => b.status !== "not_needed" || b.note !== "", { path: ["note"], message: "say why it doesn't apply" });
const complete = (items: ReadinessAnswer[]) => items.every((i) => i.status !== "todo");

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveEngagementAccess(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const { engagement, callerId, isOwner } = access;
  const fail = (error: { code?: string; message: string }, publicMessage: string) =>
    isMissingSchemaError(error) ? res.status(503).json({ error: "This list isn't available yet." }) : respondInternalError(res, ROUTE, error, { publicMessage });
  res.setHeader("Cache-Control", "private, no-store");

  const before = await loadReadiness(supabaseAdmin, engagement.id);
  if (!before.ok) return fail(before.error, "Could not load the list");
  const notes = await takesNotes(supabaseAdmin, engagement);
  if (!notes.ok) return fail(notes.error, "Could not load the list");
  const open = readinessOpen(engagement.state) && notes.data;
  if (req.method === "GET") return res.status(200).json({ items: before.data, canAnswer: isOwner && open });

  if (!isOwner) return res.status(403).json({ error: "Only the customer can answer this." });
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  if (!open) return res.status(409).json({ error: "Testing has finished, so this list can't be changed any more." });
  if (holdsSecret(body.note)) return res.status(400).json({ error: HOLDS_SECRET });
  const saved = await answerReadiness(supabaseAdmin, { engagementId: engagement.id, owner: engagement.owner, item: body.item, status: body.status, note: body.status === "todo" ? "" : body.note, by: callerId });
  if (!saved.ok) return fail(saved.error, "Could not save your answer");
  await logAuditEvent(supabaseAdmin, { actorId: callerId, ownerId: engagement.owner, action: "engagement_readiness.answered", resourceType: "engagement", resourceId: engagement.id, metadata: { item: body.item, status: body.status } });
  const after = before.data.map((i) => (i.id === body.item ? { ...i, status: body.status } : i));
  if (!complete(before.data) && complete(after)) await notifyTeam(engagement.reference, "The customer has finished getting ready");
  return res.status(200).json({ ok: true });
}
