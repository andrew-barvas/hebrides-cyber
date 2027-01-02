// PATCH /api/work/other { kind, subject, assignee?, dueOn?, status? } — who is
// dealing with a software part that has known flaws, or a lookalike domain, and by
// when (src/lib/otherWork.ts). `status` is for a software part only, and "fixed" is
// the person's word. A lookalike's standing is changed through /api/lookalikes.
// The account owner only, session only. Something not on their list is a 404.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { escapeHtml } from "@/lib/email";
import { sendEmailOrKeep } from "@/lib/emailWaiting";
import { loadAssignees } from "@/lib/findingAssignments";
import { TEST_WORK_STATUSES } from "@/lib/fixState";
import { recordNotice } from "@/lib/notices";
import { findOtherWork, MAX_SUBJECT, OTHER_WORK_KINDS, saveOtherWork, type OtherWork } from "@/lib/otherWork";
import { parseBody } from "@/lib/validate";
import { workCaller } from "@/lib/workAccess";

const ROUTE = "work/other";
const FAILED = { publicMessage: "Could not save that change." };

const schema = z
  .object({ kind: z.enum(OTHER_WORK_KINDS), subject: z.string().min(1).max(MAX_SUBJECT), assignee: z.string().uuid().nullable().optional(), dueOn: z.string().date().nullable().optional(), status: z.enum(TEST_WORK_STATUSES).optional() })
  .strict()
  .refine((b) => b.assignee !== undefined || b.dueOn !== undefined || b.status !== undefined, { message: "Send at least one of assignee, dueOn or status." })
  .refine((b) => b.kind === "software" || b.status === undefined, { message: "Change where a lookalike domain stands on the Assets page." });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const me = await workCaller(req, res, "PATCH", await authenticateApiRequest(req), { max: 300, windowSeconds: 60 * 60 });
  if (!me) return;
  const body = parseBody(schema, req.body, res);
  if (!body) return;

  let item: OtherWork | null;
  try {
    item = await findOtherWork(supabaseAdmin, me, body.kind, body.subject);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, FAILED);
  }
  if (!item) return res.status(404).json({ error: "That isn't on your list any more. Reload the page." });

  let email: string | null = null;
  if (body.assignee) {
    const people = await loadAssignees(supabaseAdmin, me);
    if (!people.ok) return respondInternalError(res, ROUTE, new Error("could not load assignees"), FAILED);
    const person = people.assignees.find((p) => p.id === body.assignee);
    if (!person) return res.status(400).json({ error: "Work can only be given to you or a member of your team." });
    if (person.id !== me && person.id !== item.work?.assignee) email = person.email;
  }

  const change = { ...(body.assignee !== undefined && { assignee: body.assignee }), ...(body.dueOn !== undefined && { due_on: body.dueOn }), ...(body.status !== undefined && { status: body.status }) };
  const saved = await saveOtherWork(supabaseAdmin, { owner: me, kind: body.kind, subject: body.subject, by: me, change });
  if (!saved.ok) {
    if (isMissingSchemaError(saved.error)) return res.status(503).json({ error: "This isn't switched on yet." });
    return respondInternalError(res, ROUTE, saved.error, FAILED);
  }
  await logAuditEvent(supabaseAdmin, { actorId: me, ownerId: me, action: "work_item.updated", resourceType: "work_item", resourceId: null, metadata: { kind: body.kind, title: item.title, ...change } });

  if (email && body.assignee) {
    // No link: a team member may not be able to open the page it is on.
    await recordNotice(supabaseAdmin, { owner: me, people: [body.assignee], kind: "assigned", title: `Assigned to you: ${item.title}`, path: null });
    const due = body.dueOn === undefined ? item.work?.due_on : body.dueOn;
    await sendEmailOrKeep(supabaseAdmin, { owner: me, person: body.assignee, email }, {
      subject: "Security work was assigned to you",
      html: `<p>You've been asked to deal with this on Hebrides Cyber:</p><ul><li>${escapeHtml(item.title)} <span style="color:#64748b">(${escapeHtml(item.host)})</span></li></ul><p>${escapeHtml(item.advice)}</p>${due ? `<p>Due ${escapeHtml(due)}.</p>` : ""}`,
    });
  }
  return res.status(200).json({ ok: true });
}
