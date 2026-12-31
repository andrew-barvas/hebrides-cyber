// PATCH /api/work/test-finding { id, assignee?, dueOn?, status? } — who is fixing
// a penetration-test finding, by when, and how far they are (migration 118).
// `status` is open, in_progress or fixed. "Fixed" is the person's word: only a
// retest makes it confirmed, and nothing here can.
// The account owner only, session only. Someone else's finding is a 404.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { escapeHtml, sendEmail } from "@/lib/email";
import { loadAssignees } from "@/lib/findingAssignments";
import { TEST_WORK_STATUSES } from "@/lib/fixState";
import { parseBody } from "@/lib/validate";
import { workCaller } from "@/lib/workAccess";
import { isConfirmedFixed, loadTestFindings, saveTestWork, type TestFinding } from "@/lib/workList";
import { recordNotice } from "@/lib/notices";

const ROUTE = "work/test-finding";
const FAILED = { publicMessage: "Could not save that change." };

const schema = z
  .object({ id: z.string().uuid(), assignee: z.string().uuid().nullable().optional(), dueOn: z.string().date().nullable().optional(), status: z.enum(TEST_WORK_STATUSES).optional() })
  .strict()
  .refine((b) => b.assignee !== undefined || b.dueOn !== undefined || b.status !== undefined, { message: "Send at least one of assignee, dueOn or status." });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const me = await workCaller(req, res, "PATCH", await authenticateApiRequest(req), { max: 300, windowSeconds: 60 * 60 });
  if (!me) return;
  const body = parseBody(schema, req.body, res);
  if (!body) return;

  let finding: TestFinding | undefined;
  try {
    finding = (await loadTestFindings(supabaseAdmin, me)).find((f) => f.id === body.id);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, FAILED);
  }
  if (!finding) return res.status(404).json({ error: "That finding isn't on your list any more. Reload the page." });
  if (isConfirmedFixed(finding)) return res.status(409).json({ error: "A retest has confirmed this is fixed." });

  let email: string | null = null;
  if (body.assignee) {
    const people = await loadAssignees(supabaseAdmin, me);
    if (!people.ok) return respondInternalError(res, ROUTE, new Error("could not load assignees"), FAILED);
    const person = people.assignees.find((p) => p.id === body.assignee);
    if (!person) return res.status(400).json({ error: "Findings can only be given to you or a member of your team." });
    if (person.id !== me && person.id !== finding.work?.assignee) email = person.email;
  }

  const saved = await saveTestWork(supabaseAdmin, {
    owner: me,
    engagementId: finding.engagementId,
    host: finding.host,
    checkId: finding.check_id,
    by: me,
    change: { ...(body.assignee !== undefined && { assignee: body.assignee }), ...(body.dueOn !== undefined && { due_on: body.dueOn }), ...(body.status !== undefined && { status: body.status }) },
  });
  if (!saved.ok) {
    if (isMissingSchemaError(saved.error)) return res.status(503).json({ error: "This isn't switched on yet." });
    return respondInternalError(res, ROUTE, saved.error, FAILED);
  }
  await logAuditEvent(supabaseAdmin, {
    actorId: me,
    ownerId: me,
    action: "engagement_finding.updated",
    resourceType: "engagement",
    resourceId: finding.engagementId,
    metadata: { finding: body.id, ...(body.assignee !== undefined && { assignee: body.assignee }), ...(body.dueOn !== undefined && { due_on: body.dueOn }), ...(body.status !== undefined && { status: body.status }) },
  });

  if (email && body.assignee) {
    // No link: a team member can't open the engagement.
    await recordNotice(supabaseAdmin, { owner: me, people: [body.assignee], kind: "test-finding-assigned", title: "A penetration-test finding was assigned to you", path: null });
  }
  if (email) {
    const due = body.dueOn ?? (body.dueOn === undefined ? finding.work?.due_on : null);
    // The title only. A team member can't open the engagement, so the detail stays with the owner.
    await sendEmail({
      to: email,
      subject: "A penetration-test finding was assigned to you",
      html: `<p>You've been asked to fix this on Hebrides Cyber:</p><ul><li>${escapeHtml(finding.title)} <span style="color:#64748b">(${escapeHtml(finding.host)})</span></li></ul>${due ? `<p>Due ${escapeHtml(due)}.</p>` : ""}<p>The account owner has the report. Ask them for the detail.</p>`,
    }).catch(() => undefined);
  }
  return res.status(200).json({ ok: true });
}
