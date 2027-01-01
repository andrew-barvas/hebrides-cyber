// POST /api/work/other-ticket { kind, subject } — a ticket for a software part
// with known flaws, or a lookalike domain, in the account's own tracker.
//   → 201 { created: true, issueKey, issueUrl }
//   → 200 { created: false, ... } it already has one
// It isn't closed for you. The account owner only, session only.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { findOtherWork, MAX_SUBJECT, OTHER_WORK_KINDS, saveOtherWork, type OtherWork } from "@/lib/otherWork";
import { buildProviderClient, findTicketIntegration } from "@/lib/ticketLinks";
import { parseBody } from "@/lib/validate";
import { workCaller } from "@/lib/workAccess";

const ROUTE = "work/other-ticket";
const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
const schema = z.object({ kind: z.enum(OTHER_WORK_KINDS), subject: z.string().min(1).max(MAX_SUBJECT) }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const me = await workCaller(req, res, "POST", await authenticateApiRequest(req), { max: 30, windowSeconds: 60 * 60 });
  if (!me) return;
  const body = parseBody(schema, req.body, res);
  if (!body) return;

  let item: OtherWork | null;
  let integration: Awaited<ReturnType<typeof findTicketIntegration>>;
  try {
    item = await findOtherWork(supabaseAdmin, me, body.kind, body.subject);
    if (!item) return res.status(404).json({ error: "That isn't on your list any more. Reload the page." });
    if (item.work?.issue_url) return res.status(200).json({ created: false, issueKey: item.work.issue_key, issueUrl: item.work.issue_url });
    integration = await findTicketIntegration(supabaseAdmin, me);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not create the ticket. Try again." });
  }
  const client = integration && buildProviderClient(integration);
  if (!client) return res.status(409).json({ error: "Connect a ticket tracker under Integrations first." });

  const outcome = await client.createIssue({
    title: `[${item.severity.toUpperCase()}] ${item.title}`,
    body: [`Found on ${item.host}.`, item.note, item.advice].filter(Boolean).join("\n\n"),
    reportUrl: `${SITE_URL}${item.href}`,
  });
  if (!outcome.ok) return res.status(502).json({ error: outcome.maybeMade ? `Your tracker didn't answer, so it may have made the ticket. Look there before you try again. (${outcome.error})` : outcome.error });

  const saved = await saveOtherWork(supabaseAdmin, { owner: me, kind: body.kind, subject: body.subject, by: me, change: { issue_key: outcome.issueKey, issue_url: outcome.url } });
  if (!saved.ok) return respondInternalError(res, ROUTE, saved.error, { publicMessage: `The ticket was created, but we couldn't link it here: ${outcome.url}` });
  await logAuditEvent(supabaseAdmin, { actorId: me, ownerId: me, action: "work_item.ticket_created", resourceType: "work_item", resourceId: null, metadata: { kind: body.kind, title: item.title, issue_key: outcome.issueKey, provider: client.provider } });
  return res.status(201).json({ created: true, issueKey: outcome.issueKey, issueUrl: outcome.url });
}
