// POST /api/work/ticket { id } — a ticket for one penetration-test finding in
// the account's own tracker (Jira, Linear, GitHub or ServiceNow).
//   → 201 { created: true, issueKey, issueUrl }
//   → 200 { created: false, ... } it already has one
// The ticket carries the fix and why it matters, not our evidence, which can
// show how to do it. It isn't closed for you: only a retest confirms the fix.
// The account owner only, session only.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { buildProviderClient, findTicketIntegration } from "@/lib/ticketLinks";
import { parseBody } from "@/lib/validate";
import { workCaller } from "@/lib/workAccess";
import { isConfirmedFixed, loadTestFindings, saveTestWork, type TestFinding } from "@/lib/workList";

const ROUTE = "work/ticket";
const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
const schema = z.object({ id: z.string().uuid() }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const me = await workCaller(req, res, "POST", await authenticateApiRequest(req), { max: 30, windowSeconds: 60 * 60 });
  if (!me) return;
  const body = parseBody(schema, req.body, res);
  if (!body) return;

  let finding: TestFinding | undefined;
  try {
    finding = (await loadTestFindings(supabaseAdmin, me)).find((f) => f.id === body.id);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not create the ticket." });
  }
  if (!finding) return res.status(404).json({ error: "That finding isn't on your list any more. Reload the page." });
  if (finding.work?.issue_url) return res.status(200).json({ created: false, issueKey: finding.work.issue_key, issueUrl: finding.work.issue_url });
  if (isConfirmedFixed(finding)) return res.status(409).json({ error: "A retest has confirmed this is fixed, so it needs no ticket." });

  let integration: Awaited<ReturnType<typeof findTicketIntegration>>;
  try {
    integration = await findTicketIntegration(supabaseAdmin, me);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not read your ticket tracker connection. Try again." });
  }
  const client = integration && buildProviderClient(integration);
  if (!client) return res.status(409).json({ error: "Connect a ticket tracker under Integrations first." });

  const outcome = await client.createIssue({
    title: `[${finding.severity.toUpperCase()}] ${finding.title}`,
    body: [`Found on ${finding.host} in penetration test ${finding.reference}.`, finding.business_impact, finding.remediation && `How to fix it:\n${finding.remediation}`].filter(Boolean).join("\n\n"),
    reportUrl: `${SITE_URL}/dashboard/engagements/${finding.engagementId}`,
  });
  if (!outcome.ok) return res.status(502).json({ error: outcome.error });

  const saved = await saveTestWork(supabaseAdmin, { owner: me, engagementId: finding.engagementId, host: finding.host, checkId: finding.check_id, by: me, change: { issue_key: outcome.issueKey, issue_url: outcome.url } });
  if (!saved.ok) return respondInternalError(res, ROUTE, saved.error, { publicMessage: `The ticket was created, but we couldn't link it here: ${outcome.url}` });
  await logAuditEvent(supabaseAdmin, { actorId: me, ownerId: me, action: "engagement_finding.ticket_created", resourceType: "engagement", resourceId: finding.engagementId, metadata: { finding: body.id, issue_key: outcome.issueKey, provider: client.provider } });
  return res.status(201).json({ created: true, issueKey: outcome.issueKey, issueUrl: outcome.url });
}
