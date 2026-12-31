// POST /api/work/ticket { id } — a ticket for one penetration-test finding in
// the account's own tracker (Jira, Linear, GitHub or ServiceNow).
//   → 201 { created: true, issueKey, issueUrl }
//   → 200 { created: false, ... } it already has one
// The ticket carries the fix and why it matters, not our evidence, which can
// show how to do it. It goes through the same code as the ones we make ourselves
// (src/lib/engagementTickets.ts), so a finding never gets two.
// The account owner only, session only.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { makeTestTicket } from "@/lib/engagementTickets";
import { buildProviderClient, findTicketIntegration } from "@/lib/ticketLinks";
import { parseBody } from "@/lib/validate";
import { workCaller } from "@/lib/workAccess";
import { isConfirmedFixed, loadTestFindings, type TestFinding } from "@/lib/workList";

const ROUTE = "work/ticket";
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

  const made = await makeTestTicket(supabaseAdmin, client, me, finding, { by: me });
  switch (made.outcome) {
    case "made":
      return res.status(201).json({ created: true, issueKey: made.issueKey, issueUrl: made.issueUrl });
    case "has":
      return res.status(200).json({ created: false, issueKey: made.issueKey, issueUrl: made.issueUrl });
    case "busy":
      return res.status(409).json({ error: "This ticket is already being made. Reload the page in a couple of minutes." });
    case "failed":
      return res.status(502).json({ error: made.error });
    case "unsure":
      return res.status(502).json({ error: `Your tracker didn't answer, so it may have made the ticket. Look there before you try again. (${made.error})` });
    case "error":
      return respondInternalError(res, ROUTE, made.error, { publicMessage: made.issueUrl ? `The ticket was created, but we couldn't link it here: ${made.issueUrl}` : "Could not create the ticket." });
  }
}
