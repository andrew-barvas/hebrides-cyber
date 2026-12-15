// POST /api/threats/exposures/[id]/risk — accept a risk for a while, with two
// people (docs/THREAT-WATCH.md §6.3, src/lib/threatWatch/riskAcceptance.ts).
//   { action: "request", reason, until }  owner, team admin or developer
//   { action: "approve", confirmation? }  owner or team admin, not whoever asked;
//       a sole user approves their own by typing the confirmation
//   { action: "reject", note? }           owner or team admin
//   → { status }
// Session only: an API key can't accept a risk (§7.2). 409 for a move the
// state machine refuses. An accepted risk never counts as fixed.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { loadAssignees } from "@/lib/findingAssignments";
import { respondFailure, threatBoardOpen, threatExposureAccess } from "@/lib/threatWatch/http";
import { decideRiskAcceptance, requestRiskAcceptance, riskActionSchema } from "@/lib/threatWatch/riskAcceptance";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/exposures/[id]/risk";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["POST"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatExposureAccess(req, res, ROUTE, caller, "act");
  if (!access) return;
  const body = parseBody(riskActionSchema, req.body, res);
  if (!body) return;

  const common = { ownerId: access.ownerId, actorId: access.callerId, exposureId: access.exposure.id };
  if (body.action === "request") {
    const result = await requestRiskAcceptance(supabaseAdmin, { ...common, reason: body.reason, until: body.until });
    return result.ok ? res.status(200).json({ status: result.status }) : respondFailure(res, ROUTE, result);
  }

  // Self-approval needs certainty that nobody else is on the account: a team
  // we couldn't read is an error, never "no team".
  const people = await loadAssignees(supabaseAdmin, access.ownerId);
  if (!people.ok) return respondFailure(res, ROUTE, { status: 500, error: "could not read the team" });
  const result = await decideRiskAcceptance(supabaseAdmin, {
    ...common,
    role: access.role,
    approve: body.action === "approve",
    soleUser: people.assignees.length === 1,
    ...(body.action === "approve" ? { confirmation: body.confirmation } : { note: body.note }),
  });
  return result.ok ? res.status(200).json({ status: result.status }) : respondFailure(res, ROUTE, result);
}
