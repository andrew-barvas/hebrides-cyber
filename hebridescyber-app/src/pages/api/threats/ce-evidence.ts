// GET /api/threats/ce-evidence → { evidence: ThreatFixEvidence | null }
// The caller's own Threat Watch fixes over the last year, counted for the
// Cyber Essentials page's "Security update management" control
// (src/lib/threatWatch/fixEvidence.ts). Null: nothing affected them.
// Session only, Pro and up. A record that can't be read is an error, so the
// page can say so rather than look clean.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { summariseThreatFixes } from "@/lib/threatWatch/fixEvidence";
import { loadFixReport } from "@/lib/threatWatch/fixReport";
import { threatBoardGate, threatBoardOpen, threatExposuresGate } from "@/lib/threatWatch/http";

const ROUTE = "threats/ce-evidence";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res)) return;
  const caller = await authenticateApiRequest(req);
  if (!(await threatBoardGate(res, ROUTE, caller))) return;
  if (!(await threatExposuresGate(res, ROUTE, caller!.ownerId))) return;
  const report = await loadFixReport(supabaseAdmin, caller!.ownerId);
  if (report && !report.ok) return respondInternalError(res, ROUTE, { message: "the fix record could not be read" });
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ evidence: report && report.threats.length > 0 ? summariseThreatFixes(report.threats) : null });
}
