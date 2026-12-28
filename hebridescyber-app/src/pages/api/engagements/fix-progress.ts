// GET /api/engagements/fix-progress — how fixing is going across the caller's own
// penetration tests (src/lib/engagementFixProgress.ts).
//   ?format=csv  the findings as a spreadsheet, without evidence
// Session only, like everything about an engagement.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { loadProgressRows, progressCsv, summariseProgress } from "@/lib/engagementFixProgress";

const ROUTE = "engagements/fix-progress";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "Engagements can only be viewed from a logged-in session, not with an API key." });
  const rows = await loadProgressRows(supabaseAdmin, caller.ownerId);
  if (!rows.ok) return respondInternalError(res, ROUTE, rows.error, { publicMessage: "Could not work out how fixing is going. Try again in a minute." });
  res.setHeader("Cache-Control", "private, no-store");
  if (req.query.format !== "csv") return res.status(200).json(summariseProgress(rows.data));
  await logAuditEvent(supabaseAdmin, { actorId: caller.ownerId, ownerId: caller.ownerId, action: "engagement_finding.exported", resourceType: "engagement", metadata: { findings: rows.data.length } });
  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="test-findings-${new Date().toISOString().slice(0, 10)}.csv"`);
  return res.status(200).send(progressCsv(rows.data));
}
