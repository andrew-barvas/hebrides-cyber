// GET /api/findings/board — the findings board (docs/FINDING-WORKFLOW.md):
// every open finding on the account in columns by status, plus what scans
// resolved in the last 30 days. Session or API key. Cards are moved with PUT
// /api/findings/status; column logic is in src/lib/findingBoard.ts.
//
//   ?account=<owner id>  — a team owner's board (session only); `canAct` says
//                          whether this caller may move cards there
//   → { available, workAvailable, canAct, truncated, resolvedWindowDays,
//       columns: [{ id, label, total, cards: [...up to 100] }] }
//
// Before migration 043 this answers { available: false, columns: [] }.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { resolveFindingAccount } from "@/lib/findingAccess";
import { RESOLVED_WINDOW_DAYS, buildBoard, loadResolvedLifecycle, resolvedCards } from "@/lib/findingBoard";
import { loadTriageForOwner } from "@/lib/findingTriage";
import { loadCommentCounts, loadWorkStatuses } from "@/lib/findingWork";
import { loadFindingsView } from "@/lib/findingsView";

const ROUTE = "findings/board";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });

  const account = await resolveFindingAccount(supabaseAdmin, caller, req.query.account, "view");
  if (!account.ok) return res.status(account.status).json({ error: account.error });
  const ownerId = account.ownerId;
  const now = new Date();

  const [view, resolved, triage, work, comments] = await Promise.all([
    loadFindingsView(supabaseAdmin, ownerId, now),
    loadResolvedLifecycle(supabaseAdmin, ownerId, now),
    loadTriageForOwner(supabaseAdmin, ownerId),
    loadWorkStatuses(supabaseAdmin, ownerId),
    loadCommentCounts(supabaseAdmin, ownerId),
  ]);
  if (!view.ok) return respondInternalError(res, ROUTE, { message: view.error });
  if (!view.data.available) {
    return res.status(200).json({ available: false, workAvailable: false, canAct: false, truncated: false, resolvedWindowDays: RESOLVED_WINDOW_DAYS, columns: [] });
  }
  // The resolved column is a bonus: if it can't be read, it is empty rather
  // than failing the board. Its "previous status" needs triage and work rows.
  if (resolved.error) console.error(`[${ROUTE}] resolved findings failed:`, resolved.error);
  const resolvedColumn = resolved.error ? [] : resolvedCards(resolved.rows, triage.error ? [] : triage.rows, work.error ? [] : work.rows, comments, now);

  return res.status(200).json({
    available: true,
    workAvailable: view.data.workAvailable === true,
    canAct: account.canAct,
    truncated: view.data.truncated,
    resolvedWindowDays: RESOLVED_WINDOW_DAYS,
    columns: buildBoard(view.data.rows, resolvedColumn, comments),
  });
}
