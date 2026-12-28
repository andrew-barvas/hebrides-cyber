// GET /api/threats/alert-history — what Threat Watch has told this account in the
// last 90 days, and what it couldn't deliver (src/lib/threatWatch/alertHistory.ts).
//   → { days, entries }
// The account owner, from a session, on every paid plan: the same as
// /api/threats/alert-routes. A failed read is a 500, never an empty history.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { planGate } from "@/lib/planAccess";
import { ALERT_HISTORY_DAYS, loadAlertHistory } from "@/lib/threatWatch/alertHistory";
import { threatWatchEnabled } from "@/lib/threatWatch/config";

const ROUTE = "threats/alert-history";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatWatchEnabled()) return res.status(404).json({ error: "Not found" });
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "The alert history can only be read from a logged-in session." });
  const gate = await planGate(supabaseAdmin, caller.ownerId, "basic");
  if (gate === "error") return respondInternalError(res, ROUTE, { message: "plan lookup failed" }, { publicMessage: "Could not check your plan. Try again." });
  if (gate === "denied") return res.status(403).json({ error: "Threat Watch alerts are on every paid plan.", code: "plan_required" });

  const history = await loadAlertHistory(supabaseAdmin, caller.ownerId, new Date());
  if (!history.ok) return respondInternalError(res, ROUTE, { message: history.error }, { publicMessage: "Could not load the alert history" });
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ days: ALERT_HISTORY_DAYS, entries: history.entries });
}
