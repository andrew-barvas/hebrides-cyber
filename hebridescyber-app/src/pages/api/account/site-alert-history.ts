// GET /api/account/site-alert-history: the alerts we've sent this account about
// its own sites in the last 90 days, and any that didn't get through
// (src/lib/siteAlertHistory.ts).
//   → { days, entries }
// The account's own, from a session, on any plan: someone who has stopped
// paying can still see what they were told. A failed read is a 500, never an
// empty history.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { SITE_ALERT_HISTORY_DAYS, loadSiteAlertHistory } from "@/lib/siteAlertHistory";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "The alert history can only be read from a logged-in session." });

  const history = await loadSiteAlertHistory(supabaseAdmin, caller.ownerId, new Date());
  if (!history.ok) return respondInternalError(res, "account/site-alert-history", { message: history.error }, { publicMessage: "Could not load the alert history" });
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ days: SITE_ALERT_HISTORY_DAYS, entries: history.entries });
}
