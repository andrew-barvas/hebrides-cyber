// GET /api/findings/history?host=<host>&checkId=<id>[&account=<owner id>]
// → { items: [{ at, text, by, reason? }] }, newest first: one finding's history
// (src/lib/findingHistory.ts, docs/FINDING-WORKFLOW.md). Session or API key,
// for the account and anyone on its team, as for comments. Comments are
// mentioned but not quoted: they have their own route.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { resolveFindingAccount } from "@/lib/findingAccess";
import { loadFindingHistory } from "@/lib/findingHistory";
import { normaliseTriageHost } from "@/lib/findingTriage";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });

  const { host: rawHost, checkId: rawCheckId } = req.query;
  const host = normaliseTriageHost(typeof rawHost === "string" ? rawHost : "");
  const checkId = typeof rawCheckId === "string" ? rawCheckId.trim() : "";
  if (!host) return res.status(400).json({ error: "host: is not a valid host name" });
  if (!checkId || checkId.length > 500) return res.status(400).json({ error: "checkId: is required" });
  const account = await resolveFindingAccount(supabaseAdmin, caller, req.query.account, "view");
  if (!account.ok) return res.status(account.status).json({ error: account.error });

  const history = await loadFindingHistory(supabaseAdmin, account.ownerId, host, checkId);
  if (!history.ok) return respondInternalError(res, "findings/history", history.error, { publicMessage: "Could not load the history" });
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ items: history.entries });
}
