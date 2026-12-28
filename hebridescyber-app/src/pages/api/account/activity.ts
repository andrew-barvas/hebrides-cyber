// GET /api/account/activity?area=&from=&to=&cursor=&account=
//   → { events, next_cursor, check }
// The activity page's list, 50 events at a time (activityLog.ts). Who may read
// it is the same as for the download, /api/account/audit-export. Looking isn't
// itself recorded; downloading is.
import type { NextApiRequest, NextApiResponse } from "next";
import { loadActivity, mayReadActivity, readCursor } from "@/lib/activityLog";
import { lastAuditCheck } from "@/lib/auditSeal";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { isActivityArea } from "@/lib/auditCatalogue";
import { readWindow } from "@/lib/auditExport";
import { checkRateLimit } from "@/lib/rateLimit";

const ROUTE = "account/activity";
const PAGE = 50;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "The activity log is only available from a logged-in session." });

  const query = (name: string) => (typeof req.query[name] === "string" && req.query[name] ? (req.query[name] as string) : undefined);
  const area = query("area");
  if (area !== undefined && !isActivityArea(area)) return res.status(400).json({ error: "area isn't one we know" });
  // Named in full: secondAccount.db.test.ts looks for routes that take an account this way.
  const account = typeof req.query.account === "string" && req.query.account ? req.query.account : caller.ownerId;
  if (!UUID_RE.test(account)) return res.status(400).json({ error: "account must be an account id" });
  const cursor = query("cursor");
  const after = cursor ? readCursor(cursor) : null;
  if (cursor && !after) return res.status(400).json({ error: "cursor isn't one we gave you" });
  const window = readWindow(query("from"), query("to"), new Date());
  if ("error" in window) return res.status(400).json({ error: window.error });

  const limit = await checkRateLimit(caller.ownerId, "account-activity", { max: 300, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many requests. Try again later." });
  }

  try {
    // Not a reader: the same answer as an account that doesn't exist.
    if (!(await mayReadActivity(supabaseAdmin, caller.ownerId, account))) return res.status(404).json({ error: "Account not found" });
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error);
  }
  // The check is of the whole log, so it is read once, with the first page.
  const [result, check] = await Promise.all([loadActivity(supabaseAdmin, account, { window, limit: PAGE, area, after }), after ? undefined : lastAuditCheck(supabaseAdmin)]);
  if (!result.ok) return respondInternalError(res, ROUTE, { message: result.error });
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ events: result.rows, next_cursor: result.next, check });
}
