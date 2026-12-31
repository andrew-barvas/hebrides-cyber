// GET /api/v1/activity?from=&area=&limit=&cursor=: the account's activity log
// for its own tools to collect, oldest first (activityLog.ts). It gives the
// same events, in the same words, as the activity page. Every plan, as the page
// is. Needs activity:read, which no key has until someone chooses it: the log
// names people. A key reads its own account only.
import type { NextApiRequest, NextApiResponse } from "next";
import { requireApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { ACTIVITY_API_MAX, ACTIVITY_SETTLE_SECONDS, loadActivitySince, readCursor } from "@/lib/activityLog";
import { logAuditEvent } from "@/lib/audit";
import { isActivityArea } from "@/lib/auditCatalogue";
import { readWindow } from "@/lib/auditExport";
import { checkRateLimit } from "@/lib/rateLimit";

const ROUTE = "v1/activity";
const HOUR = 60 * 60;

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await requireApiScope(req, res, "activity:read");
  if (!caller) return;
  const { ownerId } = caller;

  const { from, area, cursor, limit: limitRaw } = req.query;
  if (area !== undefined && (typeof area !== "string" || !isActivityArea(area))) return res.status(400).json({ error: "area isn't one we know" });
  const limit = limitRaw === undefined ? 100 : typeof limitRaw === "string" && /^\d{1,4}$/.test(limitRaw) ? Number(limitRaw) : 0;
  if (limit < 1 || limit > ACTIVITY_API_MAX) return res.status(400).json({ error: `limit must be a whole number from 1 to ${ACTIVITY_API_MAX}` });
  const after = typeof cursor === "string" ? readCursor(cursor) : null;
  if (cursor !== undefined && !after) return res.status(400).json({ error: "cursor isn't one we gave you" });
  if (cursor !== undefined && from !== undefined) return res.status(400).json({ error: "Send from or cursor, not both. The cursor already says where to carry on." });
  const window = readWindow(from, undefined, new Date());
  if ("error" in window) return res.status(400).json({ error: from === undefined ? window.error : "from must be an ISO date in the past, at most 366 days ago." });

  const allowed = await checkRateLimit(ownerId, "api-activity", { max: 120, windowSeconds: HOUR });
  if (!allowed.allowed) {
    res.setHeader("Retry-After", String(allowed.retryAfterSeconds));
    return res.status(429).json({ error: "Rate limit exceeded", retry_after_seconds: allowed.retryAfterSeconds });
  }

  const until = new Date(Date.now() - ACTIVITY_SETTLE_SECONDS * 1000).toISOString();
  const result = await loadActivitySince(supabaseAdmin, ownerId, { from: window.from, until, limit, area, after });
  if (!result.ok) return respondInternalError(res, ROUTE, { message: result.error });

  // The start of a collection, as a download is noted. Not each visit after it,
  // or the log would fill with its own reading.
  if (!after && (await checkRateLimit(ownerId, "api-activity-noted", { max: 1, windowSeconds: HOUR })).allowed) {
    await logAuditEvent(supabaseAdmin, {
      actorId: ownerId,
      ownerId,
      action: "audit_log.exported",
      resourceType: "audit_log",
      metadata: { ...(area ? { area } : {}), format: "api", from: window.from, to: until, rows: result.rows.length, truncated: result.more },
    });
  }

  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ events: result.rows, next_cursor: result.last ?? (after ? cursor : null), has_more: result.more });
}
