// GET /api/account/audit-export?area=|prefix=&format=csv|json&from=&to=&cursor=&account=
// The account's own activity as a file (activityLog.ts): all of it, one area,
// or one of the older prefixes. Session only; the account owner, or an admin or
// auditor of its team with ?account=<owner id>. At most 5,000 events a request:
// X-Next-Cursor (next_cursor in JSON) is where the next one starts. Rate limited.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { loadActivity, mayReadActivity, readCursor } from "@/lib/activityLog";
import { isActivityArea } from "@/lib/auditCatalogue";
import { AUDIT_EXPORT_MAX_ROWS, AUDIT_EXPORT_PREFIXES, readWindow, toCsv } from "@/lib/auditExport";
import { checkRateLimit } from "@/lib/rateLimit";

const ROUTE = "account/audit-export";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "The audit export is only available from a logged-in session." });

  const prefix = typeof req.query.prefix === "string" ? req.query.prefix : undefined;
  if (prefix !== undefined && !(AUDIT_EXPORT_PREFIXES as readonly string[]).includes(prefix)) {
    return res.status(400).json({ error: `prefix must be one of ${AUDIT_EXPORT_PREFIXES.join(", ")}` });
  }
  const area = typeof req.query.area === "string" && req.query.area ? req.query.area : undefined;
  if (area !== undefined && !isActivityArea(area)) return res.status(400).json({ error: "area isn't one we know" });
  if (area !== undefined && prefix !== undefined) return res.status(400).json({ error: "Send area or prefix, not both" });
  const cursor = typeof req.query.cursor === "string" && req.query.cursor ? req.query.cursor : null;
  const after = cursor ? readCursor(cursor) : null;
  if (cursor && !after) return res.status(400).json({ error: "cursor isn't one we gave you" });
  const format = typeof req.query.format === "string" ? req.query.format : "csv";
  if (format !== "csv" && format !== "json") return res.status(400).json({ error: "format must be csv or json" });
  const account = typeof req.query.account === "string" && req.query.account ? req.query.account : caller.ownerId;
  if (!UUID_RE.test(account)) return res.status(400).json({ error: "account must be an account id" });
  const window = readWindow(req.query.from, req.query.to, new Date());
  if ("error" in window) return res.status(400).json({ error: window.error });

  let allowed: boolean;
  try {
    allowed = await mayReadActivity(supabaseAdmin, caller.ownerId, account);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error);
  }
  // Anyone else: the same answer as an account that doesn't exist.
  if (!allowed) return res.status(404).json({ error: "Account not found" });

  const limit = await checkRateLimit(caller.ownerId, "audit-export", { max: 20, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many exports. Try again later." });
  }

  const result = await loadActivity(supabaseAdmin, account, { window, limit: AUDIT_EXPORT_MAX_ROWS, area, prefix, after });
  if (!result.ok) return respondInternalError(res, ROUTE, { message: result.error });

  const truncated = result.next !== null;
  // Once for each download, not for each part of a long one.
  if (!after) await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: account,
    action: "audit_log.exported",
    resourceType: "audit_log",
    metadata: { ...(prefix ? { prefix } : {}), ...(area ? { area } : {}), format, from: window.from, to: window.to, rows: result.rows.length, truncated },
  });

  res.setHeader("Cache-Control", "private, no-store");
  if (result.next) {
    res.setHeader("X-Truncated", "true");
    res.setHeader("X-Next-Cursor", result.next);
  }
  const name = `${prefix ? `audit-${prefix}` : `activity-${area ?? "all"}`}-${window.from.slice(0, 10)}-to-${window.to.slice(0, 10)}`;
  if (format === "json") {
    res.setHeader("Content-Disposition", `attachment; filename="${name}.json"`);
    return res.status(200).json({ account, prefix: prefix ?? null, area: area ?? null, from: window.from, to: window.to, truncated, next_cursor: result.next, events: result.rows });
  }
  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="${name}.csv"`);
  return res.status(200).send(toCsv(result.rows));
}
