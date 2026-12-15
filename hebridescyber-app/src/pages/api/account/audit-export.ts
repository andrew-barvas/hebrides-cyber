// GET /api/account/audit-export?prefix=threat&format=csv|json&from=&to=&account=
// (docs/THREAT-WATCH.md §9). The account's own audit events, read by
// audit_logs.owner, so another account's rows can never appear. Session
// only; the account owner, or an admin of its team with ?account=<owner id>.
// At most 90 days per request (default the last 30), rate limited.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { AUDIT_EXPORT_PREFIXES, loadAuditExport, readWindow, toCsv, type AuditExportPrefix } from "@/lib/auditExport";
import { checkRateLimit } from "@/lib/rateLimit";

const ROUTE = "account/audit-export";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The account owner, or an admin of the account's team. */
async function mayExport(callerId: string, ownerId: string): Promise<boolean | null> {
  if (callerId === ownerId) return true;
  const { data: team, error } = await supabaseAdmin.from("teams").select("id").eq("owner_id", ownerId).maybeSingle();
  if (error) return null;
  if (!team) return false;
  const { data: member, error: memberError } = await supabaseAdmin
    .from("team_members")
    .select("role")
    .eq("team_id", (team as { id: string }).id)
    .eq("user_id", callerId)
    .maybeSingle();
  if (memberError) return null;
  return (member as { role?: string } | null)?.role === "admin";
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "The audit export is only available from a logged-in session." });

  const prefix = (typeof req.query.prefix === "string" ? req.query.prefix : "threat") as AuditExportPrefix;
  if (!(AUDIT_EXPORT_PREFIXES as readonly string[]).includes(prefix)) {
    return res.status(400).json({ error: `prefix must be one of ${AUDIT_EXPORT_PREFIXES.join(", ")}` });
  }
  const format = typeof req.query.format === "string" ? req.query.format : "csv";
  if (format !== "csv" && format !== "json") return res.status(400).json({ error: "format must be csv or json" });
  const account = typeof req.query.account === "string" && req.query.account ? req.query.account : caller.ownerId;
  if (!UUID_RE.test(account)) return res.status(400).json({ error: "account must be an account id" });
  const window = readWindow(req.query.from, req.query.to, new Date());
  if ("error" in window) return res.status(400).json({ error: window.error });

  const allowed = await mayExport(caller.ownerId, account);
  if (allowed === null) return respondInternalError(res, ROUTE, { message: "team lookup failed" });
  // Not the owner or a team admin: the same answer as an account that doesn't exist.
  if (!allowed) return res.status(404).json({ error: "Account not found" });

  const limit = await checkRateLimit(caller.ownerId, "audit-export", { max: 20, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many exports. Try again later." });
  }

  const result = await loadAuditExport(supabaseAdmin, account, prefix, window);
  if (!result.ok) return respondInternalError(res, ROUTE, { message: result.error });

  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: account,
    action: "audit_log.exported",
    resourceType: "audit_log",
    metadata: { prefix, format, from: window.from, to: window.to, rows: result.rows.length, truncated: result.truncated },
  });

  res.setHeader("Cache-Control", "private, no-store");
  if (result.truncated) res.setHeader("X-Truncated", "true");
  const name = `audit-${prefix}-${window.from.slice(0, 10)}-to-${window.to.slice(0, 10)}`;
  if (format === "json") {
    res.setHeader("Content-Disposition", `attachment; filename="${name}.json"`);
    return res.status(200).json({ account, prefix, from: window.from, to: window.to, truncated: result.truncated, events: result.rows });
  }
  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="${name}.csv"`);
  return res.status(200).send(toCsv(result.rows));
}
