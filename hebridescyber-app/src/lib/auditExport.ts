// An account's own audit events as CSV or JSON, for GET /api/account/audit-export.
// activityLog.ts reads them; this is the file's shape and the dates it covers.
import type { ActivityRow, ActivityWindow } from "./activityLog";

/** The prefixes an account can export. "threat" covers threat., threat_exposure., threat_alert., threat_risk. and the rest. */
export const AUDIT_EXPORT_PREFIXES = ["threat", "webhook", "api_key"] as const;
export type AuditExportPrefix = (typeof AUDIT_EXPORT_PREFIXES)[number];
/** As long as an entry is kept (auditRetention.ts), and a leap day. */
export const AUDIT_EXPORT_MAX_DAYS = 366;
export const AUDIT_EXPORT_MAX_ROWS = 5000;

// The first seven are what the file has always had; new ones go at the end.
const COLUMNS = ["created_at", "action", "actor", "actor_email", "resource_type", "resource_id", "metadata", "area", "what", "who"] as const;

/** One CSV cell: quoted, and a leading = + - @ (or tab/CR) neutralised so a spreadsheet never runs it as a formula. */
export function csvCell(value: unknown): string {
  let s = value === null || value === undefined ? "" : typeof value === "string" ? value : JSON.stringify(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

export function toCsv(rows: ActivityRow[]): string {
  const lines = [COLUMNS.join(",")];
  for (const r of rows) lines.push(COLUMNS.map((c) => csvCell(r[c])).join(","));
  return `${lines.join("\r\n")}\r\n`;
}

/** The window asked for, or an error. Default: the last 30 days; at most 90 days per request. */
export function readWindow(fromRaw: unknown, toRaw: unknown, now: Date): ActivityWindow | { error: string } {
  const parse = (v: unknown): Date | null | undefined => {
    if (v === undefined || v === "") return undefined;
    if (typeof v !== "string") return null;
    const d = new Date(v);
    return Number.isNaN(d.getTime()) ? null : d;
  };
  const to = parse(toRaw);
  const from = parse(fromRaw);
  if (to === null || from === null) return { error: "from and to must be ISO dates." };
  const end = to ?? now;
  const start = from ?? new Date(end.getTime() - 30 * 24 * 60 * 60 * 1000);
  if (start > end) return { error: "from must be before to." };
  if (end.getTime() - start.getTime() > AUDIT_EXPORT_MAX_DAYS * 24 * 60 * 60 * 1000) return { error: `Export at most ${AUDIT_EXPORT_MAX_DAYS} days per request.` };
  return { from: start.toISOString(), to: end.toISOString() };
}
