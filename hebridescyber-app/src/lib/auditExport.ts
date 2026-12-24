// An account's own audit events as CSV or JSON (docs/THREAT-WATCH.md §9),
// for GET /api/account/audit-export. Reads audit_logs.owner (migration 094),
// so it returns exactly the rows recorded for that account and no other.
// Events recorded before migration 094 have no owner and aren't included.
import type { SupabaseClient } from "@supabase/supabase-js";
import { PAGE_ROWS } from "./pagedRead";

/** The prefixes an account can export. "threat" covers threat., threat_exposure., threat_alert., threat_risk. and the rest. */
export const AUDIT_EXPORT_PREFIXES = ["threat", "webhook", "api_key"] as const;
export type AuditExportPrefix = (typeof AUDIT_EXPORT_PREFIXES)[number];
export const AUDIT_EXPORT_MAX_DAYS = 90;
export const AUDIT_EXPORT_MAX_ROWS = 5000;

export type AuditExportRow = {
  created_at: string;
  action: string;
  actor: string | null;
  actor_email: string | null;
  resource_type: string | null;
  resource_id: string | null;
  metadata: Record<string, unknown> | null;
};

const COLUMNS = ["created_at", "action", "actor", "actor_email", "resource_type", "resource_id", "metadata"] as const;

/** One CSV cell: quoted, and a leading = + - @ (or tab/CR) neutralised so a spreadsheet never runs it as a formula. */
export function csvCell(value: unknown): string {
  let s = value === null || value === undefined ? "" : typeof value === "string" ? value : JSON.stringify(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

export function toCsv(rows: AuditExportRow[]): string {
  const lines = [COLUMNS.join(",")];
  for (const r of rows) lines.push(COLUMNS.map((c) => csvCell(r[c])).join(","));
  return `${lines.join("\r\n")}\r\n`;
}

export type ExportWindow = { from: string; to: string };

/** The window asked for, or an error. Default: the last 30 days; at most 90 days per request. */
export function readWindow(fromRaw: unknown, toRaw: unknown, now: Date): ExportWindow | { error: string } {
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

export async function loadAuditExport(
  supabase: SupabaseClient,
  ownerId: string,
  prefix: AuditExportPrefix,
  window: ExportWindow
): Promise<{ ok: true; rows: AuditExportRow[]; truncated: boolean } | { ok: false; error: string }> {
  // Supabase sends at most 1,000 rows at a time, whatever is asked for. A range
  // is safe here: audit_logs only grows, and the window's end is fixed.
  const rows: AuditExportRow[] = [];
  while (rows.length <= AUDIT_EXPORT_MAX_ROWS) {
    const { data, error } = await supabase
      .from("audit_logs")
      .select("created_at, action, actor, actor_email, resource_type, resource_id, metadata")
      .eq("owner", ownerId)
      .like("action", `${prefix}%`)
      .gte("created_at", window.from)
      .lte("created_at", window.to)
      .order("created_at", { ascending: false })
      .order("id", { ascending: true })
      .range(rows.length, rows.length + PAGE_ROWS - 1);
    if (error) return { ok: false, error: error.message };
    const page = (data ?? []) as AuditExportRow[];
    if (page.length === 0) break;
    rows.push(...page);
  }
  return { ok: true, rows: rows.slice(0, AUDIT_EXPORT_MAX_ROWS), truncated: rows.length > AUDIT_EXPORT_MAX_ROWS };
}
