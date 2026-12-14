// The findings board (docs/FINDING-WORKFLOW.md): the account's findings in
// columns by status (findingStatus.ts's BOARD_COLUMNS). Open findings come
// from the Findings Explorer's own rows (findingsView.ts), so the two can't
// disagree; the last column is what scans resolved in the last
// RESOLVED_WINDOW_DAYS. Pure apart from loadResolvedCards.
import type { SupabaseClient } from "@supabase/supabase-js";
import { BOARD_COLUMNS, effectiveStatus, type BoardColumnId, type FindingStatus } from "./findingStatus";
import type { TriageDbRow } from "./findingTriage";
import type { WorkStatusRow } from "./findingWork";
import { compareFindings, type FindingRow, type FindingSeverity } from "./findingsView";

export const CARDS_PER_COLUMN = 100;
export const RESOLVED_WINDOW_DAYS = 30;
const DAY_MS = 24 * 60 * 60 * 1000;

export type BoardCard = {
  key: string;
  host: string;
  checkId: string;
  title: string;
  severity: FindingSeverity;
  status: FindingStatus;
  statusSince: string | null;
  stillDetected: boolean;
  /** For a resolved card: the status it had when the scan resolved it. */
  previous: FindingStatus | null;
  /** A triage decision's reason and expiry, for cards in "Closed without a fix". */
  reason: string | null;
  expiresAt: string | null;
  firstSeenAt: string;
  assigneeEmail: string | null;
  knownExploited: boolean;
  scanId: string | null;
  commentCount: number;
};

export type BoardColumnView = { id: BoardColumnId; label: string; total: number; cards: BoardCard[] };

const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export function cardFromRow(row: FindingRow, commentCount: number): BoardCard {
  return {
    key: row.key,
    host: row.host,
    checkId: row.checkId,
    title: row.title,
    severity: row.severity,
    status: row.status ?? "open",
    statusSince: row.statusSince ?? null,
    stillDetected: row.stillDetected === true,
    previous: null,
    reason: row.triage?.reason ?? null,
    expiresAt: row.triage?.expiresAt ?? null,
    firstSeenAt: row.firstSeenAt,
    assigneeEmail: row.assignee ? row.assignee.email ?? "a team member" : null,
    knownExploited: row.knownExploited,
    scanId: row.scanId,
    commentCount,
  };
}

/** Columns in BOARD_COLUMNS order. Open-finding cards keep the Explorer's
 *  order (most severe first); resolved cards are newest first, as given. */
export function buildBoard(rows: FindingRow[], resolved: BoardCard[], commentCounts: ReadonlyMap<string, number>): BoardColumnView[] {
  const byColumn = new Map<BoardColumnId, BoardCard[]>(BOARD_COLUMNS.map((c) => [c.id, []]));
  for (const row of [...rows].sort(compareFindings)) {
    const card = cardFromRow(row, commentCounts.get(row.key) ?? 0);
    const column = BOARD_COLUMNS.find((c) => c.statuses.includes(card.status))?.id ?? "open";
    byColumn.get(column)!.push(card);
  }
  byColumn.set("resolved", resolved);
  return BOARD_COLUMNS.map((c) => {
    const cards = byColumn.get(c.id) ?? [];
    return { id: c.id, label: c.label, total: cards.length, cards: cards.slice(0, CARDS_PER_COLUMN) };
  });
}

type ResolvedLifecycleRow = { target_host: string; check_id: string; severity: string; title: string; first_seen_at: string; last_seen_at: string | null; resolved_at: string; last_scan_id: string | null };

/** Resolved-column cards from lifecycle rows plus the triage/work rows they kept. */
export function resolvedCards(
  lifecycle: ResolvedLifecycleRow[],
  triage: TriageDbRow[],
  work: WorkStatusRow[],
  commentCounts: ReadonlyMap<string, number>,
  now: Date
): BoardCard[] {
  const key = (host: string, checkId: string) => `${host.toLowerCase()} ${checkId}`;
  const triageBy = new Map(triage.map((t) => [key(t.target_host, t.check_id), t]));
  const workBy = new Map(work.map((w) => [key(w.target_host, w.check_id), w]));
  return lifecycle
    .map((row) => {
      const k = key(row.target_host, row.check_id);
      const status = effectiveStatus({ lifecycle: row, triage: triageBy.get(k) ?? null, work: workBy.get(k) ?? null }, now);
      const severity = (row.severity in SEVERITY_RANK ? row.severity : "info") as FindingSeverity;
      return {
        key: k,
        host: row.target_host.toLowerCase(),
        checkId: row.check_id,
        title: row.title,
        severity,
        status: status.status,
        statusSince: status.since,
        stillDetected: false,
        previous: status.previous,
        reason: null,
        expiresAt: null,
        firstSeenAt: row.first_seen_at,
        assigneeEmail: null,
        knownExploited: false,
        scanId: row.last_scan_id,
        commentCount: commentCounts.get(k) ?? 0,
      } satisfies BoardCard;
    })
    .sort((a, b) => (b.statusSince ?? "").localeCompare(a.statusSince ?? ""));
}

/** Lifecycle rows a scan resolved in the window, newest first (at most one column's worth plus one, to know there are more). */
export async function loadResolvedLifecycle(
  supabaseAdmin: SupabaseClient,
  ownerId: string,
  now: Date
): Promise<{ rows: ResolvedLifecycleRow[]; error: string | null }> {
  const since = new Date(now.getTime() - RESOLVED_WINDOW_DAYS * DAY_MS).toISOString();
  const { data, error } = await supabaseAdmin
    .from("finding_lifecycle")
    .select("target_host, check_id, severity, title, first_seen_at, last_seen_at, resolved_at, last_scan_id")
    .eq("owner", ownerId)
    .gte("resolved_at", since)
    .order("resolved_at", { ascending: false })
    .limit(CARDS_PER_COLUMN * 5);
  if (error) return { rows: [], error: error.message };
  return { rows: (data ?? []) as ResolvedLifecycleRow[], error: null };
}
