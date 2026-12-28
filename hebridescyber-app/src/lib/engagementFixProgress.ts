// How fixing is going across every penetration test on the account, and the
// findings as a spreadsheet. It reads what the work list reads, so the two agree.
// "Fixed" is only what a retest showed. Information-only findings are in the
// spreadsheet and not in the counts: there is nothing to fix.
import type { SupabaseClient } from "@supabase/supabase-js";
import { csvCell } from "./csv";
import type { Loaded } from "./engagementProgress";
import { FIX_STATE_LABELS, type FixState } from "./fixState";
import type { FindingSeverity } from "./findingsView";
import { readAllRows } from "./pagedRead";
import { currentTestState, loadTestFindings, type TestFinding } from "./workList";

const DAY_MS = 86_400_000;
type Counted = "critical" | "high" | "medium" | "low";
type Tally = { open: number; fixed: number; accepted: number };
export type FixProgress = Tally & {
  tests: number;
  total: number;
  overdue: number;
  bySeverity: Record<Counted, Tally>;
  /** From when we confirmed it to the retest that showed it fixed. Null with none to go on. */
  medianDaysToFix: number | null;
  /** How many findings that is based on. */
  timedFrom: number;
};
export type ProgressRow = { f: TestFinding; state: FixState; dueOn: string | null; confirmedAt: string | null };

const key = (engagementId: string, host: string, checkId: string) => `${engagementId} ${host} ${checkId}`;

export async function loadProgressRows(admin: SupabaseClient, owner: string): Promise<Loaded<ProgressRow[]>> {
  let found: TestFinding[];
  try {
    found = await loadTestFindings(admin, owner);
  } catch (err) {
    return { ok: false, error: { message: (err as Error).message } };
  }
  if (found.length === 0) return { ok: true, data: [] };
  // The report's copy of a finding has no confirmation date, so it comes from the finding itself.
  const dates = await readAllRows<{ id: string; engagement_id: string; host: string; check_id: string; confirmed_at: string | null }>(() => admin.from("engagement_findings").select("id, engagement_id, host, check_id, confirmed_at").eq("owner", owner).eq("status", "confirmed"));
  if (!dates.ok) return { ok: false, error: dates.error };
  const confirmed = new Map(dates.rows.map((d) => [key(d.engagement_id, d.host, d.check_id), d.confirmed_at]));
  return { ok: true, data: found.map((f) => ({ f, ...currentTestState(f, Boolean(f.work?.assignee)), confirmedAt: confirmed.get(key(f.engagementId, f.host, f.check_id)) ?? null })) };
}

export function summariseProgress(rows: readonly ProgressRow[], now = new Date()): FixProgress {
  const none = (): Tally => ({ open: 0, fixed: 0, accepted: 0 });
  const out: FixProgress = { ...none(), tests: new Set(rows.map((r) => r.f.engagementId)).size, total: 0, overdue: 0, bySeverity: { critical: none(), high: none(), medium: none(), low: none() }, medianDaysToFix: null, timedFrom: 0 };
  const today = now.toISOString().slice(0, 10);
  const days: number[] = [];
  for (const { f, state, dueOn, confirmedAt } of rows) {
    if (f.severity === "info") continue;
    const as = state === "confirmed_fixed" ? "fixed" : state === "risk_accepted" ? "accepted" : "open";
    out.total++;
    out[as]++;
    out.bySeverity[f.severity][as]++;
    if (as === "open" && dueOn && dueOn < today) out.overdue++;
    if (as === "fixed" && confirmedAt && f.retestedAt) days.push(Math.max(0, (Date.parse(f.retestedAt) - Date.parse(confirmedAt)) / DAY_MS));
  }
  days.sort((a, b) => a - b);
  const middle = days.length >> 1;
  if (days.length > 0) out.medianDaysToFix = Math.round(days.length % 2 ? days[middle] : (days[middle - 1] + days[middle]) / 2);
  out.timedFrom = days.length;
  return out;
}

const HEADER = ["engagement", "system", "severity", "finding", "state", "confirmed", "fix_by", "risk_accepted_until", "last_retest", "impact", "how_to_fix"];
const label = (f: TestFinding, state: FixState): string => (f.severity === ("info" satisfies FindingSeverity) && state !== "confirmed_fixed" && state !== "risk_accepted" ? "Information only" : FIX_STATE_LABELS[state]);

/** Never the evidence: a spreadsheet gets passed around. */
export function progressCsv(rows: readonly ProgressRow[]): string {
  const lines = rows.map(({ f, state, dueOn, confirmedAt }) => [
    f.reference,
    f.host,
    f.severity,
    f.title,
    label(f, state),
    confirmedAt?.slice(0, 10) ?? "",
    dueOn ?? "",
    state === "risk_accepted" ? (f.accepted?.reviewOn ?? "") : "",
    f.retestedAt?.slice(0, 10) ?? "",
    f.business_impact,
    f.remediation,
  ]);
  // The byte-order mark is what makes Excel read accented letters and pound signs correctly.
  return "\ufeff" + [HEADER, ...lines].map((r) => r.map(csvCell).join(",")).join("\r\n") + "\r\n";
}
