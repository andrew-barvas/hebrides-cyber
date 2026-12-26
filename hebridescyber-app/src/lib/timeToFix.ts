// How long fixes take: the median number of days from when a finding was first
// seen to the scan that looked again and no longer found it. Nobody can mark
// that by hand (findingLifecycle.ts), so a claimed fix never counts here. Pure.
import { median } from "./slaMonitoring";

export const TIME_TO_FIX_DAYS = 90;
const DAY_MS = 24 * 60 * 60 * 1000;
const SEVERITIES = ["critical", "high", "medium", "low"] as const;
type Severity = (typeof SEVERITIES)[number];

export type FixedRow = { target_host: string; check_id: string; severity: string; first_seen_at: string; resolved_at: string | null };
/** medianDays is null, never 0, when there were no cases. */
export type FixTime = { cases: number; medianDays: number | null };
export type TimeToFix = FixTime & { bySeverity: Record<Severity, FixTime> };

export function timeToFix<R extends FixedRow>(rows: readonly R[], ignore: (row: R) => boolean): TimeToFix {
  const days: Record<Severity, number[]> = { critical: [], high: [], medium: [], low: [] };
  for (const row of rows) {
    const bucket = days[row.severity as Severity];
    if (!bucket || !row.resolved_at || ignore(row)) continue;
    const taken = (Date.parse(row.resolved_at) - Date.parse(row.first_seen_at)) / DAY_MS;
    if (taken >= 0) bucket.push(taken);
  }
  const summary = (d: number[]): FixTime => ({ cases: d.length, medianDays: median(d) });
  return {
    ...summary(SEVERITIES.flatMap((s) => days[s])),
    bySeverity: { critical: summary(days.critical), high: summary(days.high), medium: summary(days.medium), low: summary(days.low) },
  };
}
