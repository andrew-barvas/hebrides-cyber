// Threat Watch trends by month (docs/THREAT-WATCH.md §3.8, E-80 phase 7b):
// the share of confirmed fixes made within their deadline, the median time
// to fix, and how many exposures were open and Exposed at each month's end.
// Worked out from each exposure's history (threat_exposure_events), so they
// show what happened, not what the rows say now. Pure, and safe in the
// browser; loadTrendEvents() is the read.
//
//   - A fix is a "verified" event: a check confirmed it. Nothing else counts.
//   - Opened: an "opened" or "reopened" event, so one that comes back counts
//     again. Settled another way: no longer seen, or an approved "not
//     affected" statement. An accepted risk is neither: it is still open.
//   - Within the deadline: no "deadline_missed" between the episode opening
//     and its fix.
//   - Time to fix: from the episode opening ("opened" or "reopened") to the fix.
//   - Open and Exposed at a month's end: the status then was one with work to
//     do (not fixed, gone or not affected) and the verdict then was Exposed.
import type { SupabaseClient } from "@supabase/supabase-js";
import { DAY_MS } from "./timeline";
import { SETTLED_STATUSES, type ExposureStatus } from "./transitions";

export type TrendEvent = { exposure_id: string; at: string; kind: string; to_value: string | null };
export type TrendMonth = {
  /** "2026-12" */
  month: string;
  /** True for the month we're in: its figures are so far. */
  partial: boolean;
  opened: number;
  fixed: number;
  /** Settled without a confirmed fix: no longer seen, or not affected. */
  settledOther: number;
  fixedInTime: number;
  /** Null with no fixes that month. */
  percentInTime: number | null;
  medianTimeToFixMs: number | null;
  openExposedAtEnd: number;
};
/** Null when the history couldn't be read: never the same as nothing happening. */
export type Trends = { months: TrendMonth[] } | null;

export const TREND_MONTHS = 6;
const STATUS_KINDS = new Set([
  "opened",
  "reopened",
  "verified",
  "closed",
  "status_changed",
  "risk_requested",
  "risk_accepted",
  "risk_rejected",
  "acceptance_expired",
  "not_affected_requested",
  "not_affected_approved",
  "not_affected_rejected",
]);
const VERDICT_KINDS = new Set(["first_assessed", "verdict_changed"]);

const monthKey = (ms: number) => new Date(ms).toISOString().slice(0, 7);
function monthStarts(now: Date, months: number): number[] {
  const out: number[] = [];
  for (let i = months - 1; i >= 0; i--) out.push(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - i, 1));
  return out;
}
function median(values: number[]): number | null {
  if (values.length === 0) return null;
  const s = [...values].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? s[mid] : Math.round((s[mid - 1] + s[mid]) / 2);
}

export function monthlyTrends(events: readonly TrendEvent[], now: Date, months = TREND_MONTHS): TrendMonth[] {
  const starts = monthStarts(now, months);
  const ends = starts.map((s, i) => (i + 1 < starts.length ? starts[i + 1] : Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1)));
  const rows = starts.map((s) => ({ month: monthKey(s), fixes: [] as Array<{ ms: number | null; inTime: boolean }>, open: 0, opened: 0, settledOther: 0 }));
  const rowAt = (at: number) => rows.find((_, k) => at >= starts[k] && at < ends[k]);
  const byExposure = new Map<string, TrendEvent[]>();
  for (const e of events) byExposure.set(e.exposure_id, [...(byExposure.get(e.exposure_id) ?? []), e]);

  for (const list of byExposure.values()) {
    const sorted = [...list].filter((e) => !Number.isNaN(Date.parse(e.at))).sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
    let status: string | null = null;
    let verdict: string | null = null;
    let episode: number | null = null;
    let late = false;
    // Where this exposure stood at each month's end, filled in as the history passes it.
    let m = 0;
    const markEnds = (until: number) => {
      // The month we're in "ends" now: whatever the history says last.
      while (m < ends.length && ends[m] <= until) {
        if (status !== null && !SETTLED_STATUSES.has(status as ExposureStatus) && verdict === "exposed") rows[m].open++;
        m++;
      }
    };
    for (const e of sorted) {
      const at = Date.parse(e.at);
      markEnds(at);
      if (e.kind === "opened" || e.kind === "reopened") {
        episode = at;
        late = false;
        const row = rowAt(at);
        if (row) row.opened++;
      }
      if (e.kind === "deadline_missed") late = true;
      if (e.kind === "verified") {
        // A fix whose opening is older than the history kept still counts, without a time.
        rowAt(at)?.fixes.push({ ms: episode === null ? null : at - episode, inTime: !late });
        episode = null;
      }
      if (STATUS_KINDS.has(e.kind) && e.to_value) {
        const settled = (s: string | null) => SETTLED_STATUSES.has(s as ExposureStatus);
        if (e.kind !== "verified" && settled(e.to_value) && !settled(status)) {
          const row = rowAt(at);
          if (row) row.settledOther++;
        }
        status = e.to_value;
      }
      if (VERDICT_KINDS.has(e.kind) && e.to_value) verdict = e.to_value;
    }
    markEnds(Number.POSITIVE_INFINITY);
  }

  return rows.map((r, i) => {
    const inTime = r.fixes.filter((f) => f.inTime).length;
    return {
      month: r.month,
      partial: i === rows.length - 1,
      opened: r.opened,
      fixed: r.fixes.length,
      settledOther: r.settledOther,
      fixedInTime: inTime,
      percentInTime: r.fixes.length ? Math.round((inTime / r.fixes.length) * 100) : null,
      medianTimeToFixMs: median(r.fixes.flatMap((f) => (f.ms === null ? [] : [f.ms]))),
      openExposedAtEnd: r.open,
    };
  });
}

/** "5 opened and 3 were settled: 2 more to deal with." */
export function balanceText(m: Pick<TrendMonth, "opened" | "fixed" | "settledOther">): string {
  const settled = m.fixed + m.settledOther;
  const change = m.opened - settled;
  if (m.opened === 0 && settled === 0) return "None opened and none were settled.";
  return `${m.opened || "None"} opened and ${settled || "none"} ${settled === 1 ? "was" : "were"} settled: ${change === 0 ? "no change" : `${Math.abs(change)} ${change > 0 ? "more" : "fewer"} to deal with`}.`;
}

/** "3.5 days", "5 hours": the time to fix in words. */
export function fixTimeText(ms: number | null): string {
  if (ms === null) return "none confirmed";
  if (ms < DAY_MS) return `${Math.max(1, Math.round(ms / 3_600_000))} hours`;
  const days = Math.round((ms / DAY_MS) * 10) / 10;
  return `${days} ${days === 1 ? "day" : "days"}`;
}

/** The history of some exposures (all of the account's with no ids). Null when it couldn't be read. */
export async function loadTrendEvents(supabase: SupabaseClient, ownerId: string, exposureIds: readonly string[] | null): Promise<TrendEvent[] | null> {
  const out: TrendEvent[] = [];
  const kinds = [...STATUS_KINDS, ...VERDICT_KINDS, "deadline_missed"];
  const read = async (ids: readonly string[] | null) => {
    let lastId = 0;
    for (;;) {
      let q = supabase.from("threat_exposure_events").select("id, exposure_id, at, kind, to_value").eq("owner", ownerId).in("kind", kinds).gt("id", lastId).order("id", { ascending: true }).limit(1000);
      if (ids) q = q.in("exposure_id", [...ids]);
      const { data, error } = await q;
      if (error) return false;
      const batch = (data ?? []) as Array<TrendEvent & { id: number }>;
      for (const e of batch) out.push({ exposure_id: e.exposure_id, at: e.at, kind: e.kind, to_value: e.to_value });
      if (batch.length < 1000) return true;
      lastId = batch[batch.length - 1].id;
    }
  };
  if (exposureIds === null) return (await read(null)) ? out : null;
  for (let i = 0; i < exposureIds.length; i += 200) if (!(await read(exposureIds.slice(i, i + 200)))) return null;
  return out;
}
