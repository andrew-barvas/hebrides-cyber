// The fix timeline and its metrics (docs/THREAT-WATCH.md §3.6), and the
// deadline a fix is tracked against (§4.2). Pure: dates in, dates out.
//
//   Disclosed ── KEV added ── We found it ── We alerted you ── You patched ── We confirmed
//
// The times of "found" and "confirmed" come from the exposure's event log
// (threat_exposure_events), not from columns that a later reopen overwrites:
// an exposure that came back after a confirmed fix starts a new episode at its
// `reopened` event, and only what happened since then counts. One that only
// dropped out of sight for a while was never fixed, so its clock runs on
// (episodeStart()). So the numbers always match the history the customer can
// read.
//
// Measured history only (OT-75): nothing here is a promise about next time.
import type { ExposureStatus } from "./transitions";

export const DAY_MS = 24 * 60 * 60 * 1000;
/** The Cyber Essentials window for critical and high-risk fixes. */
export const CE_WINDOW_DAYS = 14;

export type ThreatDates = { disclosedAt: string | null; kevDateAdded: string | null; publishedAt: string | null };
export type TimelineRow = {
  status: ExposureStatus | null;
  first_seen_at: string;
  first_alerted_at: string | null;
  patched_at: string | null;
  verified_at?: string | null;
};
export type TimelineEvent = { kind: string; at: string; from_value?: string | null; to_value?: string | null };

/** No longer seen, then back within this long: the same problem, still open since it was first found. */
export const GONE_WINDOW_DAYS = 30;
/** The events episodeStart() reads. */
export const EPISODE_KINDS = ["opened", "reopened", "closed"];

/** When the problem we're tracking now was found. Null with no opening in the log. */
export function episodeStart(events: readonly TimelineEvent[]): string | null {
  let start: string | null = null;
  let closedAt: number | null = null;
  for (const e of [...events].sort((a, b) => Date.parse(a.at) - Date.parse(b.at))) {
    if (e.kind === "closed") closedAt = Date.parse(e.at);
    else if (e.kind === "opened") start = e.at;
    else if (e.kind === "reopened") {
      const neverFixed = e.from_value === "no_longer_seen" && (closedAt === null || Date.parse(e.at) - closedAt <= GONE_WINDOW_DAYS * DAY_MS);
      if (start === null || !neverFixed) start = e.at;
    }
  }
  return start;
}

/**
 * Where a fix stands, for reports. `patched` is the customer's word until a
 * check confirms it; `accepted`, `gone` and `not_affected` are never fixed.
 */
export type FixState = "fixed" | "patched" | "open" | "accepted" | "gone" | "not_affected";

/**
 * Fixed within 14 days of us finding it: only a confirmed fix is ever "yes".
 * `not_applicable` is an approved "not affected" statement: there was nothing
 * to fix, so it is in neither the on-time nor the late count.
 */
export type WithinWindow = "yes" | "no" | "pending" | "unconfirmed" | "not_applicable";

export type ExposureTimeline = {
  openedAt: string;
  /** Our first alert for this asset, this time round. */
  alertedAt: string | null;
  /** Our first alert for this asset ever, for the threat's time to alert. */
  firstAlertedAt: string | null;
  patchedAt: string | null;
  verifiedAt: string | null;
  state: FixState;
  within14: WithinWindow;
  /**
   * First alert to confirmed fix. Null until it's confirmed, or if we never
   * alerted. An exposure that came back counts from the day it came back.
   */
  timeToFixMs: number | null;
};

const ms = (iso: string | null | undefined): number | null => {
  const t = iso ? Date.parse(iso) : Number.NaN;
  return Number.isNaN(t) ? null : t;
};

export function fixState(status: ExposureStatus | null): FixState {
  switch (status) {
    case "verified_fixed":
      return "fixed";
    case "no_longer_seen":
      return "gone";
    case "patched_unverified":
      return "patched";
    case "risk_accepted":
      return "accepted";
    case "not_affected":
      return "not_affected";
    default:
      return "open";
  }
}

export function exposureTimeline(row: TimelineRow, events: readonly TimelineEvent[], now: Date): ExposureTimeline {
  const sorted = [...events].sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
  const last = (kinds: string[], from = Number.NEGATIVE_INFINITY) => sorted.filter((e) => kinds.includes(e.kind) && (ms(e.at) ?? 0) >= from).at(-1)?.at ?? null;
  const openedAt = episodeStart(events) ?? row.first_seen_at;
  const opened = ms(openedAt) ?? 0;
  const state = fixState(row.status);
  const verifiedAt = state === "fixed" ? (last(["verified"], opened) ?? row.verified_at ?? null) : null;
  // A date from before this episode belongs to the last one.
  const since = (iso: string | null) => (iso && (ms(iso) ?? 0) >= opened ? iso : null);
  const alertedAt = since(row.first_alerted_at);
  const verified = ms(verifiedAt);
  const start = ms(alertedAt) ?? (row.first_alerted_at ? opened : null);
  return {
    openedAt,
    alertedAt,
    firstAlertedAt: row.first_alerted_at,
    patchedAt: row.patched_at,
    verifiedAt,
    state,
    within14: withinWindow(state, opened, ms(row.patched_at), verified, now.getTime()),
    timeToFixMs: verified !== null && start !== null ? Math.max(0, verified - start) : null,
  };
}

function withinWindow(state: FixState, opened: number, patched: number | null, verified: number | null, now: number): WithinWindow {
  const limit = opened + CE_WINDOW_DAYS * DAY_MS;
  if (state === "fixed") {
    // The date they patched counts once a check has confirmed it. A patch
    // dated before we found the problem can't have fixed it, so then the
    // confirmation is the only date to go by.
    const fixedAt = patched !== null && patched >= opened && verified !== null ? Math.min(patched, verified) : verified;
    return fixedAt === null ? "unconfirmed" : fixedAt <= limit ? "yes" : "no";
  }
  if (state === "gone") return "unconfirmed";
  if (state === "not_affected") return "not_applicable";
  if (state === "patched") return patched !== null && patched > limit ? "no" : "unconfirmed";
  // Open, or the risk accepted: an accepted risk isn't a fix, so the clock runs on.
  return now > limit ? "no" : "pending";
}

/**
 * Time to alert: from the KEV listing (or our publishing it, for a threat not
 * on KEV yet) to our first alert. Null when we haven't alerted or don't know
 * the start; zero when we alerted first.
 */
export function timeToAlertMs(dates: ThreatDates, firstAlertedAt: string | null): number | null {
  const start = ms(dates.kevDateAdded ?? dates.publishedAt);
  const alerted = ms(firstAlertedAt);
  return start === null || alerted === null ? null : Math.max(0, alerted - start);
}

export type ThreatMetrics = {
  timeToAlertMs: number | null;
  firstAlertedAt: string | null;
  /** The middle time from alert to confirmed fix, over the assets that have one. */
  medianTimeToFixMs: number | null;
  total: number;
  fixed: number;
  patchedUnconfirmed: number;
  open: number;
  accepted: number;
  gone: number;
  /** Approved "not affected" statements: neither fixed nor open. */
  notAffected: number;
  within14: number;
  late: number;
};

/** The middle value, ignoring unknowns. Null when there are none. */
function median(values: ReadonlyArray<number | null>): number | null {
  const known = values.filter((v): v is number => v !== null).sort((a, b) => a - b);
  const mid = Math.floor(known.length / 2);
  return known.length === 0 ? null : known.length % 2 ? known[mid] : Math.round((known[mid - 1] + known[mid]) / 2);
}

export function threatMetrics(dates: ThreatDates, timelines: readonly ExposureTimeline[]): ThreatMetrics {
  const firstAlertedAt = timelines.map((t) => t.firstAlertedAt).filter((a): a is string => a !== null).sort((a, b) => Date.parse(a) - Date.parse(b))[0] ?? null;
  return { timeToAlertMs: timeToAlertMs(dates, firstAlertedAt), firstAlertedAt, ...fixCounts(timelines) };
}

export type PooledMetrics = Omit<ThreatMetrics, "timeToAlertMs" | "firstAlertedAt"> & { threats: number; medianTimeToAlertMs: number | null };

/**
 * Several threats' numbers as one (a client's, or a whole portfolio's). Fix
 * times pool every asset; the time to alert is the middle one over the
 * threats, because each threat has one first alert per account.
 */
export function poolMetrics(items: ReadonlyArray<{ metrics: Pick<ThreatMetrics, "timeToAlertMs">; timelines: readonly ExposureTimeline[] }>): PooledMetrics {
  return { threats: items.length, medianTimeToAlertMs: median(items.map((i) => i.metrics.timeToAlertMs)), ...fixCounts(items.flatMap((i) => i.timelines)) };
}

function fixCounts(timelines: readonly ExposureTimeline[]): Omit<ThreatMetrics, "timeToAlertMs" | "firstAlertedAt"> {
  const count = (f: (t: ExposureTimeline) => boolean) => timelines.filter(f).length;
  return {
    medianTimeToFixMs: median(timelines.map((t) => t.timeToFixMs)),
    total: timelines.length,
    fixed: count((t) => t.state === "fixed"),
    patchedUnconfirmed: count((t) => t.state === "patched"),
    open: count((t) => t.state === "open"),
    accepted: count((t) => t.state === "accepted"),
    gone: count((t) => t.state === "gone"),
    notAffected: count((t) => t.state === "not_affected"),
    within14: count((t) => t.within14 === "yes"),
    late: count((t) => t.within14 === "no"),
  };
}

/** "3 hours", "2 days", in whole units. */
export function durationText(value: number): string {
  const mins = Math.floor(value / 60_000);
  if (mins < 60) return `${Math.max(1, mins)} minute${Math.max(1, mins) === 1 ? "" : "s"}`;
  const hours = Math.floor(mins / 60);
  if (hours < 48) return `${hours} hour${hours === 1 ? "" : "s"}`;
  return `${Math.floor(hours / 24)} days`;
}

export const WITHIN_LABELS: Record<WithinWindow, string> = {
  yes: "Yes",
  no: "No",
  pending: "Still inside 14 days",
  unconfirmed: "Not confirmed",
  not_applicable: "Not applicable (marked not affected)",
};

export const FIX_STATE_LABELS: Record<FixState, string> = {
  fixed: "Fixed (confirmed)",
  patched: "Patched, not yet confirmed",
  open: "Not fixed",
  accepted: "Risk accepted, not fixed",
  gone: "No longer seen, not confirmed fixed",
  not_affected: "Not affected (approved statement), not a fix",
};

// ---- Deadlines ------------------------------------------------------------------------

/** `atMost`: the account's shorter limit for its most important assets, where the asset is one. */
export type DeadlinePolicy = { critical: number; high: number; medium: number; atMost?: number };

/**
 * When a fix is due: 14 days for a threat on CISA's KEV list or rated
 * critical (the Cyber Essentials rule), otherwise the account's own deadline
 * for that severity. `atMost` can only bring that forward. Counted from when
 * the exposure opened.
 */
export function dueAt(threat: { severity: "critical" | "high" | "medium"; kevDateAdded: string | null }, openedAt: string, policy: DeadlinePolicy): string {
  const days = threat.kevDateAdded || threat.severity === "critical" ? CE_WINDOW_DAYS : policy[threat.severity];
  return new Date(Date.parse(openedAt) + Math.min(days, policy.atMost ?? days) * DAY_MS).toISOString();
}

/**
 * A threat that joins KEV brings the deadline forward to 14 days from the
 * listing, or from when the exposure opened if that was later (KEV gives a
 * day, not a time, and we can learn of a listing a day late). Null when the
 * deadline is already that soon.
 */
export function tightenedDueAt(kevDateAdded: string | null, currentDueAt: string | null, openedAt: string): string | null {
  const kev = ms(kevDateAdded);
  const due = ms(currentDueAt);
  const opened = ms(openedAt);
  if (kev === null || due === null || opened === null) return null;
  const tightened = Math.max(kev, opened) + CE_WINDOW_DAYS * DAY_MS;
  return tightened < due ? new Date(tightened).toISOString() : null;
}
