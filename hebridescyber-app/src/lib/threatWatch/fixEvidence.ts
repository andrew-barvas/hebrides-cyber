// Threat Watch fixes as evidence (docs/THREAT-WATCH.md §3.4, §3.6): the Cyber
// Essentials 14-day lines, and the one section the evidence pack, the Lookout
// report and their PDFs all print. Pure, and safe in the browser.
//
// The rules that must hold in every one of them:
//   - "fixed" means a check confirmed it
//   - an accepted risk is a gap, never a fix
//   - an approved "not affected" statement is neither a gap nor a fix (phase 7b)
//   - no longer seen, or patched without a check, isn't confirmed
//   - our 14 days start the day we found it; Cyber Essentials' start at the
//     vendor's release, which may be earlier, so we say so
import { CE_WINDOW_DAYS, durationText, FIX_STATE_LABELS, WITHIN_LABELS } from "./timeline";
import type { ThreatReportItem } from "./tracker";

export type ThreatFixEvidence = {
  fixedInWindow: number;
  fixedLate: number;
  openInWindow: number;
  openLate: number;
  /** Past 14 days, but we only know it's possibly exposed. */
  possiblyLate: number;
  patchedUnconfirmed: number;
  accepted: number;
  acceptedLate: number;
  gone: number;
  /** An approved "not affected" statement. Never a fix. */
  notAffected: number;
};

/** The counts, or "unread" when the record couldn't be read: never the same as having none. */
export type ThreatFixInput = ThreatFixEvidence | "unread";
const UNREAD_GAP = "We couldn't read your Threat Watch record, so this doesn't take major threats into account. Try again later";

/**
 * Cyber Essentials' 14 days cover critical and high-risk fixes. A threat being
 * exploited (on KEV) counts whatever we rated it.
 */
const inScope = (t: ThreatReportItem) => t.severity !== "medium" || t.dates.kevDateAdded !== null;

export function summariseThreatFixes(threats: readonly ThreatReportItem[]): ThreatFixEvidence {
  const e: ThreatFixEvidence = { fixedInWindow: 0, fixedLate: 0, openInWindow: 0, openLate: 0, possiblyLate: 0, patchedUnconfirmed: 0, accepted: 0, acceptedLate: 0, gone: 0, notAffected: 0 };
  for (const a of threats.filter(inScope).flatMap((t) => t.assets)) {
    const late = a.timeline.within14 === "no";
    switch (a.timeline.state) {
      case "fixed":
        if (late) e.fixedLate++;
        else e.fixedInWindow++;
        break;
      case "patched":
        e.patchedUnconfirmed++;
        break;
      case "accepted":
        e.accepted++;
        if (late) e.acceptedLate++;
        break;
      case "gone":
        e.gone++;
        break;
      case "not_affected":
        e.notAffected++;
        break;
      default:
        if (!late) e.openInWindow++;
        else if (a.verdict === "possibly_exposed") e.possiblyLate++;
        else e.openLate++;
    }
  }
  return e;
}

const assets = (n: number) => `${n} ${n === 1 ? "asset" : "assets"}`;
const isAre = (n: number) => (n === 1 ? "is" : "are");
const wasWere = (n: number) => (n === 1 ? "was" : "were");

/** The "Security update management" lines, and how they move its status. */
export function threatWatchCeLines(e: ThreatFixInput): { evidence: string[]; gaps: string[]; status: "fail" | "partial" | null } {
  if (e === "unread") return { evidence: [], gaps: [UNREAD_GAP], status: "partial" };
  const evidence: string[] = [];
  const gaps: string[] = [];
  const D = CE_WINDOW_DAYS;
  if (e.openLate > 0) gaps.push(`${assets(e.openLate)} still exposed to a major threat more than ${D} days after we found it (Threat Watch). Cyber Essentials requires high and critical fixes within ${D} days of release`);
  if (e.accepted > 0) gaps.push(`${assets(e.accepted)} with the risk of a major threat accepted instead of fixed (Threat Watch). Accepting a risk doesn't meet the ${D}-day requirement`);
  if (e.possiblyLate > 0) gaps.push(`${assets(e.possiblyLate)} possibly exposed to a major threat for more than ${D} days (Threat Watch). Confirm the version or update it`);
  if (e.openInWindow > 0) gaps.push(`${assets(e.openInWindow)} to fix within ${D} days of us finding a major threat (Threat Watch)`);
  if (e.patchedUnconfirmed > 0) gaps.push(`${assets(e.patchedUnconfirmed)} marked as patched against a major threat but not yet confirmed by a check (Threat Watch)`);
  if (e.fixedInWindow > 0) evidence.push(`${assets(e.fixedInWindow)} ${wasWere(e.fixedInWindow)} confirmed fixed within ${D} days of us finding a major threat (Threat Watch). Cyber Essentials counts from the vendor's release, which may be earlier`);
  if (e.fixedLate > 0) evidence.push(`${assets(e.fixedLate)} ${wasWere(e.fixedLate)} confirmed fixed, but after ${D} days (Threat Watch)`);
  if (e.gone > 0) evidence.push(`${assets(e.gone)} ${isAre(e.gone)} no longer seen, which we don't count as fixed (Threat Watch)`);
  if (e.notAffected > 0) evidence.push(`${assets(e.notAffected)} ${isAre(e.notAffected)} marked not affected by a statement someone else approved, which we don't count as fixed (Threat Watch)`);
  return { evidence, gaps, status: e.openLate > 0 || e.acceptedLate > 0 ? "fail" : gaps.length > 0 ? "partial" : null };
}

// ---- The report section --------------------------------------------------------------------

/** What a report has to print: the threats, or that we couldn't read them. Null leaves the section out. */
export type FixReport = { ok: true; threats: ThreatReportItem[] } | { ok: false } | null;

export const FIX_SECTION_TITLE = "Major threats and how they were fixed";
export const FIX_COLUMNS = ["Asset", "Found", "Patched", "Confirmed", "Now", "Within 14 days"] as const;
export const FIX_INTRO =
  "The major threats that affected your systems, from Threat Watch, as they stand today. \"Fixed\" means a check confirmed it. An accepted risk isn't a fix, and doesn't count as one for Cyber Essentials.";
export const FIX_FOOTNOTE =
  "The 14 days start on the day we found the problem. Cyber Essentials counts from the day the vendor released the fix, which may be earlier. These are measured times, not a promise about the next threat.";
export const FIX_UNREADABLE = "We couldn't read your Threat Watch record for this report. That doesn't mean nothing was found: check Threat Watch in your dashboard.";
const MAX_ASSETS = 25;

const day = (iso: string | null) => (iso ? iso.slice(0, 10) : "-");

export type FixBlock = { heading: string; facts: string; rows: string[][]; more: number };

/** One block per threat: its name, its times and its assets. */
export function fixBlocks(threats: readonly ThreatReportItem[]): FixBlock[] {
  return threats.map((t) => {
    const m = t.metrics;
    const facts = [
      t.dates.disclosedAt && `Disclosed ${day(t.dates.disclosedAt)}`,
      t.dates.kevDateAdded && `on CISA's exploited list ${day(t.dates.kevDateAdded)}`,
      m.timeToAlertMs !== null && (m.timeToAlertMs === 0 ? "we alerted you first" : `we alerted you ${durationText(m.timeToAlertMs)} after ${t.dates.kevDateAdded ? "that" : "we published it"}`),
      m.medianTimeToFixMs !== null && `confirmed fixed ${durationText(m.medianTimeToFixMs)} after the alert, typically`,
      `${m.fixed} of ${assets(m.total)} confirmed fixed, ${m.within14} within ${CE_WINDOW_DAYS} days`,
      m.accepted > 0 && `${m.accepted} with the risk accepted, not fixed`,
    ].filter((f): f is string => Boolean(f));
    const text = facts.join("; ");
    return {
      heading: t.cves.length > 0 ? `${t.name} (${t.cves.slice(0, 4).join(", ")}${t.cves.length > 4 ? " and others" : ""})` : t.name,
      facts: `${text.charAt(0).toUpperCase()}${text.slice(1)}.`,
      rows: t.assets.slice(0, MAX_ASSETS).map((a) => [
        a.label,
        day(a.timeline.openedAt),
        day(a.timeline.patchedAt),
        day(a.timeline.verifiedAt),
        `${FIX_STATE_LABELS[a.timeline.state]}${a.acceptedUntil ? ` (until ${day(a.acceptedUntil)})` : ""}${a.checkFailingSince ? `. Couldn't check since ${day(a.checkFailingSince)}` : ""}`,
        WITHIN_LABELS[a.timeline.within14],
      ]),
      more: Math.max(0, t.assets.length - MAX_ASSETS),
    };
  });
}

export const moreText = (n: number) => `And ${n} more ${n === 1 ? "asset" : "assets"}, listed in Threat Watch.`;
