// Major threats as candidate items in a Lookout report (LO-04). What a draft
// offers, counts and later follows up comes from Threat Watch's own record
// (threatWatch/fixReport.ts), under the same rules as fixEvidence.ts: "fixed"
// means a check confirmed it, and "possibly exposed" is never said as exposed.
// Only what is still open is offered, because the items are the "What to fix"
// list; the report's automatic threat section already shows the rest. An item
// starts left out, so the analyst chooses. Pure.
import type { DraftItem } from "./lookoutReports";
import type { LastReportItem } from "./lookoutLastReportText";
import type { FixReport } from "./threatWatch/fixEvidence";
import { VERDICT_LABELS } from "./threatWatch/reasons";
import { FIX_STATE_LABELS } from "./threatWatch/timeline";
import type { ReportAsset, ThreatReportItem } from "./threatWatch/tracker";

export const THREAT_ITEMS_MAX = 20;
const PREFIX = "threat:";
const SEVERITIES = ["critical", "high", "medium"];

/** An item's check_id is "threat:<exposure id>", so the next report can look the same exposure up. */
export const isThreatItem = (checkId: string): boolean => checkId.startsWith(PREFIX);
export const exposureIdOf = (checkId: string): string => checkId.slice(PREFIX.length);

/** Still to fix. A patch nobody has confirmed counts: it isn't fixed until a check says so. */
const isOpen = (a: ReportAsset) => a.timeline.state === "open" || a.timeline.state === "patched";
const couldntCheck = (a: ReportAsset) => a.verdict === "error" || Boolean(a.checkFailingSince);
const assetsOf = (report: FixReport): ReportAsset[] => (report?.ok ? report.threats.flatMap((t) => t.assets) : []);

export type ThreatCounts = { opened: number; fixed: number; stillOpen: number; possible: number; unchecked: number; accepted: number };

/** Opened and confirmed fixed within the period (whole days, UTC), and what is open now. */
export function threatCounts(report: FixReport, period: { start: string; end: string }): ThreatCounts {
  const assets = assetsOf(report);
  const start = Date.parse(`${period.start}T00:00:00Z`);
  const end = Date.parse(`${period.end}T23:59:59.999Z`);
  const within = (iso: string | null) => iso !== null && Date.parse(iso) >= start && Date.parse(iso) <= end;
  const open = assets.filter(isOpen);
  return {
    opened: assets.filter((a) => within(a.timeline.openedAt)).length,
    fixed: assets.filter((a) => a.timeline.state === "fixed" && within(a.timeline.verifiedAt)).length,
    stillOpen: open.length,
    possible: open.filter((a) => a.verdict === "possibly_exposed" && !couldntCheck(a)).length,
    unchecked: open.filter(couldntCheck).length,
    accepted: assets.filter((a) => a.timeline.state === "accepted").length,
  };
}

const number = (n: number) => (n === 0 ? "none" : String(n));

/** One flag is one threat on one system. A sentence for the draft summary, for the analyst to rewrite. Empty when there is nothing to say or it couldn't be read. */
export function threatSummarySentence(report: FixReport, period: { start: string; end: string }): string {
  const c = threatCounts(report, period);
  if (c.opened + c.fixed + c.stillOpen + c.accepted === 0) return "";
  const unsure = [c.possible > 0 && `${c.possible} only possibly exposed`, c.unchecked > 0 && `${c.unchecked} we couldn't check`].filter(Boolean).join(", ");
  const main = `Threat Watch raised ${c.opened || "no"} new flag${c.opened === 1 ? "" : "s"} for major threats, ${number(c.fixed)} ${c.fixed > 1 ? "were" : "was"} confirmed fixed and ${number(c.stillOpen)} ${c.stillOpen > 1 ? "are" : "is"} still open${unsure ? ` (${unsure})` : ""}.`;
  return c.accepted > 0 ? `${main} The risk was accepted on ${c.accepted} more, which isn't a fix.` : main;
}

const rank = (t: ThreatReportItem) => (t.dates.kevDateAdded ? 0 : 1 + SEVERITIES.indexOf(t.severity));

function title(t: ThreatReportItem, a: ReportAsset): string {
  const cves = t.cves.length > 0 ? ` (${t.cves.slice(0, 4).join(", ")}${t.cves.length > 4 ? " and others" : ""})` : "";
  return `${t.name}${cves}: ${VERDICT_LABELS[a.verdict]}${a.timeline.state === "patched" ? `. ${FIX_STATE_LABELS.patched}` : ""}`;
}

/** What is still open, known-exploited and most severe first, exposed before possible, then longest open. */
export function threatDraftItems(report: FixReport, firstPriority: number, limit = THREAT_ITEMS_MAX): DraftItem[] {
  if (!report?.ok) return [];
  return report.threats
    .flatMap((t) => t.assets.filter(isOpen).map((a) => ({ t, a })))
    .sort((x, y) => rank(x.t) - rank(y.t) || Number(x.a.verdict !== "exposed") - Number(y.a.verdict !== "exposed") || Date.parse(x.a.timeline.openedAt) - Date.parse(y.a.timeline.openedAt))
    .slice(0, limit)
    .map(({ t, a }, i) => ({ host: a.label, check_id: `${PREFIX}${a.exposureId}`, severity: t.severity, title: title(t, a), priority: firstPriority + i, analyst_note: "", business_impact: "", included: false }));
}

/** What became of a threat in the previous report. "Still there" needs a check that worked since then. */
export function threatOutcome(asset: ReportAsset | undefined, reportedUntil: number): Pick<LastReportItem, "outcome" | "fixedOn"> {
  const only = (outcome: LastReportItem["outcome"]) => ({ outcome, fixedOn: null });
  if (!asset) return only("not_checked");
  switch (asset.timeline.state) {
    case "fixed":
      return { outcome: "fixed", fixedOn: asset.timeline.verifiedAt?.slice(0, 10) ?? null };
    case "patched":
    case "gone":
    case "accepted":
      return only(asset.timeline.state);
    case "not_affected":
      return only("not_applicable");
    default:
      if (couldntCheck(asset) || !(Date.parse(asset.lastCheckedAt) > reportedUntil)) return only("not_checked");
      return only(asset.verdict === "possibly_exposed" ? "possible" : "open");
  }
}
