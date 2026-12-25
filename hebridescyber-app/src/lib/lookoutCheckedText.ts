// Types and wording for "What this report couldn't check", shared by the Lookout
// report's page and PDF. No server imports. The rules are in lookoutChecked.ts.
import { GAP_WORDS, type CheckGap } from "./checkGaps";

/** `scannedOn` null: no scan of it finished in the period. */
export type CheckedSite = { host: string; scannedOn: string | null; gaps: Array<Pick<CheckGap, "name" | "status">> };
/** Undefined on a report kept before this was recorded. */
export type ReportChecked = { ok: true; sites: CheckedSite[] } | { ok: false };

export const CHECKED_TITLE = "What this report couldn't check";
export const CHECKED_UNREADABLE = "We couldn't look this up when the report was made.";

export const uncheckedSites = (c: { sites: CheckedSite[] }): CheckedSite[] => c.sites.filter((s) => !s.scannedOn || s.gaps.length > 0);
export const siteText = (s: CheckedSite): string => (s.scannedOn ? s.gaps.map((g) => `${g.name} (${GAP_WORDS[g.status]})`).join(", ") : "Not scanned in this period");

export function checkedSummary(c: { sites: CheckedSite[] }): string {
  if (c.sites.length === 0) return "You have no monitored sites, so there was nothing to scan.";
  if (uncheckedSites(c).length === 0) return "Every check on your monitored sites finished in their latest scan.";
  return "We found nothing to report in the checks below because they didn't run in full, not because all is well.";
}
