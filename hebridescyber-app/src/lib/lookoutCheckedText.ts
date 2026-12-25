// Types and wording for "What this report couldn't check", shared by the Lookout
// report's page and PDF. No server imports. The rules are in lookoutChecked.ts.
import { GAP_WORDS, type CheckGap } from "./checkGaps";

/** `scannedOn` null: no scan of it finished in the period. */
export type CheckedSite = { host: string; scannedOn: string | null; gaps: Array<Pick<CheckGap, "name" | "status">> };
/** Undefined on a report kept before this was recorded. */
export type ReportChecked = { ok: true; sites: CheckedSite[] } | { ok: false };

export const CHECKED_TITLE = "What this report couldn't check";
export const CHECKED_UNREADABLE = "We couldn't look this up when the report was made.";

/** Shown instead of "none spotted" when nobody looked. */
export const LOOKALIKES_NOT_LOOKED = "We didn't look for lookalike domains in this period.";

export const uncheckedSites = (c: { sites: CheckedSite[] }): CheckedSite[] => c.sites.filter((s) => !s.scannedOn || s.gaps.length > 0);
export const siteText = (s: CheckedSite): string => (s.scannedOn ? s.gaps.map((g) => `${g.name} (${GAP_WORDS[g.status]})`).join(", ") : "Not scanned in this period");

export function checkedSummary(c: { sites: CheckedSite[] }): string {
  if (c.sites.length === 0) return "You have no monitored sites now, so there are no regular scans to report on here.";
  if (uncheckedSites(c).length === 0) return "None of the checks we ran on your monitored sites failed in their latest scans.";
  return "The checks below didn't run in full, so finding nothing in them doesn't mean all is well.";
}
