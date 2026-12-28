// Types and wording for "What happened to last time's findings", shared by the
// Lookout report's page and PDF. No server imports. The rules are in
// lookoutLastReport.ts.

export type LastReportOutcome = "fixed" | "open" | "accepted" | "not_an_issue" | "not_applicable" | "not_checked" | "possible" | "patched" | "gone";
export type LastReportItem = { host: string; title: string; severity: string; outcome: LastReportOutcome; fixedOn: string | null };
/** Null: there is no earlier report, or it had no findings. */
export type LastReport = { ok: true; periodEnd: string; items: LastReportItem[] } | { ok: false } | null;

const OUTCOME_TEXT: Record<LastReportOutcome, string> = {
  fixed: "Fixed",
  open: "Still there",
  accepted: "Still there: you decided to leave it",
  not_an_issue: "Not an issue",
  not_applicable: "Doesn't apply here",
  not_checked: "Not checked since",
  // Major threats only (lookoutThreatItems.ts).
  possible: "Still possibly exposed",
  patched: "Patched, not yet confirmed",
  gone: "No longer seen, not confirmed fixed",
};

export const LAST_REPORT_TITLE = "What happened to last time's findings";
export const LAST_REPORT_UNREADABLE = "We couldn't look this up when the report was made.";
export const LAST_REPORT_NOTE = "Fixed means a later check looked for it and it was gone.";

export const day = (iso: string) => new Date(`${iso.slice(0, 10)}T12:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

export const outcomeText = (i: Pick<LastReportItem, "outcome" | "fixedOn">): string => (i.outcome === "fixed" && i.fixedOn ? `${OUTCOME_TEXT.fixed} (${day(i.fixedOn)})` : OUTCOME_TEXT[i.outcome]);
