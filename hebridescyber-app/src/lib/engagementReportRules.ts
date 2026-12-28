// The engagement report's states, outcomes and wording, with no server imports,
// so the admin panel and the customer's engagement page can use the same rules
// and labels as the API and the PDF. engagementReports.ts and
// engagementReportPdf.ts re-export these.
import type { EngagementState } from "./exploitability/types";

export const ENGAGEMENT_OUTCOMES = ["confirmed", "not_confirmed", "not_tested", "false_positive"] as const;
export type EngagementOutcome = (typeof ENGAGEMENT_OUTCOMES)[number];
export const RETEST_STATUSES = ["not_retested", "fixed", "still_present"] as const;
export type RetestStatus = (typeof RETEST_STATUSES)[number];

export const OUTCOME_LABEL: Readonly<Record<string, string>> = {
  confirmed: "Confirmed",
  not_confirmed: "Not confirmed",
  not_tested: "Not tested",
  false_positive: "False positive",
};
export const RETEST_LABEL: Readonly<Record<string, string>> = {
  not_retested: "Not retested yet",
  fixed: "Fixed (verified)",
  still_present: "Still present",
};
export const BAND_LABEL: Readonly<Record<string, string>> = {
  reproduced: "Shown to be exploitable",
  likely: "Likely exploitable",
  plausible: "Plausibly exploitable",
  theoretical: "Theoretical",
  not_exploitable_as_observed: "Not exploitable as observed",
};

/** Where the check before publishing (engagementReportCheck.ts) sends the analyst: ids on the engagement's admin page. */
export const REPORT_ANCHORS = { report: "engagement-report", areas: "engagement-test-areas", findings: "engagement-findings", log: "engagement-test-log" } as const;

/** Shown beside every list of control references (engagementControls.ts). */
export const RELATED_CONTROLS_NOTE = "Related controls, not an assessment against them.";

/** A finding's control references under each framework's name, in the order given. */
export function controlsByFramework(refs: readonly { framework_name: string; control: string }[]): Array<{ name: string; controls: string[] }> {
  return [...new Set(refs.map((r) => r.framework_name))].map((name) => ({ name, controls: refs.filter((r) => r.framework_name === name).map((r) => r.control) }));
}

const DRAFTABLE: ReadonlySet<EngagementState> = new Set(["in_window", "reported", "closed", "aborted"]);
const PUBLISHABLE: ReadonlySet<EngagementState> = new Set(["reported", "closed", "aborted"]);

/** A report can be drafted once testing could have started. */
export function canDraftReport(state: EngagementState): boolean {
  return DRAFTABLE.has(state);
}

/** Why the report can't be published yet, or null when it can. */
export function publishProblem(state: EngagementState, summary: string): string | null {
  if (!PUBLISHABLE.has(state)) return "The report can be published once testing has finished: the engagement must be reported, closed or stopped.";
  if (!summary.trim()) return "Write the executive summary before publishing.";
  return null;
}
