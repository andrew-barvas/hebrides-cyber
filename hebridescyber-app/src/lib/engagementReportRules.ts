// The engagement report's states, outcomes and wording, with no server imports,
// so the admin panel and the customer's engagement page can use the same rules
// and labels as the API and the PDF. engagementReports.ts and
// engagementReportPdf.ts re-export these.
import type { EngagementState } from "./exploitability/types";

export const ENGAGEMENT_OUTCOMES = ["confirmed", "not_confirmed", "not_tested", "false_positive"] as const;
export type EngagementOutcome = (typeof ENGAGEMENT_OUTCOMES)[number];
/** Only `fixed` counts as fixed, anywhere. `could_not_retest` says nothing about the flaw (migration 200). */
export const RETEST_STATUSES = ["not_retested", "fixed", "partly_fixed", "still_present", "could_not_retest"] as const;
export type RetestStatus = (typeof RETEST_STATUSES)[number];
/** What a retest can find. */
export const RETEST_RESULTS = ["fixed", "partly_fixed", "still_present", "could_not_retest"] as const satisfies readonly RetestStatus[];
export type RetestResultKind = (typeof RETEST_RESULTS)[number];

export const OUTCOME_LABEL: Readonly<Record<string, string>> = {
  confirmed: "Confirmed",
  not_confirmed: "Not confirmed",
  not_tested: "Not tested",
  false_positive: "False positive",
};
export const RETEST_LABEL: Readonly<Record<string, string>> = {
  not_retested: "Not retested yet",
  fixed: "Fixed (verified)",
  partly_fixed: "Partly fixed",
  still_present: "Still present",
  could_not_retest: "Couldn't be tested again",
};
export const TEST_METHOD_TITLE = "How we tested, and the limits";
/** What any reader of a report needs in order not to read too much into it. True of every test, so it says nothing about how this one was done. */
export const TEST_METHOD: readonly string[] = [
  "We tested only the systems in scope, during the agreed times. Anything else, and anything that has changed since, isn't covered.",
  "What was tested, area by area, is listed above. An area that isn't marked as done wasn't fully tested.",
  "No test finds everything. If something isn't in this report, that isn't proof it's safe.",
  "Confirmed means we showed that the problem is there. Not confirmed means we saw signs of it but couldn't show it. Not tested means we didn't check.",
  "How likely a problem is to be used against you is our judgement from what we saw. It isn't a prediction.",
  "A finding counts as fixed only when we tested it again and it was gone. Partly fixed means some of it is still there. Couldn't be tested again says nothing either way.",
];
export const BAND_LABEL: Readonly<Record<string, string>> = {
  reproduced: "Shown to be exploitable",
  likely: "Likely exploitable",
  plausible: "Plausibly exploitable",
  theoretical: "Theoretical",
  not_exploitable_as_observed: "Not exploitable as observed",
};

/** Where the check before publishing (engagementReportCheck.ts) sends the analyst: ids on the engagement's admin page. */
export const REPORT_ANCHORS = { report: "engagement-report", areas: "engagement-test-areas", findings: "engagement-findings", log: "engagement-test-log", leftovers: "engagement-left-behind" } as const;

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
