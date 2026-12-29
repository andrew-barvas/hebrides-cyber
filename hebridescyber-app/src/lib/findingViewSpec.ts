// What a saved view of the findings list holds. Kept apart from
// findingViews.ts because the page needs these values, and that file brings
// the server's code with it.
import type { FindingSeverity, StatusFilter, TriageFilter } from "./findingsView";
import type { SavedViewBase } from "./savedViews";
import type { SlaState } from "./slaMonitoring";

/** Longest search, in characters. */
export const SEARCH_MAX = 100;

/** The filter bar's own values: "" is "any". */
export type FindingViewFilters = {
  site: string;
  severity: "" | FindingSeverity;
  kev: boolean;
  epssMin: string;
  category: string;
  triage: TriageFilter;
  sla: "" | SlaState;
  minAgeDays: string;
  /** "" = anyone, "me" = whoever opens the view, "unassigned", or a user id. */
  assignee: string;
  /** "" = any, "open" (no status) or a work status. */
  status: "" | StatusFilter;
  /** Words searched for. */
  search: string;
};
export const EMPTY_FINDING_FILTERS: FindingViewFilters = { site: "", severity: "", kev: false, epssMin: "", category: "", triage: "open", sla: "", minAgeDays: "", assignee: "", status: "", search: "" };

/** How the list is shown: grouped by check, one row each, or ranked "fix first". */
export const FINDING_LISTS = ["grouped", "rows", "priority"] as const;
export type FindingViewSpec = { filters: FindingViewFilters; list: (typeof FINDING_LISTS)[number] };
export type SavedFindingView = FindingViewSpec & SavedViewBase;

const starter = (key: string, name: string, filters: Partial<FindingViewFilters>, list: FindingViewSpec["list"] = "rows") => ({ key, name, filters: { ...EMPTY_FINDING_FILTERS, ...filters }, list });
export const STARTER_FINDING_VIEWS = [
  starter("fix-first", "Fix first", {}, "priority"),
  starter("exploited", "Attackers are using these now", { kev: true }),
  starter("critical", "Critical only", { severity: "critical" }),
  starter("unassigned", "Nobody is on these", { assignee: "unassigned" }),
  starter("old", "Open for 90 days or more", { minAgeDays: "90" }),
];
