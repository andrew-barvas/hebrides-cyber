// What an engagement covered, by the areas of the OWASP Web Security Testing
// Guide. The customer sees each area's name, a plain sentence and its status,
// never how it is tested. Pure and free of server imports, so the admin panel,
// the customer's page and the report share one list.
import type { EngagementState } from "./exploitability/types";

export const COVERAGE_STATUSES = ["not_started", "in_progress", "done", "not_applicable"] as const;
export type CoverageStatus = (typeof COVERAGE_STATUSES)[number];

export const COVERAGE_LABEL: Readonly<Record<CoverageStatus, string>> = {
  not_started: "Not started",
  in_progress: "In progress",
  done: "Done",
  not_applicable: "Doesn't apply",
};

export const COVERAGE_AREAS = [
  { id: "INFO", name: "Information gathering", plain: "What the system gives away about itself to a stranger." },
  { id: "CONF", name: "Configuration and deployment", plain: "Whether servers, services and hosting are set up safely." },
  { id: "IDNT", name: "Identity management", plain: "How accounts are created, named and assigned roles." },
  { id: "ATHN", name: "Sign-in", plain: "Whether sign-in, passwords and account recovery hold up." },
  { id: "ATHZ", name: "Access control", plain: "Whether people can reach only what they're meant to." },
  { id: "SESS", name: "Sessions", plain: "Whether a signed-in session is protected and ends when it should." },
  { id: "INPV", name: "Input handling", plain: "Whether the system safely handles unexpected input." },
  { id: "ERRH", name: "Error handling", plain: "Whether errors reveal more than they should." },
  { id: "CRYP", name: "Encryption", plain: "Whether data is protected in transit and at rest." },
  { id: "BUSL", name: "Business logic", plain: "Whether the steps of a process can be skipped or misused." },
  { id: "CLNT", name: "In the browser", plain: "Whether code running in the visitor's browser is safe." },
  { id: "APIT", name: "APIs", plain: "Whether the interfaces other systems use are protected." },
] as const;

export type CoverageAreaId = (typeof COVERAGE_AREAS)[number]["id"];
export const COVERAGE_AREA_IDS = COVERAGE_AREAS.map((a) => a.id) as [CoverageAreaId, ...CoverageAreaId[]];

export function areaName(id: string | null | undefined): string | null {
  return COVERAGE_AREAS.find((a) => a.id === id)?.name ?? null;
}

export type CoverageRow = { area: string; status: CoverageStatus; note: string };
export type CoverageEntry = { area: CoverageAreaId; name: string; plain: string; status: CoverageStatus; note: string };

/** Every area in order, "not started" where nothing is stored yet. Rows for an unknown area are dropped. */
export function fullCoverage(rows: readonly CoverageRow[]): CoverageEntry[] {
  return COVERAGE_AREAS.map((a) => {
    const row = rows.find((r) => r.area === a.id);
    return { area: a.id, name: a.name, plain: a.plain, status: row?.status ?? "not_started", note: row?.note ?? "" };
  });
}

/** How many areas are finished, out of those that apply. */
export function coverageProgress(entries: readonly CoverageEntry[]): { done: number; applicable: number } {
  return { done: entries.filter((e) => e.status === "done").length, applicable: entries.filter((e) => e.status !== "not_applicable").length };
}

/**
 * Why the report can't be published with this coverage, or null when it can.
 * Every area must be done or marked as not applying, with a reason. A stopped
 * engagement is exempt: the report then shows plainly what wasn't reached.
 */
export function coverageProblem(state: EngagementState, entries: readonly CoverageEntry[]): string | null {
  if (state === "aborted") return null;
  const open = entries.filter((e) => e.status === "not_started" || e.status === "in_progress");
  if (open.length > 0) return `Account for every test area first. Still open: ${open.map((e) => e.name).join(", ")}.`;
  const unexplained = entries.filter((e) => e.status === "not_applicable" && !e.note.trim());
  if (unexplained.length > 0) return `Say why these areas don't apply: ${unexplained.map((e) => e.name).join(", ")}.`;
  if (!entries.some((e) => e.status === "done")) return "At least one test area must be done before the report can be published.";
  return null;
}
