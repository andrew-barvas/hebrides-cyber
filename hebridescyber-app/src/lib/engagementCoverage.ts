// What an engagement covered, area by area. There are three lists: web
// applications, APIs and cloud accounts, each following a published guide. An
// engagement uses one or more (engagements.coverage_lists, migration 134). The
// names and sentences are ours, and following a guide's areas is not a
// certification against it. The customer sees each area's name, a plain sentence and its status,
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

const WEB_AREAS = [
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

const API_AREAS = [
  { id: "AOBJ", name: "Access to records", plain: "Whether one caller can reach another's records." },
  { id: "AAUT", name: "API sign-in", plain: "Whether keys, tokens and sign-in for the API hold up." },
  { id: "APRP", name: "Fields in a record", plain: "Whether a call returns or changes more of a record than it should." },
  { id: "ARES", name: "Limits on use", plain: "Whether one caller can use up more than their share." },
  { id: "AFUN", name: "Admin functions", plain: "Whether ordinary callers are kept away from admin calls." },
  { id: "AFLO", name: "Sensitive processes", plain: "Whether a process such as buying or booking can be abused by automating it." },
  { id: "ASSR", name: "Requests made by the API", plain: "Whether the API can be steered into contacting systems it shouldn't." },
  { id: "ACFG", name: "API configuration", plain: "Whether the API and the servers behind it are set up safely." },
  { id: "AINV", name: "API versions and inventory", plain: "Whether old, test or forgotten versions are still reachable." },
  { id: "AUPS", name: "Data from other APIs", plain: "Whether data from other companies' APIs is checked before it is used." },
] as const;

const CLOUD_AREAS = [
  { id: "CIAM", name: "Cloud accounts and permissions", plain: "Who can sign in to the cloud account, and whether they hold more access than they need." },
  { id: "CSTO", name: "Cloud storage", plain: "Whether stored files are private and encrypted." },
  { id: "CNET", name: "Cloud networking", plain: "Whether only the right services can be reached from the internet." },
  { id: "CLOG", name: "Cloud logging", plain: "Whether activity in the account is recorded and kept." },
  { id: "CMON", name: "Cloud monitoring", plain: "Whether someone is told when an important setting changes." },
  { id: "CCMP", name: "Servers and containers", plain: "Whether virtual servers and containers are set up safely." },
  { id: "CDAT", name: "Cloud databases", plain: "Whether databases are private, encrypted and backed up." },
  { id: "CKEY", name: "Keys and secrets", plain: "Whether keys and secrets are stored safely and changed regularly." },
] as const;

export const COVERAGE_LISTS = [
  { id: "web", name: "Web application", guide: "the OWASP Web Security Testing Guide", areas: WEB_AREAS },
  { id: "api", name: "API", guide: "the OWASP API Security Top 10 (2023)", areas: API_AREAS },
  { id: "cloud", name: "Cloud account", guide: "the main areas of the CIS Foundations Benchmarks", areas: CLOUD_AREAS },
] as const;

export type CoverageListId = (typeof COVERAGE_LISTS)[number]["id"];
export const COVERAGE_LIST_IDS = COVERAGE_LISTS.map((l) => l.id) as [CoverageListId, ...CoverageListId[]];

/** Every area of every list. */
export const COVERAGE_AREAS = [...WEB_AREAS, ...API_AREAS, ...CLOUD_AREAS] as const;
export type CoverageAreaId = (typeof COVERAGE_AREAS)[number]["id"];
export const COVERAGE_AREA_IDS = COVERAGE_AREAS.map((a) => a.id) as [CoverageAreaId, ...CoverageAreaId[]];

/** The stored lists, in our order, without anything unknown. An engagement always has at least one. */
export function readLists(stored: unknown): CoverageListId[] {
  const known = COVERAGE_LIST_IDS.filter((id) => Array.isArray(stored) && stored.includes(id));
  return known.length > 0 ? known : ["web"];
}

export function listOf(area: string): CoverageListId | null {
  return COVERAGE_LISTS.find((l) => l.areas.some((a) => a.id === area))?.id ?? null;
}

/** "the OWASP … Guide and the CIS … Benchmarks", for the lists these entries come from. */
export function guidesFor(entries: readonly { area: string }[]): string {
  const guides: string[] = COVERAGE_LISTS.filter((l) => entries.some((e) => listOf(e.area) === l.id)).map((l) => l.guide);
  return guides.length > 1 ? `${guides.slice(0, -1).join(", ")} and ${guides[guides.length - 1]}` : (guides[0] ?? "");
}

/** The entries under each list's name, in order. Lists with none are left out. */
export function byList<T extends { area: string }>(entries: readonly T[]): Array<{ id: CoverageListId; name: string; guide: string; entries: T[] }> {
  return COVERAGE_LISTS.map((l) => ({ id: l.id, name: l.name, guide: l.guide, entries: entries.filter((e) => listOf(e.area) === l.id) })).filter((l) => l.entries.length > 0);
}

export function areaName(id: string | null | undefined): string | null {
  return COVERAGE_AREAS.find((a) => a.id === id)?.name ?? null;
}

/** What the customer sees of an area's tests. Never which tests raised a finding: one may still be a draft. */
export type TestCounts = { /** Tests that apply. */ total: number; done: number; notTested: number; reasons: string[] };

/** The counts as a sentence, for the customer's page and the report. */
export function testsLine(c: TestCounts): string {
  if (c.total === 0) return "None of the tests in this area applied.";
  const why = c.reasons.length > 0 ? `: ${c.reasons.map((r) => r.replace(/[.\s]+$/, "")).join("; ")}` : "";
  return `${c.done} of ${c.total} test${c.total === 1 ? "" : "s"} done.${c.notTested > 0 ? ` ${c.notTested} not tested${why}.` : ""}`;
}

export type CoverageRow = { area: string; status: CoverageStatus; note: string };
export type CoverageEntry = { area: CoverageAreaId; name: string; plain: string; status: CoverageStatus; note: string; /** The area's tests, where its checklist was used (engagementChecklist.ts). */ tests?: TestCounts };

/**
 * Every area of the engagement's lists in order, "not started" where nothing is
 * stored yet. Rows for any other area are dropped. The web list's single "APIs"
 * area gives way to the API list, unless something is already recorded in it.
 */
export function fullCoverage(rows: readonly CoverageRow[], lists: readonly CoverageListId[] = ["web"]): CoverageEntry[] {
  return COVERAGE_LISTS.filter((l) => lists.includes(l.id))
    .flatMap((l): Array<Pick<CoverageEntry, "area" | "name" | "plain">> => l.areas.map((a) => ({ area: a.id, name: a.name, plain: a.plain })))
    .map((a) => {
      const row = rows.find((r) => r.area === a.area);
      return { ...a, status: row?.status ?? "not_started", note: row?.note ?? "" };
    })
    .filter((e) => e.area !== "APIT" || !lists.includes("api") || e.status !== "not_started");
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
