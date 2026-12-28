// The one filter schema for Threat Watch exposures (docs/THREAT-WATCH.md
// §3.8, §7.2, §11). The exposures page, saved views and the public API all
// parse with it, and all run the same SQL (threat_exposure_matches(),
// migration 101), so a filter can't mean two things. Pure and free of server
// imports, so the dashboard uses it as well.
//
// Every filter maps onto an indexed or per-account column. An unknown filter
// or value is refused, never ignored: an ignored filter would show more than
// was asked for. Filters are ids and fixed values, so a URL never holds an
// email address.
import { z } from "zod";
import { FINDING_STATUS_LABELS, THREAT_EXPOSURE_STATUS_ALIGNMENT, type FindingStatus } from "../findingStatus";
import { CRITICALITIES, ENVIRONMENTS } from "../targetCriticality";
import { ASSET_KIND_LABELS, ASSET_KINDS, CONFIDENCE_LABELS, CONFIDENCES, VERDICT_LABELS, VERDICTS } from "./reasons";
import { EXPOSURE_STATUSES, type ExposureStatus } from "./transitions";

// ---- Statuses: the finding workflow's words (E-81) ------------------------------------------

/** An open exposure with a control in place, as threat_exposure_matches() names it. */
const OPEN_MITIGATED = "open+mitigated";

/**
 * Where an exposure stands, in the same words as a scan finding. Two choices
 * made in phase 7a:
 *   - open with an active mitigation reads Mitigated, which E-81 defines as
 *     "a control reduces the risk, but the issue is still there, still on its
 *     deadline". Once someone is working on it (In progress) that says more,
 *     so it stays and the mitigation shows beside it.
 *   - a requested risk acceptance is still Open: nobody has accepted anything.
 *     So is a requested "not affected" statement, until someone approves it.
 *   - an approved statement is Not applicable (phase 7b), never Resolved.
 * Display and filtering only. The stored status and its moves are
 * transitions.ts's.
 */
export function exposureWorkStatus(status: ExposureStatus | null, mitigated: boolean): FindingStatus | null {
  if (status === null) return null;
  if (status === "open" && mitigated) return "mitigated";
  return THREAT_EXPOSURE_STATUS_ALIGNMENT[status] ?? "open";
}

/** The words an exposure can have, in the workflow's order. */
export const WORK_STATUS_FILTERS = ["open", "in_progress", "mitigated", "awaiting_validation", "accepted_risk", "not_applicable", "resolved"] as const satisfies readonly FindingStatus[];
export type WorkStatusFilter = (typeof WORK_STATUS_FILTERS)[number];

/** Everything still to fix. */
export const UNRESOLVED_WORK_STATUSES: WorkStatusFilter[] = ["open", "in_progress", "mitigated", "awaiting_validation"];

/** The stored statuses behind those words, as the SQL compares them. */
export function storedStatuses(words: readonly WorkStatusFilter[]): string[] {
  const out: string[] = EXPOSURE_STATUSES.filter((s) => words.includes(exposureWorkStatus(s, false) as WorkStatusFilter));
  if (words.includes("mitigated")) out.push(OPEN_MITIGATED);
  return out;
}

// ---- The schema -----------------------------------------------------------------------------

export const DEADLINES = ["overdue", "due_soon", "on_time"] as const;
export const MAX_FILTER_VALUES = 20;

const SLUG = z.string().regex(/^[a-z0-9][a-z0-9-]{1,79}$/, "must be a threat's slug");
const uuid = z.string().uuid("must be an id").transform((v) => v.toLowerCase());

/** One value, several, or a comma-separated list, as a query string or a saved view gives it. */
const list = <S extends z.ZodTypeAny>(item: S) =>
  z
    .preprocess((v) => (typeof v === "string" ? v.split(",") : v), z.array(item).min(1).max(MAX_FILTER_VALUES))
    .transform((v) => [...new Set(v as Array<z.output<S>>)]);

const day = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/, "must be a date like 2026-12-31")
  .refine((v) => {
    const t = Date.parse(`${v}T00:00:00Z`);
    return !Number.isNaN(t) && new Date(t).toISOString().slice(0, 10) === v;
  }, "must be a real date");

export const exposureFilterSchema = z
  .object({
    threat: list(SLUG),
    verdict: list(z.enum(VERDICTS)),
    confidence: list(z.enum(CONFIDENCES)),
    status: list(z.enum(WORK_STATUS_FILTERS)),
    asset_kind: list(z.enum(ASSET_KINDS)),
    asset: uuid,
    tag: list(z.union([z.literal("none"), uuid])),
    criticality: list(z.enum(CRITICALITIES)),
    environment: list(z.enum([...ENVIRONMENTS, "none"] as const)),
    assignee: z.union([z.literal("me"), z.literal("unassigned"), uuid]),
    deadline: list(z.enum(DEADLINES)),
    kev: z.preprocess((v) => (v === "yes" || v === "true" ? true : v === "no" || v === "false" ? false : v), z.boolean()),
    min_epss: z.preprocess((v) => (typeof v === "string" && /^\d(\.\d{1,5})?$/.test(v) ? Number(v) : v), z.number().min(0).max(1)),
    first_seen_from: day,
    first_seen_to: day,
    q: z
      .string()
      .trim()
      .min(1)
      .max(100)
      .refine((v) => !v.includes("@"), "can't be an email address"),
  })
  .partial()
  .strict()
  .refine((f) => !f.first_seen_from || !f.first_seen_to || f.first_seen_from <= f.first_seen_to, { message: "must be on or after first_seen_from", path: ["first_seen_to"] });

export type ExposureFilterSet = z.output<typeof exposureFilterSchema>;
export const FILTER_KEYS = ["threat", "verdict", "confidence", "status", "asset_kind", "asset", "tag", "criticality", "environment", "assignee", "deadline", "kev", "min_epss", "first_seen_from", "first_seen_to", "q"] as const satisfies ReadonlyArray<keyof ExposureFilterSet>;

export const EXPOSURE_SORTS = ["priority", "due", "first_seen", "asset"] as const;
export type ExposureSort = (typeof EXPOSURE_SORTS)[number];
export const EXPOSURE_GROUPS = ["threat", "asset", "owner", "tag"] as const;
export type ExposureGroup = (typeof EXPOSURE_GROUPS)[number];
/** The asset is always shown. */
export const EXPOSURE_COLUMNS_ALL = ["threat", "verdict", "confidence", "status", "priority", "owner", "deadline", "asset_kind", "tags", "criticality", "environment", "first_seen"] as const;
export type ExposureColumn = (typeof EXPOSURE_COLUMNS_ALL)[number];
export const DEFAULT_COLUMNS: ExposureColumn[] = ["threat", "verdict", "status", "priority", "owner", "deadline"];

export const SORT_LABELS: Record<ExposureSort, string> = { priority: "Priority", due: "Due date", first_seen: "First seen", asset: "Asset" };
export const GROUP_LABELS: Record<ExposureGroup, string> = { threat: "Threat", asset: "Asset", owner: "Owner", tag: "Tag" };
export const COLUMN_LABELS: Record<ExposureColumn, string> = {
  threat: "Threat",
  verdict: "Verdict",
  confidence: "Confidence",
  status: "Status",
  priority: "Priority",
  owner: "Owner",
  deadline: "Deadline",
  asset_kind: "Type",
  tags: "Tags",
  criticality: "Criticality",
  environment: "Environment",
  first_seen: "First seen",
};

// ---- Query strings ---------------------------------------------------------------------------

type RawQuery = Record<string, string | string[] | undefined>;
export type ParsedFilters = { ok: true; filters: ExposureFilterSet; sort: ExposureSort; group: ExposureGroup | null } | { ok: false; error: string };

const issueText = (error: z.ZodError): string => {
  const issue = error.issues[0];
  if (issue?.code === "unrecognized_keys") return `Unknown filter: ${issue.keys[0]}.`;
  return `${String(issue?.path[0] ?? "filter")}: ${issue?.message ?? "isn't valid"}`;
};

/** Parse an object that should be a filter set: a saved view's, or a request body's. */
export function parseFilters(raw: unknown): { ok: true; filters: ExposureFilterSet } | { ok: false; error: string } {
  const r = exposureFilterSchema.safeParse(raw ?? {});
  return r.success ? { ok: true, filters: r.data } : { ok: false, error: issueText(r.error) };
}

/**
 * Filters, sort and grouping from a query string. `other` names the route's
 * own parameters; anything else that isn't a filter is refused. An empty
 * value ("?kev=") is the same as leaving it out.
 */
export function parseExposureQuery(query: RawQuery, other: readonly string[] = []): ParsedFilters {
  const raw: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(query)) {
    if (k === "sort" || k === "group" || other.includes(k) || v === undefined || v === "") continue;
    // ?verdict=a&verdict=b,c
    raw[k] = Array.isArray(v) ? v.flatMap((x) => x.split(",")) : v;
  }
  const parsed = parseFilters(raw);
  if (!parsed.ok) return parsed;
  const sort = query.sort === undefined || query.sort === "" ? "priority" : query.sort;
  if (!(EXPOSURE_SORTS as readonly unknown[]).includes(sort)) return { ok: false, error: `sort: must be one of ${EXPOSURE_SORTS.join(", ")}` };
  const group = query.group === undefined || query.group === "" ? null : query.group;
  if (group !== null && !(EXPOSURE_GROUPS as readonly unknown[]).includes(group)) return { ok: false, error: `group: must be one of ${EXPOSURE_GROUPS.join(", ")}` };
  return { ok: true, filters: parsed.filters, sort: sort as ExposureSort, group: group as ExposureGroup | null };
}

/** The same filters as a query string, in a fixed order, so equal filters give equal URLs. */
export function filtersToParams(filters: ExposureFilterSet): URLSearchParams {
  const out = new URLSearchParams();
  for (const key of FILTER_KEYS) {
    const v = filters[key];
    if (v === undefined) continue;
    out.set(key, Array.isArray(v) ? v.join(",") : typeof v === "boolean" ? (v ? "yes" : "no") : String(v));
  }
  return out;
}

export const activeFilterCount = (filters: ExposureFilterSet): number => FILTER_KEYS.filter((k) => filters[k] !== undefined).length;

// ---- SQL ------------------------------------------------------------------------------------

const DAY_MS = 24 * 60 * 60 * 1000;
const escapeLike = (s: string) => s.replace(/[\\%_]/g, (c) => `\\${c}`);

/** What threat_exposure_matches() takes. "me" becomes whoever is looking, so a shared view follows its reader. */
export function toSqlFilters(filters: ExposureFilterSet, viewerId: string): Record<string, unknown> {
  const { status, assignee, first_seen_from, first_seen_to, q, ...same } = filters;
  const out: Record<string, unknown> = Object.fromEntries(Object.entries(same).filter(([, v]) => v !== undefined));
  if (status) out.status = storedStatuses(status);
  if (assignee) out.assignee = assignee === "me" ? viewerId : assignee;
  if (first_seen_from) out.first_seen_from = `${first_seen_from}T00:00:00Z`;
  if (first_seen_to) out.first_seen_to = new Date(Date.parse(`${first_seen_to}T00:00:00Z`) + DAY_MS).toISOString();
  if (q) out.q = `${escapeLike(q.toLowerCase())}%`;
  return out;
}

// ---- Views ------------------------------------------------------------------------------------

export type ViewSpec = { filters: ExposureFilterSet; sort: ExposureSort; group: ExposureGroup | null; columns: ExposureColumn[] };

/** The views every account starts with (§3.8). Not stored, so they can't be edited or go stale. */
export const STARTER_VIEWS: ReadonlyArray<{ key: string; name: string } & ViewSpec> = [
  { key: "mine", name: "My open items", filters: { assignee: "me", status: UNRESOLVED_WORK_STATUSES }, sort: "priority", group: null, columns: DEFAULT_COLUMNS },
  { key: "overdue", name: "Overdue", filters: { deadline: ["overdue"] }, sort: "due", group: null, columns: DEFAULT_COLUMNS },
  { key: "kev", name: "KEV only", filters: { verdict: ["exposed", "possibly_exposed"], status: UNRESOLVED_WORK_STATUSES, kev: true }, sort: "priority", group: null, columns: DEFAULT_COLUMNS },
  { key: "production", name: "Production", filters: { status: UNRESOLVED_WORK_STATUSES, environment: ["production"] }, sort: "priority", group: null, columns: [...DEFAULT_COLUMNS, "environment"] },
  { key: "couldnt-check", name: "Couldn't check", filters: { verdict: ["error"] }, sort: "asset", group: null, columns: ["threat", "verdict", "asset_kind", "first_seen"] },
];

// ---- Words --------------------------------------------------------------------------------------

export const CRITICALITY_LABELS: Record<(typeof CRITICALITIES)[number], string> = { high: "High", normal: "Normal", low: "Low" };
export const ENVIRONMENT_LABELS: Record<(typeof ENVIRONMENTS)[number] | "none", string> = { production: "Production", staging: "Staging", development: "Development", test: "Test", none: "Not set" };
export const DEADLINE_LABELS: Record<(typeof DEADLINES)[number], string> = { overdue: "Overdue", due_soon: "Due in 7 days", on_time: "On time" };
export const workStatusLabel = (s: FindingStatus): string => FINDING_STATUS_LABELS[s];

/** Names for the ids a filter can hold. A missing one reads as "unknown", never as no filter. */
export type FilterNames = { threats: ReadonlyMap<string, string>; tags: ReadonlyMap<string, string>; people: ReadonlyMap<string, string>; assets: ReadonlyMap<string, string> };

/** One chip per filter in use: "Verdict: Exposed, Possibly exposed". */
export function describeFilters(filters: ExposureFilterSet, names: FilterNames): Array<{ key: keyof ExposureFilterSet; text: string }> {
  const out: Array<{ key: keyof ExposureFilterSet; text: string }> = [];
  const add = (key: keyof ExposureFilterSet, label: string, values: string[]) => out.push({ key, text: `${label}: ${values.join(", ")}` });
  const f = filters;
  if (f.threat) add("threat", "Threat", f.threat.map((s) => names.threats.get(s) ?? s));
  if (f.verdict) add("verdict", "Verdict", f.verdict.map((v) => VERDICT_LABELS[v]));
  if (f.confidence) add("confidence", "Confidence", f.confidence.map((v) => CONFIDENCE_LABELS[v]));
  if (f.status) add("status", "Status", f.status.map(workStatusLabel));
  if (f.asset_kind) add("asset_kind", "Type", f.asset_kind.map((v) => ASSET_KIND_LABELS[v]));
  if (f.asset) add("asset", "Asset", [names.assets.get(f.asset) ?? "one asset"]);
  if (f.tag) add("tag", "Tag", f.tag.map((v) => (v === "none" ? "No tags" : names.tags.get(v) ?? "a deleted tag")));
  if (f.criticality) add("criticality", "Criticality", f.criticality.map((v) => CRITICALITY_LABELS[v]));
  if (f.environment) add("environment", "Environment", f.environment.map((v) => ENVIRONMENT_LABELS[v]));
  if (f.assignee) add("assignee", "Owner", [f.assignee === "me" ? "Me" : f.assignee === "unassigned" ? "Unassigned" : names.people.get(f.assignee) ?? "someone no longer on the team"]);
  if (f.deadline) add("deadline", "Deadline", f.deadline.map((v) => DEADLINE_LABELS[v]));
  if (f.kev !== undefined) out.push({ key: "kev", text: f.kev ? "KEV listed" : "Not KEV listed" });
  if (f.min_epss !== undefined) out.push({ key: "min_epss", text: `EPSS ${Math.round(f.min_epss * 100)}% or more` });
  if (f.first_seen_from) out.push({ key: "first_seen_from", text: `First seen from ${f.first_seen_from}` });
  if (f.first_seen_to) out.push({ key: "first_seen_to", text: `First seen to ${f.first_seen_to}` });
  if (f.q) out.push({ key: "q", text: `Asset starts with "${f.q}"` });
  return out;
}
