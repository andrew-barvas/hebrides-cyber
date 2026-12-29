// Saved views of the findings list (SC-22), stored beside the exposures list's
// (savedViews.ts has the rules). The values are the ones FindingsExplorer's
// filter bar uses, so opening a view just puts the bar back as it was.
import { z } from "zod";
import { WORK_STATUSES } from "./findingStatus";
import { SEVERITIES, TRIAGE_FILTERS, type TriageFilter } from "./findingsView";
import { EMPTY_FINDING_FILTERS, FINDING_LISTS, SEARCH_MAX, type FindingViewSpec } from "./findingViewSpec";
import { fitsFilters, viewSettings, viewStore } from "./savedViews";

const orAny = <T extends z.ZodType>(s: T) => z.union([z.literal(""), s]);

export const findingFilterSchema = z
  .object({
    site: z.string().max(253).default(""),
    severity: orAny(z.enum(SEVERITIES)).default(""),
    kev: z.boolean().default(false),
    epssMin: orAny(z.string().regex(/^(0(\.\d{1,4})?|1)$/, "must be between 0 and 1")).default(""),
    category: z.string().max(60).default(""),
    triage: z.enum(TRIAGE_FILTERS as [TriageFilter, ...TriageFilter[]]).default("open"),
    sla: z.enum(["", "breached", "due_soon", "on_track"]).default(""),
    minAgeDays: orAny(z.string().regex(/^\d{1,4}$/, "must be a number of days")).default(""),
    /** "me" is whoever opens the view. */
    assignee: z.union([z.enum(["", "me", "unassigned"]), z.uuid()]).default(""),
    status: z.enum(["", "open", ...WORK_STATUSES]).default(""),
    search: z.string().trim().max(SEARCH_MAX).default(""),
  })
  .strict();
const fields = { ...viewSettings, filters: findingFilterSchema.refine(fitsFilters, "too many values to save"), list: z.enum(FINDING_LISTS) };
export const findingViewCreateSchema = z.object({ ...fields, shared: fields.shared.default(false), is_default: fields.is_default.default(false) }).strict();
export const findingViewUpdateSchema = z
  .object(fields)
  .partial()
  .strict()
  .refine((v) => Object.keys(v).length > 0, { message: "Send something to change." });

export const { listViews, getView, createView, updateView, deleteView } = viewStore<FindingViewSpec>({
  scope: "findings",
  resource: "finding_view",
  toColumns: (v) => ({
    ...(v.filters !== undefined ? { filters: v.filters } : {}),
    ...(v.list !== undefined ? { sort: v.list === "priority" ? "priority" : "severity", group_by: v.list === "grouped" ? "check" : null } : {}),
  }),
  fromRow: (row) => {
    const parsed = findingFilterSchema.safeParse(row.filters);
    return {
      broken: parsed.success ? null : "One of its filters no longer exists.",
      spec: { filters: parsed.success ? parsed.data : EMPTY_FINDING_FILTERS, list: row.sort === "priority" ? "priority" : row.group_by === "check" ? "grouped" : "rows" },
    };
  },
});
