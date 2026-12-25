// Saved views of the exposures list (docs/THREAT-WATCH.md §3.8, §4.5). Who
// may do what is in ../savedViews.ts, shared with the findings list.
import { z } from "zod";
import { fitsFilters, viewSettings, viewStore, type SavedViewBase } from "../savedViews";
import { EXPOSURE_COLUMNS_ALL, EXPOSURE_GROUPS, EXPOSURE_SORTS, exposureFilterSchema, parseFilters, type ViewSpec } from "./filters";

export { MAX_VIEWS_PER_PERSON, type ViewFailure, type ViewScope } from "../savedViews";
export const VIEW_SCOPE = "threat_exposures";

const fields = {
  ...viewSettings,
  filters: exposureFilterSchema.refine(fitsFilters, "too many values to save"),
  sort: z.enum(EXPOSURE_SORTS),
  group: z.enum(EXPOSURE_GROUPS).nullable(),
  columns: z
    .array(z.enum(EXPOSURE_COLUMNS_ALL))
    .min(1)
    .max(EXPOSURE_COLUMNS_ALL.length)
    .transform((v) => [...new Set(v)]),
};
export const viewCreateSchema = z.object({ ...fields, shared: fields.shared.default(false), is_default: fields.is_default.default(false) }).strict();
export const viewUpdateSchema = z
  .object(fields)
  .partial()
  .strict()
  .refine((v) => Object.keys(v).length > 0, { message: "Send something to change." });
export type ViewCreate = z.output<typeof viewCreateSchema>;
export type ViewUpdate = z.output<typeof viewUpdateSchema>;

export type SavedView = ViewSpec & SavedViewBase;

export const { listViews, getView, createView, updateView, deleteView } = viewStore<ViewSpec>({
  scope: VIEW_SCOPE,
  resource: "threat_view",
  toColumns: (v) => ({
    ...(v.filters !== undefined ? { filters: v.filters } : {}),
    ...(v.sort !== undefined ? { sort: v.sort } : {}),
    ...(v.group !== undefined ? { group_by: v.group } : {}),
    ...(v.columns !== undefined ? { columns: v.columns } : {}),
  }),
  fromRow: (row) => {
    const parsed = parseFilters(row.filters);
    const sort = EXPOSURE_SORTS.find((x) => x === row.sort);
    const group = row.group_by === null ? null : EXPOSURE_GROUPS.find((x) => x === row.group_by);
    return {
      broken: !parsed.ok ? parsed.error : sort && group !== undefined ? null : "Its sorting or grouping no longer exists.",
      spec: { filters: parsed.ok ? parsed.filters : {}, sort: sort ?? "priority", group: group ?? null, columns: EXPOSURE_COLUMNS_ALL.filter((c) => row.columns.includes(c)) },
    };
  },
});
