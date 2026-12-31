// Saved views of the asset register (docs/ASSET-REGISTER.md §18 phase 4),
// stored beside the exposures and findings lists' (../savedViews.ts has the
// rules). The values are the filter bar's own, so opening a view just puts the
// bar and the columns back as they were.
import { z } from "zod";
import { fitsFilters, viewSettings, viewStore } from "../savedViews";
import { CRITICALITIES, ENVIRONMENTS } from "../targetCriticality";
import { SORTS } from "./filters";
import { ASSET_KINDS } from "./keys";
import { OWNERSHIP_STATES } from "./ownershipState";
import { ASSET_STATUSES, SOURCE_KINDS } from "./sync";
import { DEFAULT_REGISTER_FILTERS, REGISTER_COLUMNS, type RegisterViewSpec } from "./viewSpec";

const orAny = <T extends z.ZodType>(s: T) => z.union([z.literal(""), s]).default("");

export const registerFilterSchema = z
  .object({
    kind: orAny(z.enum(ASSET_KINDS)),
    status: orAny(z.enum(ASSET_STATUSES)),
    criticality: orAny(z.enum(CRITICALITIES)),
    environment: orAny(z.enum([...ENVIRONMENTS, "none"] as const)),
    internet_facing: orAny(z.enum(["yes", "no", "unknown"])),
    ownership: orAny(z.enum(OWNERSHIP_STATES)),
    responsible: orAny(z.enum(["me", "unassigned"])),
    seen_by: orAny(z.enum(SOURCE_KINDS)),
    last_seen_before: orAny(z.iso.date("must be a date")),
    q: z.string().trim().max(100).default(""),
    sort: z.enum(SORTS).default("name"),
  })
  .strict();

const fields = {
  ...viewSettings,
  filters: registerFilterSchema.refine(fitsFilters, "too many values to save"),
  /** May be empty: the name is always shown. */
  columns: z.array(z.enum(REGISTER_COLUMNS)).max(REGISTER_COLUMNS.length),
};
export const registerViewCreateSchema = z.object({ ...fields, shared: fields.shared.default(false), is_default: fields.is_default.default(false) }).strict();
export const registerViewUpdateSchema = z
  .object(fields)
  .partial()
  .strict()
  .refine((v) => Object.keys(v).length > 0, { message: "Send something to change." });

export const { listViews, createView, updateView, deleteView } = viewStore<RegisterViewSpec>({
  scope: "assets",
  resource: "asset_view",
  toColumns: (v) => ({
    ...(v.filters !== undefined ? { filters: v.filters, sort: v.filters.sort } : {}),
    ...(v.columns !== undefined ? { columns: REGISTER_COLUMNS.filter((c) => v.columns?.includes(c)) } : {}),
  }),
  fromRow: (row) => {
    const parsed = registerFilterSchema.safeParse(row.filters);
    return {
      broken: parsed.success ? null : "One of its filters no longer exists.",
      spec: { filters: parsed.success ? parsed.data : DEFAULT_REGISTER_FILTERS, columns: REGISTER_COLUMNS.filter((c) => row.columns.includes(c)) },
    };
  },
});
