// What the register list can be filtered by, and what a saved view of it
// holds. Kept apart from views.ts because the page needs these values, and
// that file brings the server's code with it.
import type { SavedViewBase } from "../savedViews";
import type { AssetKind } from "./keys";
import type { OwnershipState } from "./ownershipState";
import type { AssetStatus, SourceKind } from "./sync";

/** The filter bar's own values: "" is "any". */
export type RegisterFilters = {
  kind: AssetKind | "";
  status: AssetStatus | "";
  criticality: "low" | "normal" | "high" | "";
  environment: "production" | "staging" | "development" | "test" | "none" | "";
  internet_facing: "yes" | "no" | "unknown" | "";
  ownership: OwnershipState | "";
  /** "me" is whoever opens the view. */
  responsible: "me" | "unassigned" | "";
  seen_by: SourceKind | "";
  last_seen_before: string;
  q: string;
  sort: "name" | "criticality" | "last_seen";
};

export const DEFAULT_REGISTER_FILTERS: RegisterFilters = {
  kind: "",
  status: "",
  criticality: "",
  environment: "",
  internet_facing: "",
  ownership: "",
  responsible: "",
  seen_by: "",
  last_seen_before: "",
  q: "",
  sort: "name",
};

/** The columns beside the name, in the order they're shown. */
export const REGISTER_COLUMNS = ["kind", "responsible", "criticality", "environment", "internet", "ownership", "status", "findings", "last_seen", "last_test", "seen_by"] as const;
export type RegisterColumn = (typeof REGISTER_COLUMNS)[number];

export type RegisterViewSpec = { filters: RegisterFilters; columns: RegisterColumn[] };
export type SavedRegisterView = RegisterViewSpec & SavedViewBase;

const starter = (key: string, name: string, filters: Partial<RegisterFilters>) => ({ key, name, filters: { ...DEFAULT_REGISTER_FILTERS, ...filters }, columns: [...REGISTER_COLUMNS] });
export const STARTER_REGISTER_VIEWS = [
  starter("mine", "Mine", { responsible: "me" }),
  starter("unassigned", "Nobody looks after these", { responsible: "unassigned" }),
  starter("high", "High criticality", { criticality: "high" }),
  starter("internet", "Open to the internet", { internet_facing: "yes", sort: "criticality" }),
  starter("unknown", "Not seen recently", { status: "unknown", sort: "last_seen" }),
];
