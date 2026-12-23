// Single source of truth for the one-off audits: src/app/pricing/page.tsx shows
// them publicly, and the dashboard's "Request an audit" flow
// (src/pages/api/account/request-audit.ts) uses the same list.
//
// The £800 and £1,800 audits were withdrawn on 2026-12-23 because they promised
// manual penetration testing, which isn't offered until the owner's legal and
// insurance items are closed (OT-13, OT-51, OT-99).
//
// Each tier maps to the budget_range bucket contactOptions.ts already
// defines for it (see that file's header) — a request for one of these
// tiers is saved as an ordinary contact_enquiries row with that bucket set,
// so it shows up in the existing admin enquiries view with no schema change.
import type { BudgetRange } from "./contactOptions";

export const AUDIT_TIERS = [
  {
    id: "small",
    name: "Small Website Audit",
    price: "£300",
    desc: "Automated scan, headers & TLS checks, dependency scan, 1-page Security Score.",
    budgetRange: "under_300" as BudgetRange,
  },
] as const;

export type AuditTierId = (typeof AUDIT_TIERS)[number]["id"];

export function isAuditTierId(value: unknown): value is AuditTierId {
  return typeof value === "string" && AUDIT_TIERS.some((t) => t.id === value);
}

export function getAuditTier(id: AuditTierId) {
  return AUDIT_TIERS.find((t) => t.id === id)!;
}
