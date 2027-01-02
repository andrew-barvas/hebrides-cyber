// The supplier register (migration 220). Client-safe: the screen uses it too.
//
// It is the customer's own record of who they rely on. We never score a supplier
// or say one is safe: we only count what the customer wrote down.

export const REACHES = ["personal_data", "payment_data", "business_data", "systems", "premises"] as const;
export type Reach = (typeof REACHES)[number];
export const REACH_LABELS: Record<Reach, string> = {
  personal_data: "Personal data",
  payment_data: "Payment data",
  business_data: "Confidential business data",
  systems: "Our systems or network",
  premises: "Our premises",
};

export const IMPORTANCES = ["high", "medium", "low"] as const;
export type Importance = (typeof IMPORTANCES)[number];
export const IMPORTANCE_LABELS: Record<Importance, string> = {
  high: "High: we stop without them",
  medium: "Medium: we could manage for a few days",
  low: "Low: easily replaced",
};

/** How often a supplier is reviewed, in months. */
export const REVIEW_MONTHS = [3, 6, 12, 24] as const;
export const MAX_SUPPLIERS = 500;
export const MAX_CERTIFICATES = 10;
/** A certificate is worth chasing this long before it runs out. */
export const CERTIFICATE_NOTICE_DAYS = 30;

export type SupplierCertificate = { name: string; expiresOn: string | null };
export type Supplier = {
  id: string;
  name: string;
  service: string | null;
  reaches: Reach[];
  importance: Importance;
  contract_terms: boolean | null;
  certificates: SupplierCertificate[];
  notes: string | null;
  last_reviewed_on: string | null;
  review_every_months: number | null;
  next_review_on: string | null;
};

const DAY_MS = 86_400_000;
const addDays = (date: string, days: number) => new Date(Date.parse(`${date}T00:00:00Z`) + days * DAY_MS).toISOString().slice(0, 10);

/** A date as people write it: "3 March 2027". */
export const written = (date: string) => new Date(`${date}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

/** One thing to do about a supplier, and the day it becomes worth doing. */
export type Due = { on: string; text: string };

/** What needs doing about a supplier by `today`, earliest first. */
export function dueNow(s: Pick<Supplier, "certificates" | "next_review_on">, today: string): Due[] {
  const due: Due[] = [];
  if (s.next_review_on && s.next_review_on <= today) due.push({ on: s.next_review_on, text: `Review due ${written(s.next_review_on)}` });
  for (const c of s.certificates) {
    if (!c.expiresOn) continue;
    const from = addDays(c.expiresOn, -CERTIFICATE_NOTICE_DAYS);
    // A certificate counts on the day it runs out.
    if (from <= today) due.push({ on: from, text: `${c.name} ${c.expiresOn < today ? "ran" : "runs"} out on ${written(c.expiresOn)}` });
  }
  return due.sort((a, b) => a.on.localeCompare(b.on));
}

/** Was this supplier reviewed in the twelve months up to `today`? */
export function reviewedThisYear(s: Pick<Supplier, "last_reviewed_on">, today: string): boolean {
  return s.last_reviewed_on !== null && s.last_reviewed_on >= addDays(today, -365);
}
