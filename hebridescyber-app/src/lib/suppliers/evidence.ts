// What the supplier register says about the account, for a questionnaire's
// "Your suppliers" questions. Counts only: names are for the customer to give.
import { dueNow, reviewedThisYear, type Supplier } from "./types";

export type SupplierEvidence = {
  total: number;
  /** Reviewed in the last twelve months. */
  reviewed: number;
  /** The contract covers security and data protection. */
  covered: number;
  /** A review or a certificate needs attention now. */
  overdue: number;
  /** The newest review, or null when none is recorded. */
  lastReviewOn: string | null;
};

export type SupplierFacts = Pick<Supplier, "contract_terms" | "certificates" | "last_reviewed_on" | "next_review_on">;

/** Null when the register is empty: that says nothing about the account's suppliers. */
export function summariseSuppliers(rows: SupplierFacts[], today: string): SupplierEvidence | null {
  if (rows.length === 0) return null;
  return {
    total: rows.length,
    reviewed: rows.filter((r) => reviewedThisYear(r, today)).length,
    covered: rows.filter((r) => r.contract_terms === true).length,
    overdue: rows.filter((r) => dueNow(r, today).length > 0).length,
    lastReviewOn: rows.reduce<string | null>((d, r) => (r.last_reviewed_on && (!d || r.last_reviewed_on > d) ? r.last_reviewed_on : d), null),
  };
}
