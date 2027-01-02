// Shared by the /api/suppliers routes: the plan gate, and what a supplier can hold.
import type { NextApiResponse } from "next";
import { z } from "zod";
import { supabaseAdmin } from "../apiAuth";
import { respondInternalError } from "../apiError";
import { planGate } from "../planAccess";
import { IMPORTANCES, MAX_CERTIFICATES, REACHES } from "./types";

export const NOT_ENABLED = "The supplier register isn't enabled on this server yet (database migration 217 pending).";
export const SUPPLIER_COLUMNS = "id, name, service, reaches, importance, contract_terms, certificates, notes, last_reviewed_on, review_every_months, next_review_on";

const text = (max: number) =>
  z
    .string()
    .trim()
    .max(max, `must be ${max} characters or fewer`)
    .nullable()
    .transform((v) => v || null);
const date = z.iso.date("must be a date, like 2027-03-31");

const fields = {
  name: z.string().trim().min(1, "is needed").max(120, "must be 120 characters or fewer"),
  service: text(200),
  reaches: z.array(z.enum(REACHES)).max(REACHES.length).transform((v) => [...new Set(v)]),
  importance: z.enum(IMPORTANCES),
  contract_terms: z.boolean().nullable(),
  certificates: z.array(z.strictObject({ name: z.string().trim().min(1, "is needed").max(80, "must be 80 characters or fewer"), expiresOn: date.nullable() })).max(MAX_CERTIFICATES),
  notes: text(1000),
  // A day's grace, for a customer whose clock is ahead of ours.
  last_reviewed_on: date.refine((d) => Date.parse(d) <= Date.now() + 86_400_000, "can't be in the future").nullable(),
  review_every_months: z.number().int().min(1).max(36).nullable(),
};

/** Anything left out takes the column's default. */
export const createSchema = z.strictObject(fields).partial().required({ name: true });
/** Only what is sent changes. */
export const changeSchema = z.strictObject(fields).partial().refine((b) => Object.keys(b).length > 0, "nothing to change");

/** Answers for itself and returns false when the caller's plan doesn't have it. */
export async function supplierGate(res: NextApiResponse, route: string, ownerId: string): Promise<boolean> {
  const gate = await planGate(supabaseAdmin, ownerId, "pro");
  if (gate === "error") respondInternalError(res, route, { message: "plan lookup failed" }, { publicMessage: "Could not check your plan. Try again." });
  else if (gate === "denied") res.status(403).json({ error: "The supplier register is on the Pro plan and above.", code: "plan_required" });
  return gate === "ok";
}
