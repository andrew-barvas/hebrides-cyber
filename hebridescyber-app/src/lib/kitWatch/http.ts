// Shared by the /api/kit-watch routes: the plan gate and the item fields.
import type { NextApiResponse } from "next";
import { z } from "zod";
import { supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { planGate } from "@/lib/planAccess";
import { KIT_WATCH_TIER } from "./job";

/** A trimmed optional string; "" and null both become null (clear the field). */
export const optionalText = (max: number) =>
  z
    .string()
    .trim()
    .max(max, `must be ${max} characters or fewer`)
    .optional()
    .nullable()
    .transform((v) => (v ? v : null));

export const itemFields = {
  label: optionalText(80),
  model: optionalText(60),
  version: optionalText(60),
  notes: optionalText(500),
  quantity: z.number().int().min(1).max(10000).optional(),
};

/** Answers 403/500 itself and returns false when the caller may not use Kit Watch. */
export async function kitWatchGate(res: NextApiResponse, route: string, ownerId: string): Promise<boolean> {
  const gate = await planGate(supabaseAdmin, ownerId, KIT_WATCH_TIER);
  if (gate === "error") {
    respondInternalError(res, route, { message: "plan lookup failed" }, { publicMessage: "Could not check your plan. Try again." });
    return false;
  }
  if (gate === "denied") {
    res.status(403).json({ error: "Kit Watch is on the Pro plan and above.", code: "plan_required" });
    return false;
  }
  return true;
}
