// Who may use /api/clients, and how a failure is answered.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "./apiAuth";
import { respondInternalError } from "./apiError";
import type { ClientFailure } from "./clients";
import { planGate } from "./planAccess";

export const clientName = z.string().trim().min(1, "can't be empty").max(80, "must be 80 characters or fewer");

/** The signed-in account's id, or null once the refusal has been sent. */
export async function requireAgency(req: NextApiRequest, res: NextApiResponse): Promise<string | null> {
  const caller = await authenticateApiRequest(req);
  if (!caller) {
    res.status(401).json({ error: "Missing or invalid Authorization header" });
    return null;
  }
  if (caller.via !== "session") {
    res.status(403).json({ error: "Clients are managed from the dashboard, not with an API key." });
    return null;
  }
  const gate = await planGate(supabaseAdmin, caller.ownerId, "agency");
  if (gate === "ok") return caller.ownerId;
  if (gate === "error") respondInternalError(res, "clients", { message: "plan check failed" }, { publicMessage: "Could not check your plan. Try again." });
  else res.status(403).json({ error: "Clients are part of the Agency plan.", code: "plan_required" });
  return null;
}

export function respondClientFailure(res: NextApiResponse, f: ClientFailure): void {
  if (f.status === 500) return respondInternalError(res, "clients", { message: f.error });
  res.status(f.status).json({ error: f.error });
}
