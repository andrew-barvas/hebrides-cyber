// Who may use /api/clients, and how a failure is answered. An account's own
// clients, or with ?account=<owner id> an agency's whose team the caller is on
// in a role that includes them (accountRights.ts).
import type { NextApiResponse } from "next";
import { z } from "zod";
import { rightsFor } from "./accountRights";
import { supabaseAdmin, type authenticateApiRequest } from "./apiAuth";
import { respondInternalError } from "./apiError";
import type { ClientFailure } from "./clients";
import { planGate } from "./planAccess";
import { accountRole } from "./teamAccess";

export const clientName = z.string().trim().min(1, "can't be empty").max(80, "must be 80 characters or fewer");

type Caller = Awaited<ReturnType<typeof authenticateApiRequest>>;

/** Whose clients this request is about, or null once the refusal has been sent. */
export async function clientsAccount(caller: NonNullable<Caller>, account: unknown, res: NextApiResponse): Promise<string | null> {
  if (account === undefined || account === "" || account === caller.ownerId) return caller.ownerId;
  if (caller.via !== "session") {
    res.status(403).json({ error: "Another account can only be opened from a logged-in session." });
    return null;
  }
  const id = z.string().uuid().safeParse(account);
  let role: string | null;
  try {
    role = id.success ? await accountRole(supabaseAdmin, caller.ownerId, id.data) : null;
  } catch (err) {
    respondInternalError(res, "clients", err as Error, { publicMessage: "Could not check your team. Try again." });
    return null;
  }
  if (id.success && rightsFor(role).clients) return id.data;
  if (role === null) res.status(404).json({ error: "No such account on your teams." });
  else res.status(403).json({ error: "Your team role doesn't include clients. Ask the account owner." });
  return null;
}

type Allowed = { /** Whose clients they are. */ ownerId: string; /** Who is asking. */ actorId: string; onPlan: boolean };

/**
 * The account to work on, or null once the refusal has been sent. Adding and
 * changing clients needs the Agency plan. `heldToo` lets in an owner who has
 * left it, to see and delete what we still hold: `onPlan` says which it is.
 * `ownerOnly` keeps a team member out.
 */
export async function requireAgency(caller: Caller, account: unknown, res: NextApiResponse, { heldToo = false, ownerOnly = false } = {}): Promise<Allowed | null> {
  if (!caller) {
    res.status(401).json({ error: "Missing or invalid Authorization header" });
    return null;
  }
  if (caller.via !== "session") {
    res.status(403).json({ error: "Clients are managed from the dashboard, not with an API key." });
    return null;
  }
  const actorId = caller.ownerId;
  const ownerId = await clientsAccount(caller, account, res);
  if (!ownerId) return null;
  if (ownerOnly && ownerId !== actorId) {
    res.status(403).json({ error: "Only the account owner can do that." });
    return null;
  }
  const gate = await planGate(supabaseAdmin, ownerId, "agency");
  if (gate === "ok") return { ownerId, actorId, onPlan: true };
  if (gate === "denied" && heldToo && ownerId === actorId) return { ownerId, actorId, onPlan: false };
  if (gate === "error") respondInternalError(res, "clients", { message: "plan check failed" }, { publicMessage: "Could not check your plan. Try again." });
  else res.status(403).json({ error: "Clients are part of the Agency plan.", code: "plan_required" });
  return null;
}

export function respondClientFailure(res: NextApiResponse, f: ClientFailure): void {
  if (f.status === 500) return respondInternalError(res, "clients", { message: f.error });
  res.status(f.status).json({ error: f.error });
}
