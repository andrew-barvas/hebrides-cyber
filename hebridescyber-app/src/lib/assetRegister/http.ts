// Shared request plumbing for the register's routes: which account a request
// reads (its own, or ?account=<owner id> for a team member), the caller's
// role there, and the plan gate. Each route still authenticates itself.
import type { NextApiResponse } from "next";
import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import { respondInternalError } from "../apiError";
import { assetRegisterEnabled, assetRegisterGate, resolveRegisterRole, visibleKinds, type RegisterRole } from "./access";
import type { AssetKind } from "./keys";

export const REGISTER_EDIT_POLICY = { max: 120, windowSeconds: 60 * 60 };
export const REGISTER_READ_POLICY = { max: 600, windowSeconds: 60 * 60 };
export const REGISTER_EXPORT_POLICY = { max: 30, windowSeconds: 60 * 60 };

export type RegisterContext = { ownerId: string; role: RegisterRole; kinds: AssetKind[]; kindsComplete: boolean };

const accountSchema = z.string().uuid();

/**
 * Resolves the account, role, plan and visible kinds, answering the request
 * itself (and returning null) when any of them says no. The flag hides the
 * whole register API while it is off.
 */
export async function resolveRegisterContext(
  sb: SupabaseClient,
  res: NextApiResponse,
  route: string,
  callerId: string,
  account: unknown
): Promise<RegisterContext | null> {
  if (!assetRegisterEnabled()) {
    res.status(404).json({ error: "Not found" });
    return null;
  }
  let ownerId = callerId;
  if (account !== undefined && account !== "") {
    const parsed = accountSchema.safeParse(account);
    if (!parsed.success) {
      res.status(400).json({ error: "Invalid account." });
      return null;
    }
    ownerId = parsed.data;
  }
  const role = await resolveRegisterRole(sb, callerId, ownerId);
  if (role === "error") {
    respondInternalError(res, route, { message: "team lookup failed" }, { status: 503 });
    return null;
  }
  if (!role) {
    res.status(404).json({ error: "No such account on your teams." });
    return null;
  }
  const gate = await assetRegisterGate(sb, ownerId);
  if (gate === "error") {
    respondInternalError(res, route, { message: "plan lookup failed" }, { status: 503 });
    return null;
  }
  if (gate === "denied") {
    res.status(403).json({ error: "The asset register is on every paid plan." });
    return null;
  }
  const visible = await visibleKinds(sb, ownerId, role);
  return { ownerId, role, kinds: visible.kinds, kindsComplete: visible.complete };
}

export const firstQueryValue = (v: string | string[] | undefined): string | undefined => (Array.isArray(v) ? v[0] : v);
