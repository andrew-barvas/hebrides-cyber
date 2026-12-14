// Whose findings a request is about, for the finding workflow routes
// (/api/findings/status, /comments, /board). Without `account` it is the
// caller's own. With `?account=<owner id>` (session only, as GET
// /api/findings) it is a team owner's: any team member may read, and the
// acting roles (admin, developer — teamAccess.ts) may also change a status
// or comment.
import type { SupabaseClient } from "@supabase/supabase-js";
import { callerCanActFor, callerCanView } from "./teamAccess";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type FindingAccount = { ok: true; ownerId: string; canAct: boolean } | { ok: false; status: number; error: string };

export async function resolveFindingAccount(
  supabaseAdmin: SupabaseClient,
  caller: { ownerId: string; via: string },
  account: unknown,
  need: "view" | "act"
): Promise<FindingAccount> {
  const requested = typeof account === "string" ? account.trim().toLowerCase() : "";
  if (!requested || requested === caller.ownerId) return { ok: true, ownerId: caller.ownerId, canAct: true };
  if (caller.via !== "session") return { ok: false, status: 403, error: "Another account's findings can only be used from a logged-in session." };
  if (!UUID.test(requested)) return { ok: false, status: 400, error: "account: must be an account id" };
  if (!(await callerCanView(supabaseAdmin, caller.ownerId, requested))) return { ok: false, status: 404, error: "No such account on your teams." };
  const canAct = await callerCanActFor(supabaseAdmin, caller.ownerId, requested);
  if (need === "act" && !canAct) return { ok: false, status: 403, error: "Your team role can read these findings but not change them." };
  return { ok: true, ownerId: requested, canAct };
}
