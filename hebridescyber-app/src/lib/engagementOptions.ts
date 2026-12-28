// Which accounts are offered the engagement scope and webhook events. Before
// Exploit is launched, only one that has an engagement. Anyone else is refused in
// the words used for a value that doesn't exist, so the answer advertises nothing.
import type { NextApiResponse } from "next";
import type { SupabaseClient } from "@supabase/supabase-js";
import { respondInternalError } from "./apiError";
import { exploitLaunched } from "./exploitLaunch";

export async function hasEngagement(admin: SupabaseClient, owner: string): Promise<{ ok: true; data: boolean } | { ok: false; error: { message: string } }> {
  const { data, error } = await admin.from("engagements").select("id").eq("owner", owner).limit(1);
  return error ? { ok: false, error } : { ok: true, data: ((data ?? []) as unknown[]).length > 0 };
}

/** The message zod gives for a value that isn't one of `values`. */
export const notOneOf = (values: readonly string[]): string => `Invalid option: expected one of ${values.map((v) => `"${v}"`).join("|")}`;

/** True when every choice is on offer to this account. Otherwise an answer has been sent. */
export async function choicesOffered(res: NextApiResponse, route: string, admin: SupabaseClient, owner: string, field: string, chosen: readonly string[], published: readonly string[]): Promise<boolean> {
  const at = chosen.findIndex((c) => !published.includes(c));
  if (at === -1) return true;
  const known = await hasEngagement(admin, owner);
  if (!known.ok) {
    respondInternalError(res, route, known.error, { publicMessage: "Could not save your choices. Try again." });
    return false;
  }
  if (known.data) return true;
  res.status(400).json({ error: `${field}.${at}: ${notOneOf(published)}` });
  return false;
}

/** For the list the key and webhook screens load. Nothing at all is said to an account that isn't offered them. */
export async function engagementOptions(admin: SupabaseClient, owner: string, route: string): Promise<{ engagement_options?: true }> {
  if (exploitLaunched()) return { engagement_options: true };
  const known = await hasEngagement(admin, owner);
  // The list itself is still right, and revoking a key can't wait for this.
  if (!known.ok) console.error(`[${route}] could not tell whether the account has an engagement:`, known.error.message);
  return known.ok && known.data ? { engagement_options: true } : {};
}
