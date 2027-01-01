// The email domains a team takes people from (migration 205). An empty list
// means anyone, as it was before there was a list.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";

export const MAX_INVITE_DOMAINS = 10;

/** Whether this address is at one of them, exactly: a list with example.com doesn't cover mail.example.com. */
export function invitable(email: string, domains: readonly string[]): boolean {
  if (domains.length === 0) return true;
  const at = email.lastIndexOf("@");
  return at > 0 && domains.includes(email.slice(at + 1).trim().toLowerCase());
}

/** Throws when they can't be read: that isn't "anyone". */
export async function readInviteDomains(db: SupabaseClient, teamId: string): Promise<string[]> {
  const { data, error } = await db.from("teams").select("invite_domains").eq("id", teamId).maybeSingle();
  if (error) {
    if (isMissingSchemaError(error)) return []; // before migration 205
    throw new Error(error.message);
  }
  return (data as { invite_domains?: string[] } | null)?.invite_domains ?? [];
}
