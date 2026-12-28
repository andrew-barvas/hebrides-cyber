// Which Terms of Service are in force, and who has accepted them (migration 128).
//
// When /terms changes in a way people must agree to, change TERMS_VERSION: the
// page's date follows it, and everyone signed in is asked once (TermsPrompt).
// A correction that changes nothing for the reader leaves it alone.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "./audit";

/** The date the terms in force were last changed. */
export const TERMS_VERSION = "2026-12-18";

/** The same date as shown on /terms. */
export const TERMS_UPDATED = new Date(`${TERMS_VERSION}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

export type AcceptanceResult = { ok: true; recorded: boolean } | { ok: false; error: { message: string; code?: string } };

/**
 * Records that this person accepted the terms in force. Accepting the same
 * version again changes nothing, so the first time stands. The audit entry
 * keeps the history when a later version replaces it. Only the server can
 * write these columns: the browser may update just two others (migration 115).
 */
export async function recordTermsAcceptance(
  db: SupabaseClient,
  person: { id: string; email: string | null },
  where: "sign_up" | "prompt",
  now: Date = new Date(),
): Promise<AcceptanceResult> {
  const { data, error } = await db
    .from("users")
    .update({ terms_version: TERMS_VERSION, terms_accepted_at: now.toISOString() })
    .eq("id", person.id)
    .or(`terms_version.is.null,terms_version.neq.${TERMS_VERSION}`)
    .select("id");
  if (error) return { ok: false, error };
  const recorded = (data ?? []).length > 0;
  if (recorded) {
    await logAuditEvent(db, {
      actorId: person.id,
      actorEmail: person.email,
      ownerId: person.id,
      action: "account.terms_accepted",
      resourceType: "user",
      resourceId: person.id,
      metadata: { version: TERMS_VERSION, where },
    });
  }
  return { ok: true, recorded };
}
