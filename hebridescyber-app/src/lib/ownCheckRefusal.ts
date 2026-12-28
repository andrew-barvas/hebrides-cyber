// A finding from a customer's own check (customChecks.ts) can only be rechecked
// while its template still exists and is switched on. Asked before a recheck is
// queued: the scan would run and could only answer "not checked".
import type { SupabaseClient } from "@supabase/supabase-js";
import { customTemplateOf } from "./extendedToolCheckIds";

/** Why that check can't be rerun, or a null refusal when it can (and for every other finding). */
export async function ownCheckRefusal(sb: SupabaseClient, ownerId: string, checkId: string): Promise<{ refusal: string | null; error: { message: string } | null }> {
  const template = customTemplateOf(checkId);
  if (template === null) return { refusal: null, error: null };
  const { data, error } = await sb.from("custom_nuclei_templates").select("enabled").eq("owner", ownerId).eq("template_id", template).maybeSingle();
  if (error) return { refusal: null, error };
  if (!data) return { refusal: "The custom check that found this has been deleted, so it can't be rechecked.", error: null };
  return { refusal: data.enabled ? null : "The custom check that found this is switched off. Switch it on to recheck this.", error: null };
}
