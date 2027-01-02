// The one row per account behind the Cyber Essentials page's cloud services and
// renewal date (ce_profiles, migration 211).
import type { PostgrestError, SupabaseClient } from "@supabase/supabase-js";
import type { CloudService } from "./ceCloudServices";
import { isMissingSchemaError } from "./dbErrors";

export type CeProfile = { cloudServices: CloudService[]; certificateExpiresOn: string | null };
/** `available: false` before the migration. Nothing saved yet reads as an empty profile. */
export type CeProfileRead = { ok: true; available: boolean; profile: CeProfile } | { ok: false; error: PostgrestError };

const EMPTY: CeProfile = { cloudServices: [], certificateExpiresOn: null };

export async function loadCeProfile(sb: SupabaseClient, ownerId: string): Promise<CeProfileRead> {
  const { data, error } = await sb.from("ce_profiles").select("cloud_services, certificate_expires_on").eq("owner", ownerId).maybeSingle();
  if (error) return isMissingSchemaError(error) ? { ok: true, available: false, profile: EMPTY } : { ok: false, error };
  const row = data as { cloud_services: CloudService[] | null; certificate_expires_on: string | null } | null;
  return { ok: true, available: true, profile: { cloudServices: row?.cloud_services ?? [], certificateExpiresOn: row?.certificate_expires_on ?? null } };
}
