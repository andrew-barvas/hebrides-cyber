// Reads and writes for the tests under each area of an engagement
// (engagement_checklist, migration 164). Before that migration nothing can have
// been recorded, so it reads as empty; any other failed read is a failure.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import type { ChecklistRow } from "./engagementChecklist";
import type { Loaded } from "./engagementProgress";

export type StoredTest = ChecklistRow & { updated_at: string; updated_by: string | null };

export async function loadChecklist(admin: SupabaseClient, engagementId: string): Promise<Loaded<StoredTest[]>> {
  const { data, error } = await admin.from("engagement_checklist").select("test_id, status, reason, note, updated_at, updated_by").eq("engagement_id", engagementId);
  if (error && !isMissingSchemaError(error)) return { ok: false, error };
  return { ok: true, data: (data ?? []) as StoredTest[] };
}

export async function saveChecklist(admin: SupabaseClient, engagementId: string, actorId: string, rows: readonly ChecklistRow[]): Promise<Loaded<null>> {
  const now = new Date().toISOString();
  const { error } = await admin
    .from("engagement_checklist")
    .upsert(rows.map((r) => ({ engagement_id: engagementId, test_id: r.test_id, status: r.status, reason: r.reason, note: r.note, updated_by: actorId, updated_at: now })), { onConflict: "engagement_id,test_id" });
  return error ? { ok: false, error } : { ok: true, data: null };
}
