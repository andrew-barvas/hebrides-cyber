// Removes sign-ins past their limit (signInAge.ts, migration 155), run nightly by
// src/scripts/cleanup-retention.ts. Everything already refuses them; without the
// row Supabase also stops renewing them or taking account changes from them.
import type { SupabaseClient } from "@supabase/supabase-js";

export async function deleteOldSignIns(supabase: SupabaseClient): Promise<{ deleted: number; error: string | null }> {
  const { data, error } = await supabase.rpc("delete_old_sign_ins");
  // PGRST202: no such function yet, before migration 155. Nothing to apply.
  if (error) return { deleted: 0, error: error.code === "PGRST202" ? null : error.message };
  return { deleted: typeof data === "number" ? data : 0, error: null };
}
