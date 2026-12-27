// The finished scans of a site that began before a given one, newest first: what
// an alert compares a new scan with. Only earlier ones, because two scans that
// overlap would otherwise each take the other for history, and neither would
// tell anyone. Throws when they can't be read.
import type { SupabaseClient } from "@supabase/supabase-js";
import { hostOf } from "./findingLifecycle";

export async function earlierScansOfSite(supabase: SupabaseClient, ownerId: string, scanId: string, host: string, limit: number): Promise<Array<{ id: string; target_url: string }>> {
  const self = await supabase.from("scans").select("created_at").eq("id", scanId).maybeSingle();
  if (self.error || !self.data) throw new Error(`could not load this scan: ${self.error?.message ?? "not found"}`);
  const { data, error } = await supabase
    .from("scans")
    .select("id, target_url, created_at")
    .eq("owner", ownerId)
    .eq("status", "completed")
    .neq("id", scanId)
    .lt("created_at", (self.data as { created_at: string }).created_at)
    .or(`target_url.ilike.*://${host},target_url.ilike.*://${host}/*,target_url.ilike.*://${host}:*`)
    .order("created_at", { ascending: false })
    .limit(limit);
  if (error) throw new Error(`could not load earlier scans: ${error.message}`);
  return ((data ?? []) as Array<{ id: string; target_url: string }>).filter((s) => hostOf(s.target_url) === host);
}
