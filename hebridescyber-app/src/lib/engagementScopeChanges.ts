// What has changed in a test's scope since it was authorised, from the versions
// kept as it happened (migration 184). For the report and the API: only what
// changed and when, never who.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";

export const SCOPE_CHANGES = ["added", "put_back", "taken_out"] as const;
export type ScopeChange = { host: string; change: (typeof SCOPE_CHANGES)[number]; at: string };
export const SCOPE_CHANGE_LABEL: Record<ScopeChange["change"], string> = { added: "added", put_back: "put back", taken_out: "taken out" };

export async function loadScopeChanges(admin: SupabaseClient, engagementId: string): Promise<Loaded<ScopeChange[]>> {
  const { data, error } = await admin.from("engagement_scope_versions").select("version, kind, host, created_at").eq("engagement_id", engagementId).in("kind", [...SCOPE_CHANGES]).order("version", { ascending: true }).limit(1000);
  if (error) return { ok: false, error };
  return { ok: true, data: ((data ?? []) as Array<{ kind: ScopeChange["change"]; host: string; created_at: string }>).map((v) => ({ host: v.host, change: v.kind, at: v.created_at })) };
}
