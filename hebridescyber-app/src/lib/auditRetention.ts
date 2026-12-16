// Audit log retention, run by src/scripts/cleanup-retention.ts. Entries hold
// who did what, so they can't be kept for ever.
import type { SupabaseClient } from "@supabase/supabase-js";

/** 12 months, the same as scan results. The owner's decision; /privacy doesn't state it yet. */
export const AUDIT_LOG_RETENTION_DAYS = 365;

export async function deleteOldAuditLogs(supabase: SupabaseClient, now: Date = new Date()): Promise<{ deleted: number; error: string | null }> {
  const cutoff = new Date(now.getTime() - AUDIT_LOG_RETENTION_DAYS * 24 * 60 * 60 * 1000).toISOString();
  // count, not .select(): PostgREST caps the rows it returns.
  const { count, error } = await supabase.from("audit_logs").delete({ count: "exact" }).lt("created_at", cutoff);
  return error ? { deleted: 0, error: error.message } : { deleted: count ?? 0, error: null };
}
