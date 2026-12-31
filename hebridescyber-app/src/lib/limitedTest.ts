// Which test with a speed limit (migration 193) covers a system right now. The
// worker asks before a run starts, to hold it to the speed and to keep to one run
// at a time, and again while it runs, in case the limit was lowered.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";

export type LimitedTest = { engagementId: string; perSecond: number; /** Every system in the test. */ hosts: string[] };
export type LimitedTestRead = { ok: true; test: LimitedTest | null } | { ok: false };

type Row = { id: string; window_start: string | null; window_end: string | null; max_requests_per_second: number | null };

/** The slowest one, should a system be in two. Never throws: `ok: false` means we can't tell, so nothing may be sent. */
export async function limitedTestOn(admin: SupabaseClient, owner: string, host: string, now = new Date()): Promise<LimitedTestRead> {
  const { data, error } = await admin.from("engagements").select("id, window_start, window_end, max_requests_per_second").eq("owner", owner).in("state", ["authorised", "in_window"]);
  // The column arrives with the feature: without it there can be no limit.
  if (error) return isMissingSchemaError(error) ? { ok: true, test: null } : { ok: false };
  const open = ((data ?? []) as Row[])
    .filter((e) => e.max_requests_per_second && e.window_start && e.window_end && Date.parse(e.window_start) <= now.getTime() && now.getTime() < Date.parse(e.window_end))
    .sort((a, b) => a.max_requests_per_second! - b.max_requests_per_second!);
  for (const e of open) {
    const scope = await admin.from("engagement_scope_hosts").select("host").eq("engagement_id", e.id).eq("included", true).is("removed_at", null);
    if (scope.error) return { ok: false };
    const hosts = ((scope.data ?? []) as Array<{ host: string }>).map((h) => h.host.toLowerCase());
    if (hosts.includes(host.toLowerCase())) return { ok: true, test: { engagementId: e.id, perSecond: e.max_requests_per_second!, hosts } };
  }
  return { ok: true, test: null };
}
