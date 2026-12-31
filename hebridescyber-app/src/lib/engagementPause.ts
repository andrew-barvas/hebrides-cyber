// Pausing a test and restarting it (migration 195). A pause holds testing and
// changes nothing else: authorisations stand, and no date moves. Lifting one gives
// no permission: every check in checkScope is still made before anything runs.
//
// The customer's pause and ours are separate. Testing runs only when neither is
// set, and neither side can lift the other's.
import type { SupabaseClient } from "@supabase/supabase-js";
import { ENGAGEMENT_COLUMNS, failure, type EngagementResult, type EngagementRow } from "./engagements";
import { isTestable } from "./engagementPauseRules";

export type PauseSide = "customer" | "team";
export type PauseOutcome = { outcome: "done" | "no_change"; engagement: EngagementRow } | { outcome: "not_running"; engagement: EngagementRow };

const RUNNING = ["authorised", "in_window"];

/** Writes only while the test is authorised or running, and only what isn't already so. `seen`: lift only the pause made then, not a newer one. */
async function change(admin: SupabaseClient, id: string, side: PauseSide, to: { at: string; reason: string | null } | null, seen?: string): Promise<EngagementResult<PauseOutcome>> {
  const column = `${side}_paused_at`;
  const q = admin
    .from("engagements")
    .update({ [column]: to?.at ?? null, [`${side}_pause_reason`]: to?.reason ?? null })
    .eq("id", id)
    .in("state", RUNNING);
  const written = await (to ? q.is(column, null) : seen ? q.eq(column, seen) : q.not(column, "is", null)).select(ENGAGEMENT_COLUMNS).maybeSingle();
  if (written.error) return failure(written.error);
  if (written.data) return { status: "ok", data: { outcome: "done", engagement: written.data as unknown as EngagementRow } };
  const now = await admin.from("engagements").select(ENGAGEMENT_COLUMNS).eq("id", id).maybeSingle();
  if (now.error) return failure(now.error);
  if (!now.data) return { status: "not_found" };
  const engagement = now.data as unknown as EngagementRow;
  return { status: "ok", data: { outcome: isTestable(engagement.state) ? "no_change" : "not_running", engagement } };
}

export const pauseTesting = (admin: SupabaseClient, id: string, side: PauseSide, reason: string | null, now = new Date()) => change(admin, id, side, { at: now.toISOString(), reason });
export const liftPause = (admin: SupabaseClient, id: string, side: PauseSide, seen?: string) => change(admin, id, side, null, seen);
