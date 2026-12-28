// Whether an engagement still takes notes and reasons. They are deleted with the
// evidence, so once that date has come a new one would go the same night.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";
import { evidenceDeleteDate } from "./engagementHandling";
import type { EngagementRow } from "./engagements";

export async function takesNotes(admin: SupabaseClient, engagement: EngagementRow, now = new Date()): Promise<Loaded<boolean>> {
  const { data, error } = await admin.from("engagements").select("evidence_retention_days").eq("id", engagement.id).maybeSingle();
  if (error || !data) return { ok: false, error: error ?? { message: "no engagement row" } };
  const date = evidenceDeleteDate(engagement, (data as { evidence_retention_days: number }).evidence_retention_days, now);
  return { ok: true, data: date === null || Date.parse(date) > now.getTime() };
}
