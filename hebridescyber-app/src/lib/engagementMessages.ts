// A private conversation between the customer and the testing team on one
// engagement (migration 114). An email says a message is waiting, never what it
// says, and only for the first one the other side hasn't read.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";

export const MAX_MESSAGES = 500;
export const MESSAGE_CHARS = 4000;
export type EngagementMessage = { id: string; from_team: boolean; body: string; created_at: string; read_at: string | null };

export async function listMessages(admin: SupabaseClient, engagementId: string): Promise<Loaded<EngagementMessage[]>> {
  const { data, error } = await admin.from("engagement_messages").select("id, from_team, body, created_at, read_at").eq("engagement_id", engagementId).order("created_at", { ascending: true }).limit(MAX_MESSAGES);
  return error ? { ok: false, error } : { ok: true, data: (data ?? []) as EngagementMessage[] };
}

export async function addMessage(admin: SupabaseClient, m: { engagementId: string; owner: string; author: string; fromTeam: boolean; body: string }): Promise<Loaded<string>> {
  const { data, error } = await admin.from("engagement_messages").insert({ engagement_id: m.engagementId, owner: m.owner, author: m.author, from_team: m.fromTeam, body: m.body, read_at: null }).select("id").single();
  return error ? { ok: false, error } : { ok: true, data: (data as { id: string }).id };
}

/** Marks what the other side wrote as read, up to the last message the reader was shown. */
export async function markRead(admin: SupabaseClient, engagementId: string, readerIsTeam: boolean, upTo: string): Promise<Loaded<null>> {
  const { error } = await admin.from("engagement_messages").update({ read_at: new Date().toISOString() }).eq("engagement_id", engagementId).eq("from_team", !readerIsTeam).is("read_at", null).lte("created_at", upTo);
  return error ? { ok: false, error } : { ok: true, data: null };
}
