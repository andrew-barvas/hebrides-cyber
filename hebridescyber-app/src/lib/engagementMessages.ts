// A private conversation between the customer and the testing team on one
// engagement (migration 114). An email says a message is waiting, never what it
// says, and only for the first one the other side hasn't read.
//
// A message can be about one finding (migration 167), held by its system and check
// because a finding's id changes each time a report is drafted.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import type { Loaded } from "./engagementProgress";

export const MAX_MESSAGES = 500;
export const MESSAGE_CHARS = 4000;
export type EngagementMessage = { id: string; from_team: boolean; body: string; created_at: string; read_at: string | null; about_host?: string | null; about_check_id?: string | null };
const COLUMNS = "id, from_team, body, created_at, read_at";

export async function listMessages(admin: SupabaseClient, engagementId: string): Promise<Loaded<EngagementMessage[]>> {
  const read = (columns: string) => admin.from("engagement_messages").select(columns).eq("engagement_id", engagementId).order("created_at", { ascending: true }).limit(MAX_MESSAGES);
  let { data, error } = await read(`${COLUMNS}, about_host, about_check_id`);
  // Before migration 167 a message couldn't name one, and the conversation must still open.
  if (isMissingSchemaError(error)) ({ data, error } = await read(COLUMNS));
  return error ? { ok: false, error } : { ok: true, data: (data ?? []) as unknown as EngagementMessage[] };
}

export async function addMessage(admin: SupabaseClient, m: { engagementId: string; owner: string; author: string; fromTeam: boolean; body: string; about?: { host: string; check_id: string } }): Promise<Loaded<string>> {
  const { data, error } = await admin.from("engagement_messages").insert({ engagement_id: m.engagementId, owner: m.owner, author: m.author, from_team: m.fromTeam, body: m.body, read_at: null, ...(m.about ? { about_host: m.about.host, about_check_id: m.about.check_id } : {}) }).select("id").single();
  return error ? { ok: false, error } : { ok: true, data: (data as { id: string }).id };
}

/** Marks what the other side wrote as read, up to the last message the reader was shown. */
export async function markRead(admin: SupabaseClient, engagementId: string, readerIsTeam: boolean, upTo: string): Promise<Loaded<null>> {
  const { error } = await admin.from("engagement_messages").update({ read_at: new Date().toISOString() }).eq("engagement_id", engagementId).eq("from_team", !readerIsTeam).is("read_at", null).lte("created_at", upTo);
  return error ? { ok: false, error } : { ok: true, data: null };
}
