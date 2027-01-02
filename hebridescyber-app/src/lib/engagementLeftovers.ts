// What we added to a customer's systems during a test, such as a test account or
// an uploaded file, and what became of it (migration 217).
//
//   - Our side records it, and marks it removed or asks the customer to remove it.
//     A tester can't ask: what the customer is asked to do comes from an admin.
//   - The customer sees all of it, and says when they have removed what we asked.
//   - A report can't be published while anything is still there with nobody asked
//     to remove it (engagementReportCheck.ts). The report keeps the list as it stood.
//   - It only records what people did. Nothing here touches a customer's system,
//     and an empty list means nothing was recorded, never that nothing was added.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";

export const LEFTOVER_KINDS = { account: "Test account", file: "Uploaded file", data: "Test data", setting: "Changed setting", other: "Something else" } as const;
export type LeftoverKind = keyof typeof LEFTOVER_KINDS;
export const LEFTOVER_KIND_IDS = Object.keys(LEFTOVER_KINDS) as [LeftoverKind, ...LeftoverKind[]];
export type LeftoverStatus = "there" | "asked" | "removed" | "customer_removed";
export const MAX_LEFTOVERS = 200;
export const MAX_WHAT = 300;
export const MAX_HOW = 1000;

export type Leftover = { id: string; host: string; kind: LeftoverKind; what: string; how_to_remove: string; status: LeftoverStatus; status_at: string; created_at: string };
/** One line of the list a published report keeps. */
export type LeftBehind = Pick<Leftover, "host" | "kind" | "what" | "status" | "status_at">;

// Never who on our side recorded it: the customer reads this too.
const COLUMNS = "id, host, kind, what, how_to_remove, status, status_at, created_at";

/** Oldest first. */
export async function loadLeftovers(admin: SupabaseClient, engagementId: string): Promise<Loaded<Leftover[]>> {
  const { data, error } = await admin.from("engagement_leftovers").select(COLUMNS).eq("engagement_id", engagementId).order("created_at", { ascending: true }).limit(MAX_LEFTOVERS);
  return error ? { ok: false, error } : { ok: true, data: (data ?? []) as Leftover[] };
}

export async function addLeftover(admin: SupabaseClient, engagement: { id: string; owner: string }, by: string, added: Pick<Leftover, "host" | "kind" | "what" | "how_to_remove">): Promise<Loaded<string>> {
  const { data, error } = await admin.from("engagement_leftovers").insert({ ...added, engagement_id: engagement.id, owner: engagement.owner, created_by: by }).select("id").single();
  return error ? { ok: false, error } : { ok: true, data: (data as { id: string }).id };
}

/** Moves one on, only from a state it may leave. What kind it was, or null when it had already moved or isn't there. */
export async function moveLeftover(admin: SupabaseClient, engagementId: string, id: string, from: readonly LeftoverStatus[], to: LeftoverStatus, howToRemove?: string): Promise<Loaded<LeftoverKind | null>> {
  const { data, error } = await admin
    .from("engagement_leftovers")
    .update({ status: to, status_at: new Date().toISOString(), ...(howToRemove !== undefined ? { how_to_remove: howToRemove } : {}) })
    .eq("id", id)
    .eq("engagement_id", engagementId)
    .in("status", [...from])
    .select("kind")
    .maybeSingle();
  return error ? { ok: false, error } : { ok: true, data: (data as { kind: LeftoverKind } | null)?.kind ?? null };
}

/** For one recorded by mistake. Not for one already removed: that is part of the record. */
export async function deleteLeftover(admin: SupabaseClient, engagementId: string, id: string): Promise<Loaded<LeftoverKind | null>> {
  const { data, error } = await admin.from("engagement_leftovers").delete().eq("id", id).eq("engagement_id", engagementId).eq("status", "there").select("kind").maybeSingle();
  return error ? { ok: false, error } : { ok: true, data: (data as { kind: LeftoverKind } | null)?.kind ?? null };
}

/** What the report keeps. Null, not an empty list, so no report says nothing was left. */
export function leftBehind(list: readonly Leftover[]): LeftBehind[] | null {
  return list.length === 0 ? null : list.map(({ host, kind, what, status, status_at }) => ({ host, kind, what, status, status_at }));
}

const day = (at: string) => new Date(at).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "Europe/London" });

/** What became of one, in the words the customer reads. */
export function leftoverOutcome(l: Pick<Leftover, "status" | "status_at">): string {
  if (l.status === "removed") return `We removed it on ${day(l.status_at)}.`;
  if (l.status === "customer_removed") return `You told us you removed it on ${day(l.status_at)}.`;
  if (l.status === "asked") return `We asked you to remove it on ${day(l.status_at)}.`;
  return "Still there. We'll remove it, or ask you to.";
}

/** The report's list, a line for each. */
export function leftBehindText(list: readonly LeftBehind[] | null | undefined): string[] {
  return (list ?? []).map((l) => `${LEFTOVER_KINDS[l.kind]} on ${l.host}: ${l.what}${/[.!?]$/.test(l.what) ? "" : "."} ${leftoverOutcome(l)}`);
}
