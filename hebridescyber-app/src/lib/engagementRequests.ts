// A customer asking for an Exploit engagement (migration 114). A request is only
// a request: it holds what they'd like tested and can't authorise, schedule or
// start anything. Booking one makes an ordinary `booked` engagement, which still
// needs proof of every domain, a contract, rules of engagement and the rest.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";

/** Off unless "true": Exploit isn't open for requests until the owner says so (OT-13, OT-51). */
export const requestsEnabled = (env: Record<string, string | undefined> = process.env): boolean => env.EXPLOIT_REQUESTS_ENABLED === "true";

export const MAX_SYSTEMS = 50;
/** Asking, cancelling and asking again emails our team each time, so it is limited. */
export const MAX_REQUESTS_A_DAY = 3;
export const REQUEST_LABEL = { open: "Waiting for our answer", booked: "Booked", declined: "Not going ahead", cancelled: "Cancelled" } as const;

export type EngagementRequest = {
  id: string;
  owner: string;
  status: keyof typeof REQUEST_LABEL;
  organisation: string;
  systems: string[];
  goal: string;
  timing: string;
  answer: string;
  engagement_id: string | null;
  created_at: string;
};
const COLUMNS = "id, owner, status, organisation, systems, goal, timing, answer, engagement_id, created_at";

export async function listRequests(admin: SupabaseClient, which: { owner: string } | { status: "open" }): Promise<Loaded<EngagementRequest[]>> {
  let q = admin.from("engagement_requests").select(COLUMNS);
  q = "owner" in which ? q.eq("owner", which.owner).order("created_at", { ascending: false }).limit(20) : q.eq("status", which.status).order("created_at", { ascending: true }).limit(200);
  const { data, error } = await q;
  return error ? { ok: false, error } : { ok: true, data: (data ?? []) as EngagementRequest[] };
}

/** Moves a request on, only if it is still in `from`. Null when it has moved already. */
export async function moveRequest(admin: SupabaseClient, id: string, from: EngagementRequest["status"], changes: Record<string, unknown>, owner?: string): Promise<Loaded<EngagementRequest | null>> {
  let q = admin.from("engagement_requests").update(changes).eq("id", id).eq("status", from);
  if (owner) q = q.eq("owner", owner);
  const { data, error } = await q.select(COLUMNS).maybeSingle();
  return error ? { ok: false, error } : { ok: true, data: data as EngagementRequest | null };
}
