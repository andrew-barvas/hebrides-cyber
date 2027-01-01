// Turning a request for a test into an engagement: by an admin, or by the customer
// accepting a quote. Either way it is an ordinary `booked` engagement, which
// starts nothing: every later step has its own checks.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "./audit";
import { moveRequest, type EngagementRequest } from "./engagementRequests";
import { applyScopeChanges } from "./engagements";

type Booking = {
  requestId: string;
  /** Who is booking it. */
  actorId: string;
  /** The admin who set the details, for the check that two people authorise a test. */
  createdBy: string | null;
  reference: string;
  scanProfile: "safe" | "exposure" | "offensive";
  /** Only this account's request. */
  owner?: string;
  /** In place of the systems on the request. */
  systems?: string[];
};
export type Booked = { status: "booked"; request: EngagementRequest; engagementId: string; notAdded: string[] } | { status: "gone" } | { status: "reference_used"; reopened: boolean } | { status: "error"; message: string; reopened: boolean };

export async function bookRequest(admin: SupabaseClient, b: Booking): Promise<Booked> {
  // Claimed first, so it can't be booked twice. Handed back if booking fails.
  const claimed = await moveRequest(admin, b.requestId, "open", { answered_at: new Date().toISOString(), answered_by: b.actorId, status: "booked" }, b.owner);
  if (!claimed.ok) return { status: "error", message: claimed.error.message, reopened: true };
  if (!claimed.data) return { status: "gone" };
  const request = claimed.data;
  const { owner, organisation } = request;
  const systems = b.systems ?? request.systems;
  const { data, error } = await admin.from("engagements").insert({ owner, reference: b.reference, scan_profile: b.scanProfile, customer_name: organisation, created_by: b.createdBy }).select("id").single();
  if (error || !data) {
    const back = await moveRequest(admin, b.requestId, "booked", { status: "open", answered_at: null, answered_by: null });
    const reopened = back.ok && Boolean(back.data);
    return error?.code === "23505" ? { status: "reference_used", reopened } : { status: "error", message: error?.message ?? "Could not book the engagement", reopened };
  }
  const { id } = data as { id: string };
  const linked = await moveRequest(admin, b.requestId, "booked", { engagement_id: id });
  if (!linked.ok) console.error("[engagement-booking] could not link the engagement:", linked.error.message);
  await logAuditEvent(admin, { actorId: b.actorId, ownerId: owner, action: "engagement.created", resourceType: "engagement", resourceId: id, metadata: { reference: b.reference, owner, request_id: b.requestId } });
  await logAuditEvent(admin, { actorId: b.actorId, ownerId: owner, action: "engagement_request.booked", resourceType: "engagement_request", resourceId: b.requestId, metadata: { engagement_id: id } });
  // The engagement exists from here, so a problem adding systems is reported, not failed.
  const scope = await applyScopeChanges(admin, { id, owner }, b.actorId, { add: systems.map((host) => ({ host, included: true })), remove: [] });
  const added = scope.status === "ok" ? scope.data.added.map((a) => a.host) : [];
  return { status: "booked", request, engagementId: id, notAdded: systems.filter((s) => !added.includes(s)) };
}
