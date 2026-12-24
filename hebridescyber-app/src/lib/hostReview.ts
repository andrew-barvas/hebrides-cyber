// Which found hosts the customer has accepted or rejected (migration 122), and
// what a scan may do with each:
//   candidate  passive checks only: certificate records, DNS, its certificate
//   accepted   checked as a website too
//   rejected   left out of everything
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { readAllRows } from "./pagedRead";

export type ReviewState = "candidate" | "accepted" | "rejected";
export type HostReview = { isRejected: (host: string) => boolean; isAccepted: (host: string) => boolean };

const key = (host: string) => host.trim().toLowerCase().replace(/\.$/, "");

/** Null when it couldn't be read: then no found host may be contacted, and none counts as clean. */
export async function loadHostReview(sb: SupabaseClient, ownerId: string): Promise<HostReview | null> {
  const read = await readAllRows<{ id: string; hostname: string; review_state: ReviewState }>(() =>
    sb.from("asset_inventory").select("id, hostname, review_state").eq("owner", ownerId).in("review_state", ["accepted", "rejected"])
  );
  if (!read.ok) {
    // Before migration 122 there is nothing to decide: every host is treated as it always was.
    if (isMissingSchemaError(read.error)) return { isRejected: () => false, isAccepted: () => true };
    console.error(`[hostReview] could not read the decisions for account ${ownerId}: ${read.error.message}`);
    return null;
  }
  const states = new Map(read.rows.map((r) => [key(r.hostname), r.review_state]));
  return { isRejected: (h) => states.get(key(h)) === "rejected", isAccepted: (h) => states.get(key(h)) === "accepted" };
}

export type DecideResult = { ok: true; hosts: string[] } | { ok: false; status: 404 | 409 | 500; error: string };
type Row = { id: string; owner: string; hostname: string; kind: string; review_state: ReviewState };

/** The hosts by id, all of one account. */
export async function loadReviewRows(sb: SupabaseClient, ids: string[]): Promise<{ ok: true; rows: Row[] } | { ok: false; error: string }> {
  const { data, error } = await sb.from("asset_inventory").select("id, owner, hostname, kind, review_state").in("id", ids);
  return error ? { ok: false, error: error.message } : { ok: true, rows: (data ?? []) as Row[] };
}

/** Records the decision, and keeps the asset register in step. The caller has checked who is asking. */
export async function decideHosts(sb: SupabaseClient, ownerId: string, rows: Row[], decision: "accepted" | "rejected", actorId: string, now = new Date()): Promise<DecideResult> {
  const nowIso = now.toISOString();
  if (decision === "rejected") {
    if (rows.some((r) => r.kind === "domain")) return { ok: false, status: 409, error: "A site you scan can't be rejected." };
    const monitored = await readAllRows<{ id: string; target_url: string }>(() => sb.from("monitored_targets").select("id, target_url").eq("owner", ownerId));
    if (!monitored.ok) return { ok: false, status: 500, error: monitored.error.message };
    const sites = new Set(monitored.rows.map((t) => (URL.canParse(t.target_url) ? key(new URL(t.target_url).hostname) : "")));
    const clash = rows.find((r) => sites.has(key(r.hostname)));
    if (clash) return { ok: false, status: 409, error: `${clash.hostname} is one of your monitored sites. Stop monitoring it first.` };
  }
  const ids = rows.map((r) => r.id);
  const { error } = await sb.from("asset_inventory").update({ review_state: decision }).eq("owner", ownerId).in("id", ids);
  if (error) return { ok: false, status: 500, error: error.message };
  if (decision === "rejected") {
    // No longer waiting to be announced, so the new-hostname alert can't pick it up.
    const known = await sb.from("asset_inventory").update({ notified_at: nowIso }).eq("owner", ownerId).in("id", ids).is("notified_at", null);
    if (known.error) return { ok: false, status: 500, error: known.error.message };
  }
  await syncRegister(sb, ownerId, rows, decision, actorId, nowIso);
  return { ok: true, hosts: rows.map((r) => r.hostname) };
}

/** Best effort: the register is a view of the inventory, and its history shows the decision. */
async function syncRegister(sb: SupabaseClient, ownerId: string, rows: Row[], decision: "accepted" | "rejected", actorId: string, nowIso: string): Promise<void> {
  try {
    // Accepting only brings back what a rejection retired, never an asset someone retired themselves.
    const from = new Set(rows.filter((r) => decision === "rejected" || r.review_state === "rejected").map((r) => key(r.hostname)));
    if (from.size === 0) return;
    const { data, error } = await sb.from("assets").select("id, status").eq("owner", ownerId).eq("kind", "web_host").in("asset_key", [...from]);
    if (error) throw new Error(error.message);
    const change = ((data ?? []) as Array<{ id: string; status: string }>).filter((a) => (a.status === "retired") === (decision === "accepted"));
    if (change.length === 0) return;
    const patch =
      decision === "rejected"
        ? { status: "retired", status_reason: null, status_changed_at: nowIso, retired_at: nowIso, retired_by: actorId, reappeared_at: null, updated_at: nowIso }
        : { status: "active", status_reason: "seen", status_changed_at: nowIso, retired_at: null, retired_by: null, reappeared_at: null, updated_at: nowIso };
    const saved = await sb.from("assets").update(patch).eq("owner", ownerId).in("id", change.map((a) => a.id));
    if (saved.error) throw new Error(saved.error.message);
    const events = await sb.from("asset_events").insert(
      change.map((a) => ({ asset_id: a.id, owner: ownerId, at: nowIso, kind: "status_changed", from_value: a.status, to_value: patch.status, actor: actorId, detail: { review: decision } }))
    );
    if (events.error) throw new Error(events.error.message);
  } catch (err) {
    console.error(`[hostReview] the asset register wasn't updated for account ${ownerId}: ${(err as Error).message}`);
  }
}
