// Retests (migration 112): the customer asks for findings from a published
// report to be checked again, and the analyst records what they saw. Records
// only: nothing here sends traffic or starts a scan.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";
import type { RetestResultKind } from "./engagementReportRules";
import { isDomainVerifiedByOwner } from "./ownership";

export type RetestItem = { item_id: string; result: RetestResultKind | null; note: string; host: string; title: string; severity: string };
export type Retest = {
  id: string;
  status: "requested" | "done" | "declined" | "cancelled";
  customer_note: string;
  authorised_by_name: string;
  authorised_by_role: string;
  authorised_text: string;
  authorised_until: string;
  requested_at: string;
  tested_at: string | null;
  /** When we plan to test again. Null until a date is set. */
  planned_for: string | null;
  answer: string;
  answered_at: string | null;
  items: RetestItem[];
};
export type RetestResult = { itemId: string; result: RetestResultKind; note: string };

const COLUMNS = "id, status, customer_note, authorised_by_name, authorised_by_role, authorised_text, authorised_until, requested_at, tested_at, planned_for, answer, answered_at";

/** Every retest of the engagement, newest first, with its findings named. */
export async function loadRetests(admin: SupabaseClient, engagementId: string): Promise<Loaded<Retest[]>> {
  const { data, error } = await admin.from("engagement_retests").select(COLUMNS).eq("engagement_id", engagementId).order("requested_at", { ascending: false });
  if (error) return { ok: false, error };
  const retests = (data ?? []) as Array<Omit<Retest, "items">>;
  if (retests.length === 0) return { ok: true, data: [] };
  const links = await admin.from("engagement_retest_items").select("retest_id, item_id, result, note").in("retest_id", retests.map((r) => r.id));
  if (links.error) return { ok: false, error: links.error };
  const rows = (links.data ?? []) as Array<{ retest_id: string; item_id: string; result: RetestItem["result"]; note: string }>;
  const items = await admin.from("engagement_report_items").select("id, host, title, severity").in("id", [...new Set(rows.map((r) => r.item_id))]);
  if (items.error) return { ok: false, error: items.error };
  const byId = new Map(((items.data ?? []) as Array<{ id: string; host: string; title: string; severity: string }>).map((i) => [i.id, i]));
  return {
    ok: true,
    data: retests.map((r) => ({
      ...r,
      items: rows
        .filter((x) => x.retest_id === r.id)
        .map(({ item_id, result, note }) => {
          const item = byId.get(item_id);
          return { item_id, result, note, host: item?.host ?? "", title: item?.title ?? "", severity: item?.severity ?? "info" };
        }),
    })),
  };
}

export type RetestRequest = { engagementId: string; owner: string; callerId: string; itemIds: string[]; note: string; name: string; role: string; permission: string; until: string; now: string };

/** Stores a request. `conflict` when another one is already open. */
export async function requestRetest(admin: SupabaseClient, r: RetestRequest): Promise<Loaded<string> | { ok: false; conflict: true }> {
  const { data, error } = await admin
    .from("engagement_retests")
    .insert({
      engagement_id: r.engagementId,
      owner: r.owner,
      requested_by: r.callerId,
      customer_note: r.note,
      authorised_by_name: r.name,
      authorised_by_role: r.role,
      authorised_text: r.permission,
      authorised_until: r.until,
      requested_at: r.now,
    })
    .select("id")
    .single();
  if (error?.code === "23505") return { ok: false, conflict: true };
  if (error) return { ok: false, error };
  const id = (data as { id: string }).id;
  const links = await admin.from("engagement_retest_items").insert(r.itemIds.map((itemId) => ({ retest_id: id, item_id: itemId })));
  if (links.error) {
    // A request with no findings would use up the customer's retest for nothing.
    await admin.from("engagement_retests").delete().eq("id", id);
    return { ok: false, error: links.error };
  }
  return { ok: true, data: id };
}

/**
 * Records every finding's result and copies it to the report, all or nothing
 * (record_engagement_retest). False when the customer cancelled it, or stopped
 * the engagement, meanwhile.
 */
export async function recordRetest(admin: SupabaseClient, retest: Pick<Retest, "id" | "status">, results: RetestResult[], by: { adminId: string; testedAt: string; answer: string }): Promise<Loaded<boolean>> {
  const { data, error } = await admin.rpc("record_engagement_retest", {
    p_retest_id: retest.id,
    p_from: retest.status,
    p_results: results.map((r) => ({ item_id: r.itemId, result: r.result, note: r.note })),
    p_by: by.adminId,
    p_tested_at: by.testedAt,
    p_answer: by.answer,
  });
  return error ? { ok: false, error } : { ok: true, data: data === true };
}

/** Sets or clears the date we plan to test again. False when the request isn't open any more. */
export async function planRetest(admin: SupabaseClient, engagementId: string, retestId: string, plannedFor: string | null): Promise<Loaded<boolean>> {
  const { data, error } = await admin.from("engagement_retests").update({ planned_for: plannedFor }).eq("id", retestId).eq("engagement_id", engagementId).eq("status", "requested").select("id").maybeSingle();
  return error ? { ok: false, error } : { ok: true, data: Boolean(data) };
}

/** The systems whose owner can no longer be shown to control them: nobody should test these. */
export async function unprovedHosts(admin: SupabaseClient, owner: string, hosts: readonly string[]): Promise<string[]> {
  const proved = await Promise.all(hosts.map((h) => isDomainVerifiedByOwner(admin, owner, `https://${h}/`)));
  return hosts.filter((_, i) => !proved[i]);
}

/** Closes an open request without testing. False when it wasn't open any more. */
export async function closeRetest(admin: SupabaseClient, engagementId: string, retestId: string, to: "cancelled" | "declined", by: string, answer = ""): Promise<Loaded<boolean>> {
  const { data, error } = await admin
    .from("engagement_retests")
    .update({ status: to, answer, answered_by: by, answered_at: new Date().toISOString() })
    .eq("id", retestId)
    .eq("engagement_id", engagementId)
    .eq("status", "requested")
    .select("id")
    .maybeSingle();
  if (error) return { ok: false, error };
  return { ok: true, data: Boolean(data) };
}

/** Why a published report can't change any more: others already rely on it. Null when it can. */
export async function reportReliedOn(admin: SupabaseClient, engagementId: string): Promise<Loaded<string | null>> {
  const [retests, letters] = await Promise.all([
    admin.from("engagement_retests").select("id").eq("engagement_id", engagementId).limit(1),
    admin.from("engagement_letters").select("id").eq("engagement_id", engagementId).is("withdrawn_at", null).limit(1),
  ]);
  const error = retests.error ?? letters.error;
  if (error) return { ok: false, error };
  if (retests.data?.length) return { ok: true, data: "The customer has asked for a retest of this report, so it can't be changed. Record what you find through the retest." };
  if (letters.data?.length) return { ok: true, data: "A testing letter has been issued from this report. Withdraw the letter before changing the report." };
  return { ok: true, data: null };
}
