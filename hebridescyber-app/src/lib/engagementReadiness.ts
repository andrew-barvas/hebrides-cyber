// What a customer sorts out before a penetration test (migration 170). Advice
// from NCSC and GOV.UK, and never a gate: the signed scope, the window and each
// system's authorisation decide whether anything may be tested.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { EngagementState } from "./exploitability/types";
import type { Loaded } from "./engagementProgress";

export const READINESS_NOTE_CHARS = 500;
export const READINESS_ITEMS = [
  { id: "backups", title: "Backups are recent, and someone has checked they restore", why: "Testing is careful, but it can still upset a system. You should be able to put it back." },
  { id: "suppliers", title: "Hosting and software suppliers have agreed", why: "Anyone else who runs a system in scope must agree in writing before it is tested." },
  { id: "contact", title: "Someone technical can be reached during testing", why: "If something looks wrong, we need a person who can act on it, not an inbox." },
  { id: "monitoring", title: "You've decided whether to tell your monitoring team", why: "Telling them avoids a false alarm. Not telling them shows whether they notice. Either is fine if it's deliberate." },
  { id: "accounts", title: "Test sign-ins are ready", why: "Add them under Passwords and keys, never in a message. Use accounts made for the test, one for each kind of user." },
  { id: "fragile", title: "You've told us about anything fragile or critical", why: "Old systems, busy hours and anything that must not stop. We can test those at a quiet time, or leave them out." },
  { id: "changes", title: "No big releases are planned during the test", why: "If a system changes half way through, part of the result is about something you no longer run." },
  { id: "personal_data", title: "We know where real personal data is", why: "So we can prove a problem without opening people's records. Test data is better where you have it." },
] as const;
export const READINESS_IDS = READINESS_ITEMS.map((i) => i.id) as [string, ...string[]];

export type ReadinessStatus = "todo" | "ready" | "not_needed";
export type ReadinessAnswer = { id: string; title: string; why: string; status: ReadinessStatus; note: string; answeredAt: string | null };

/** Getting ready is over once the testing is. */
export const readinessOpen = (state: EngagementState): boolean => state !== "reported" && state !== "closed" && state !== "aborted";

export async function loadReadiness(admin: SupabaseClient, engagementId: string): Promise<Loaded<ReadinessAnswer[]>> {
  const { data, error } = await admin.from("engagement_readiness").select("item, status, note, answered_at").eq("engagement_id", engagementId);
  if (error) return { ok: false, error };
  const answers = new Map(((data ?? []) as Array<{ item: string; status: ReadinessStatus; note: string; answered_at: string }>).map((r) => [r.item, r]));
  return {
    ok: true,
    data: READINESS_ITEMS.map((i) => {
      const a = answers.get(i.id);
      return { ...i, status: a?.status ?? "todo", note: a?.note ?? "", answeredAt: a?.answered_at ?? null };
    }),
  };
}

export async function answerReadiness(admin: SupabaseClient, a: { engagementId: string; owner: string; item: string; status: ReadinessStatus; note: string; by: string }): Promise<Loaded<null>> {
  const { error } =
    a.status === "todo"
      ? await admin.from("engagement_readiness").delete().eq("engagement_id", a.engagementId).eq("item", a.item)
      : await admin
          .from("engagement_readiness")
          .upsert({ engagement_id: a.engagementId, owner: a.owner, item: a.item, status: a.status, note: a.note, answered_by: a.by, answered_at: new Date().toISOString() }, { onConflict: "engagement_id,item" });
  return error ? { ok: false, error } : { ok: true, data: null };
}
