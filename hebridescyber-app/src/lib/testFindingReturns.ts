// Tells a customer when something a retest showed fixed is seen again
// (testFindingWatch.ts says how we know). Run daily by send-due-reminders.ts.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { notifyOwner } from "./engagementNotify";
import { chunk, readAllRows } from "./pagedRead";
import { loadTestFindings } from "./workList";

type Open = { id: string; engagement_id: string; host: string; check_id: string };
const keyOf = (r: { engagement_id: string; host: string; check_id: string }) => `${r.engagement_id} ${r.host} ${r.check_id}`;

/**
 * Emails each customer once when something a retest showed fixed is seen again
 * (migration 144 records it). Errors name no customer: the job's log is public.
 */
export async function alertReturnedFindings(sb: SupabaseClient, now: Date = new Date()): Promise<{ accounts: number; returned: number; sent: number; errors: string[] }> {
  const engagements = await readAllRows<{ id: string; owner: string }>(() => sb.from("engagements").select("id, owner").in("state", ["reported", "closed"]));
  if (!engagements.ok) throw new Error(`Could not read the engagements: ${engagements.error.message}`);
  const owners = [...new Set(engagements.rows.map((e) => e.owner))];
  const out = { accounts: owners.length, returned: 0, sent: 0, errors: [] as string[] };

  for (const owner of owners) {
    try {
      const back = (await loadTestFindings(sb, owner)).filter((f) => f.watched?.state === "returned").map((f) => ({ engagement_id: f.engagementId, host: f.host, check_id: f.check_id, seen_at: f.watched!.at }));
      out.returned += back.length;
      const told = await readAllRows<Open>(() => sb.from("engagement_finding_returns").select("id, engagement_id, host, check_id").eq("owner", owner).is("cleared_at", null));
      if (!told.ok) {
        if (isMissingSchemaError(told.error)) continue;
        throw new Error(told.error.message);
      }
      const still = new Set(back.map(keyOf));
      const gone = told.rows.filter((r) => !still.has(keyOf(r))).map((r) => r.id);
      for (const ids of chunk(gone)) {
        const { error } = await sb.from("engagement_finding_returns").update({ cleared_at: now.toISOString() }).in("id", ids);
        if (error) throw new Error(error.message);
      }
      const known = new Set(told.rows.map(keyOf));
      const fresh = back.filter((r) => !known.has(keyOf(r)));
      if (fresh.length === 0) continue;
      // Recorded before the email, so two runs can't both send it; taken back if it doesn't go.
      const { data, error } = await sb.from("engagement_finding_returns").insert(fresh.map((r) => ({ owner, ...r }))).select("id");
      if (error) throw new Error(error.message);
      const many = fresh.length > 1;
      const sent = await notifyOwner(
        sb,
        owner,
        many ? `${fresh.length} fixed weaknesses may be back` : "A fixed weakness may be back",
        `Your regular scan has seen ${many ? `${fresh.length} weaknesses` : "a weakness"} again that we found in your penetration test, and that a retest showed was fixed. A new release or a restored backup can bring one back. We have put ${many ? "them" : "it"} back on your work list, where you can see which ${many ? "they are" : "it is"}.`,
        "/dashboard/work",
        "Open your work list",
      );
      if (sent) {
        out.sent++;
        continue;
      }
      out.errors.push("an email about a returned finding wasn't sent");
      const undo = await sb.from("engagement_finding_returns").delete().in("id", ((data ?? []) as Array<{ id: string }>).map((r) => r.id));
      if (undo.error) throw new Error(`a returned finding is marked as told when it wasn't: ${undo.error.message}`);
    } catch (err) {
      out.errors.push((err as Error).message);
    }
  }
  return out;
}
