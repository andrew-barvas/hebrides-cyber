// Overdue-finding alerts on the day they fall due. sendSlaAlerts runs after a
// scan, so a site scanned weekly could hear up to a week late. This runs it
// daily for each monitored site with an open finding nobody has been told is
// overdue. A site the customer removed keeps its findings, but stays quiet.
import type { SupabaseClient } from "@supabase/supabase-js";
import { hostOf } from "./findingLifecycle";
import { readAllRows } from "./pagedRead";
import { planGates } from "./planAccess";
import { sendSlaAlerts } from "./slaAlerts";

export async function sendDailySlaAlerts(supabase: SupabaseClient, now = new Date(), send: typeof sendSlaAlerts = sendSlaAlerts): Promise<{ sites: number; errors: string[] }> {
  const errors: string[] = [];
  const [subs, admins] = await Promise.all([
    readAllRows<{ id: string; owner: string }>(() => supabase.from("subscriptions").select("id, owner").eq("status", "active")),
    readAllRows<{ id: string }>(() => supabase.from("users").select("id").eq("is_admin", true)),
  ]);
  const failed = !subs.ok ? subs.error : !admins.ok ? admins.error : null;
  if (!subs.ok || !admins.ok) throw new Error(`Could not read the accounts: ${failed?.message}`);
  const owners = [...new Set([...subs.rows.map((s) => s.owner), ...admins.rows.map((a) => a.id)])];
  let sites = 0;
  for (let i = 0; i < owners.length; i += 100) {
    const some = owners.slice(i, i + 100);
    const gate = await planGates(supabase, some);
    for (const owner of some) {
      const answer = gate(owner, "agency");
      if (answer === "error") errors.push("an account's plan could not be read");
      if (answer !== "ok") continue;
      const targets = await readAllRows<{ id: string; target_url: string }>(() => supabase.from("monitored_targets").select("id, target_url").eq("owner", owner));
      if (!targets.ok) {
        errors.push("an account's sites could not be read");
        continue;
      }
      const monitored = new Set(targets.rows.map((t) => hostOf(t.target_url)));
      const open = await readAllRows<{ id: string; target_host: string }>(() => supabase.from("finding_lifecycle").select("id, target_host").eq("owner", owner).is("resolved_at", null).is("sla_breach_notified_at", null));
      if (!open.ok) {
        errors.push("an account's findings could not be read");
        continue;
      }
      for (const host of new Set(open.rows.map((r) => r.target_host))) {
        if (!monitored.has(host)) continue;
        errors.push(...(await send(supabase, owner, host, now)));
        sites++;
      }
    }
  }
  return { sites, errors };
}
