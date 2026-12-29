// The shared half of the emails about devices: whose plan still includes the
// agent, one account at a time, so one that fails doesn't stop the rest.
import type { SupabaseClient } from "@supabase/supabase-js";
import { planGates } from "../planAccess";
import { forPublicLog } from "../publicLog";
import { DEVICE_AGENT_TIER } from "./access";

/** Errors name no customer or device: the job's log is public. */
export async function forEachEntitledOwner<T extends { owner: string }>(supabase: SupabaseClient, devices: readonly T[], errors: string[], tell: (owner: string, devices: T[]) => Promise<void>): Promise<void> {
  const byOwner = new Map<string, T[]>();
  for (const d of devices) byOwner.set(d.owner, [...(byOwner.get(d.owner) ?? []), d]);
  const owners = [...byOwner.keys()];
  for (let i = 0; i < owners.length; i += 100) {
    const some = owners.slice(i, i + 100);
    const gate = await planGates(supabase, some);
    for (const owner of some) {
      const answer = gate(owner, DEVICE_AGENT_TIER);
      if (answer === "error") errors.push("an account's plan could not be read");
      if (answer !== "ok") continue;
      try {
        await tell(owner, byOwner.get(owner)!);
      } catch (err) {
        errors.push(forPublicLog((err as Error).message));
      }
    }
  }
}
