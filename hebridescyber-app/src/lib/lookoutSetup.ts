// The setup list a Lookout customer sees above their reports (LO-08). Each step
// ticks itself from what's already stored; null means it couldn't be read, which
// is said rather than shown as not done.
import type { SupabaseClient } from "@supabase/supabase-js";

export type SetupStep = { key: string; label: string; why: string; href: string; action: string; done: boolean | null };

const STEPS = [
  { key: "domain", label: "Prove you own your domain", why: "We only check sites their owner has confirmed.", href: "/dashboard/assets#domain-verification", action: "Verify a domain" },
  { key: "scan", label: "First check finished", why: "Your engineer starts from these results.", href: "/dashboard/scans#run-a-scan", action: "Run a check" },
  { key: "kit", label: "List your office kit", why: "Routers, firewalls and phones can't be seen from outside, so tell us what you have.", href: "/dashboard/cyber-essentials/kit", action: "Add office kit" },
] as const;

/** Reads as the signed-in customer, so row-level security decides what they see. */
export async function loadLookoutSetup(db: SupabaseClient): Promise<SetupStep[]> {
  const reads = await Promise.all([
    db.from("verifications").select("id").not("verified_at", "is", null).limit(1),
    db.from("scans").select("id").eq("status", "completed").limit(1),
    db.from("kit_items").select("id").limit(1),
  ]);
  return STEPS.map((step, i) => ({ ...step, done: reads[i].error ? null : (reads[i].data ?? []).length > 0 }));
}
