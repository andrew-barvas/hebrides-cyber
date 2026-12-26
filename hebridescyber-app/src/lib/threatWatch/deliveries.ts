// Drains the webhook delivery queue (docs/THREAT-WATCH.md §7.3, §10.4): run by
// src/scripts/deliver-webhooks.ts every 30 minutes and at the end of each
// Threat Watch run. Stops while THREAT_WATCH_ENABLED is off or the
// threat_watch.webhooks switch is off (queued rows wait). A delivery that runs
// out of retries is audited as webhook_delivery.dead.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent, type AuditEvent } from "../audit";
import { deliverDueWebhooks, type DeliverOptions, type DeliverySummary } from "../webhookQueue";
import { readThreatSwitches, threatWatchEnabled } from "./config";

export type DeliveryRunSummary = DeliverySummary & { skipped: string | null; batches: number };

export async function runWebhookDeliveries(
  supabase: SupabaseClient,
  opts: DeliverOptions & { maxBatches?: number; audit?: (s: SupabaseClient, e: AuditEvent) => Promise<void> } = {}
): Promise<DeliveryRunSummary> {
  const out: DeliveryRunSummary = { skipped: null, batches: 0, claimed: 0, succeeded: 0, retrying: 0, dead: 0, deadIds: [], errors: [] };
  if (!threatWatchEnabled()) return { ...out, skipped: "THREAT_WATCH_ENABLED is not true" };
  const off = await readThreatSwitches(supabase);
  if (off === null) return { ...out, skipped: "could not read the kill switches", errors: ["Could not read tool_kill_switches; not delivering."] };
  if (off.has("threat_watch.webhooks")) return { ...out, skipped: "the threat_watch.webhooks switch is off" };
  const audit = opts.audit ?? logAuditEvent;

  const maxBatches = opts.maxBatches ?? 10;
  while (out.batches < maxBatches) {
    const r = await deliverDueWebhooks(supabase, opts);
    out.batches++;
    out.claimed += r.claimed;
    out.succeeded += r.succeeded;
    out.retrying += r.retrying;
    out.dead += r.dead;
    out.deadIds.push(...r.deadIds);
    out.errors.push(...r.errors);
    for (const d of r.deadIds) {
      await audit(supabase, { actorId: null, ownerId: d.owner, action: "webhook_delivery.dead", resourceType: "webhook_delivery", resourceId: d.id, metadata: { source: "deliver-webhooks" } });
    }
    if (r.claimed < (opts.limit ?? 50) || r.errors.length > 0) break;
  }
  return out;
}
