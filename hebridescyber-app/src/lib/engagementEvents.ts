// Webhook events about an engagement (docs/EXPLOIT-API.md). Exploit isn't
// launched: they are left out of docs/API.md until it is.
//
//   engagement.finding_confirmed  once per finding
//   engagement.report_published   each time it is published, so a corrected
//                                 report counts as news, as the email alert does
//   engagement.retest_recorded    once per retest. A correction isn't sent again
//
// An event says what happened, the reference, a finding's severity and where to
// sign in. Like our emails (engagementNotify.ts) it never carries a finding's
// title, its evidence or a system's name.
//
// They go through the delivery queue (webhookQueue.ts). None of these throws: a
// webhook never fails the analyst's action. What they log names no engagement.
import type { SupabaseClient } from "@supabase/supabase-js";
import { engagementUrl } from "./engagementNotify";
import { saveForSure } from "./saveForSure";
import type { EngagementEventType } from "./threatWatch/alertRouting";
import { enqueueWebhookEvent, eventIdFor } from "./webhookQueue";

type Engagement = { id: string; owner: string; reference: string };

async function queue(admin: SupabaseClient, e: Engagement, type: EngagementEventType, about: string, more: Record<string, unknown> = {}): Promise<void> {
  try {
    const id = eventIdFor(`${type}:${about}`);
    const body = { id, event: type, created_at: new Date().toISOString(), data: { engagement_id: e.id, reference: e.reference, ...more, links: { engagement: engagementUrl(e.id) } } };
    // Nothing sends this again later, so it is worth three tries. The id keeps a repeat from being queued twice.
    await saveForSure(type, async () => {
      const { error } = await enqueueWebhookEvent(admin, e.owner, { id, type, body });
      return { error: error ? { message: error } : null };
    });
  } catch {
    console.error(`[engagement-events] ${type} for ${about} could not be queued`);
  }
}

export const queueFindingConfirmed = (admin: SupabaseClient, e: Engagement, findingId: string, severity: string) => queue(admin, e, "engagement.finding_confirmed", `finding ${findingId}`, { severity });
export const queueReportPublished = (admin: SupabaseClient, e: Engagement, reportId: string, publishedAt: string) => queue(admin, e, "engagement.report_published", `report ${reportId} at ${publishedAt}`);
export const queueRetestRecorded = (admin: SupabaseClient, e: Engagement, retestId: string) => queue(admin, e, "engagement.retest_recorded", `retest ${retestId}`);
