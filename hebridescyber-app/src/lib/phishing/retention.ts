// Retention for phishing awareness (design §6.4, ⚑ D7: 12 months), run by
// src/scripts/cleanup-retention.ts.
//
// A campaign that ended more than 12 months ago keeps its aggregate summary
// (written here first if it has none, so trend lines survive) and loses its
// recipients, whose deletion cascades to their events. Training assignments
// completed or waived more than 12 months ago are deleted too.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { summariseCampaign, type EventRow, type RecipientRow } from "./results";

export const PHISHING_RETENTION_DAYS = 365;
const BATCH = 200;

export type RetentionOutcome = { ok: boolean; summarised: number; campaignsCleared: number; assignmentsDeleted: number; errors: string[] };

export async function applyPhishingRetention(sb: SupabaseClient, now: Date = new Date()): Promise<RetentionOutcome> {
  const cutoff = new Date(now.getTime() - PHISHING_RETENTION_DAYS * 24 * 60 * 60 * 1000).toISOString();
  const out: RetentionOutcome = { ok: true, summarised: 0, campaignsCleared: 0, assignmentsDeleted: 0, errors: [] };
  const fail = (what: string, message: string) => {
    out.ok = false;
    out.errors.push(`${what}: ${message}`);
  };

  const { data: campaigns, error } = await sb.from("phishing_campaigns").select("id, summary").lt("window_end", cutoff).limit(BATCH);
  if (error) {
    // Before migration 089 there is nothing to clean.
    if (isMissingSchemaError(error)) return out;
    fail("phishing_campaigns", error.message);
    return out;
  }

  for (const c of (campaigns ?? []) as Array<{ id: string; summary: unknown }>) {
    const { data: recipients, error: rErr } = await sb.from("phishing_recipients").select("id, department, delivery_status").eq("campaign_id", c.id);
    if (rErr) {
      fail(`recipients of ${c.id}`, rErr.message);
      continue;
    }
    if (!recipients?.length) continue;
    if (!c.summary) {
      const { data: events, error: eErr } = await sb.from("phishing_events").select("recipient_id, type").eq("campaign_id", c.id);
      if (eErr) {
        fail(`events of ${c.id}`, eErr.message);
        continue;
      }
      const summary = summariseCampaign(recipients as RecipientRow[], (events ?? []) as EventRow[]);
      const { error: uErr } = await sb.from("phishing_campaigns").update({ summary }).eq("id", c.id);
      if (uErr) {
        // Never delete the detail without the summary that replaces it.
        fail(`summary of ${c.id}`, uErr.message);
        continue;
      }
      out.summarised++;
    }
    const { error: dErr } = await sb.from("phishing_recipients").delete().eq("campaign_id", c.id);
    if (dErr) fail(`deleting recipients of ${c.id}`, dErr.message);
    else out.campaignsCleared++;
  }

  for (const column of ["completed_at", "waived_at"] as const) {
    const { data, error: aErr } = await sb.from("training_assignments").delete().lt(column, cutoff).select("id");
    if (aErr) fail(`training_assignments (${column})`, aErr.message);
    else out.assignmentsDeleted += data?.length ?? 0;
  }
  return out;
}
