// Sends an account's activity log to the monitoring systems (SIEMs) it has
// connected and asked to have it (siem_integrations.activity_from, migration
// 199). The same events, in the same words, as the activity page and
// /api/v1/activity. Off until the owner turns it on: the log names people.
//
// Run every 10 minutes by src/scripts/deliver-webhooks.ts. A connection's place
// in the log moves only after its system accepts a batch, so a failed send is
// repeated and an event can arrive twice, never not at all. Each has an id.
import type { SupabaseClient } from "@supabase/supabase-js";
import { ACTIVITY_SETTLE_SECONDS, loadActivitySince, readCursor, type ActivityRow } from "./activityLog";
import { isMissingSchemaError } from "./dbErrors";
import { readAllRows } from "./pagedRead";
import { planGates } from "./planAccess";
import { cefHeader, cefValue, oneLine, postToSiem, type SiemFormat } from "./siemIntegration";

const BATCH = 200;
/** Batches one connection may take in a run, so a long backlog can't hold up the rest. */
const MAX_BATCHES = 25;

type Connection = { id: string; owner: string; endpoint: string; auth_header: string | null; format: SiemFormat; activity_from: string; activity_cursor: string | null; failing_since: string | null };
export type ActivitySendSummary = { connections: number; sent: number; failing: number; errors: string[] };

const thing = (e: ActivityRow) => [e.resource_type, e.resource_id].filter(Boolean).join("/");

/** One request's worth: JSON as a list, CEF and LEEF as a line each. */
export function activityBody(format: SiemFormat, events: ActivityRow[]): string {
  if (format === "json") return JSON.stringify({ eventType: "activity", events });
  return events
    .map((e) => {
      const at = Date.parse(e.created_at);
      const what = oneLine(e.what);
      if (format === "cef") {
        const fields = [`rt=${at}`, `externalId=${e.id}`, `act=${cefValue(e.action)}`, e.actor_email && `suser=${cefValue(e.actor_email)}`, thing(e) && `cs1Label=resource cs1=${cefValue(thing(e))}`, `msg=${cefValue(what)}`];
        return `CEF:0|HebridesCyber|Activity|1.0|${cefHeader(e.action)}|${cefHeader(what)}|3|${fields.filter(Boolean).join(" ")}`;
      }
      const fields = [`devTime=${at}`, `externalId=${e.id}`, e.actor_email && `usrName=${oneLine(e.actor_email)}`, thing(e) && `resource=${oneLine(thing(e))}`, `msg=${what}`];
      return `LEEF:2.0|HebridesCyber|Activity|1.0|${cefHeader(e.action)}|${fields.filter(Boolean).join("\t")}`;
    })
    .join("\n");
}

export async function sendActivity(supabase: SupabaseClient, now: Date = new Date()): Promise<ActivitySendSummary> {
  const summary: ActivitySendSummary = { connections: 0, sent: 0, failing: 0, errors: [] };
  const read = await readAllRows<Connection>(() =>
    supabase.from("siem_integrations").select("id, owner, endpoint, auth_header, format, activity_from, activity_cursor, failing_since").eq("enabled", true).eq("type", "webhook").not("activity_from", "is", null)
  );
  if (!read.ok) return isMissingSchemaError(read.error) ? summary : { ...summary, errors: [`connections: ${read.error.message}`] };

  const gate = await planGates(supabase, [...new Set(read.rows.map((c) => c.owner))]);
  for (const c of read.rows) {
    const plan = gate(c.owner, "agency");
    if (plan === "error") summary.errors.push(`connection ${c.id}: the plan couldn't be read`);
    if (plan !== "ok") continue;
    summary.connections += 1;
    try {
      await sendOne(supabase, c, now, summary);
    } catch (err) {
      summary.errors.push(`connection ${c.id}: ${(err as Error).message}`);
    }
  }
  return summary;
}

async function sendOne(supabase: SupabaseClient, c: Connection, now: Date, summary: ActivitySendSummary): Promise<void> {
  const until = new Date(now.getTime() - ACTIVITY_SETTLE_SECONDS * 1000).toISOString();
  // Only while it still has the start we read: turning it off and on again
  // starts afresh, and an old place in the log mustn't come back.
  const save = async (patch: Record<string, unknown>) => {
    const { error } = await supabase.from("siem_integrations").update({ ...patch, updated_at: now.toISOString() }).eq("id", c.id).eq("activity_from", c.activity_from);
    if (error) throw new Error(`couldn't be saved: ${error.message}`);
  };
  let cursor = c.activity_cursor;
  for (let i = 0; i < MAX_BATCHES; i++) {
    const after = cursor ? readCursor(cursor) : null;
    if (cursor && !after) throw new Error("its place in the log couldn't be read");
    const page = await loadActivitySince(supabase, c.owner, { from: c.activity_from, until, limit: BATCH, after });
    if (!page.ok) throw new Error(page.error);
    if (page.rows.length === 0) return;
    const result = await postToSiem(c, activityBody(c.format, page.rows));
    if (!result.ok) {
      summary.failing += 1;
      await save({ last_error: result.error, failing_since: c.failing_since ?? now.toISOString() });
      return;
    }
    cursor = page.last;
    summary.sent += page.rows.length;
    await save({ activity_cursor: cursor, last_sent: now.toISOString(), last_error: null, failing_since: null });
    if (!page.more) return;
  }
}
