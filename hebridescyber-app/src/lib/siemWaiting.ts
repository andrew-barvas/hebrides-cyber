// Events a customer's monitoring system (SIEM) didn't accept when they happened
// (siem_waiting, migration 212): sent again, oldest first, until it does or they
// are 7 days old. And telling the owner when a connection keeps failing, since a
// quiet monitoring system reads as good news.
//
// Run every 10 minutes by src/scripts/deliver-webhooks.ts. An event goes only
// after their system has accepted it, so it can arrive twice. Each has an id.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { recordNotice } from "./notices";
import { readAllRows } from "./pagedRead";
import { planGates } from "./planAccess";
import { sendPlainEmail } from "./plainEmail";
import { SIEM_CONFIG, formatPayload, noteFailed, noteSent, postToSiem, type SiemConfig, type SiemPayload } from "./siemIntegration";

export const WAITING_DAYS = 7;
/** Events one connection may take in a run, so a long backlog can't hold up the rest. */
export const MAX_A_RUN = 300;
const TELL_AFTER_MINUTES = 60;
const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

type Connection = SiemConfig & { owner: string; name: string; failing_told_at: string | null };
export type WaitingSummary = { sent: number; failing: number; told: number; errors: string[] };
type Waiting = { id: string; event_type: string; payload: SiemPayload };

const cutoff = (now: Date) => new Date(now.getTime() - WAITING_DAYS * 86_400_000).toISOString();

/** Every connection that is on, whose owner's plan includes it. */
async function connections(db: SupabaseClient, errors: string[]): Promise<Connection[]> {
  const read = await readAllRows<Connection>(() => db.from("siem_integrations").select(`${SIEM_CONFIG}, owner, name, failing_told_at`).eq("enabled", true).eq("type", "webhook"));
  if (!read.ok) {
    if (!isMissingSchemaError(read.error)) errors.push(`connections: ${read.error.message}`);
    return [];
  }
  const gate = await planGates(db, [...new Set(read.rows.map((c) => c.owner))]);
  return read.rows.filter((c) => {
    const plan = gate(c.owner, "agency");
    if (plan === "error") errors.push(`connection ${c.id}: the plan couldn't be read`);
    return plan === "ok";
  });
}

export async function sendWaiting(db: SupabaseClient, now: Date = new Date()): Promise<WaitingSummary> {
  const out: WaitingSummary = { sent: 0, failing: 0, told: 0, errors: [] };
  for (const c of await connections(db, out.errors)) {
    try {
      await sendOne(db, c, now, out);
    } catch (err) {
      out.errors.push(`connection ${c.id}: ${(err as Error).message}`);
    }
  }
  return out;
}

async function sendOne(db: SupabaseClient, c: Connection, now: Date, out: WaitingSummary): Promise<void> {
  const { data, error } = await db.from("siem_waiting").select("id, event_type, payload").eq("integration_id", c.id).gte("created_at", cutoff(now)).order("created_at", { ascending: true }).order("id", { ascending: true }).limit(MAX_A_RUN);
  if (error) throw new Error(error.message);
  let sent = false;
  for (const row of (data ?? []) as Waiting[]) {
    // Something the owner has since unticked isn't sent.
    if (c.event_types.includes(row.event_type)) {
      const result = await postToSiem(c, formatPayload(c.format, row.payload));
      if (!result.ok) {
        out.failing += 1;
        await noteFailed(db, sent ? { ...c, failing_since: null } : c, result.error, now);
        return;
      }
      sent = true;
      out.sent += 1;
    }
    const gone = await db.from("siem_waiting").delete().eq("id", row.id);
    if (gone.error) throw new Error(`an event that was sent is still waiting: ${gone.error.message}`);
  }
  if (sent) await noteSent(db, c.id, now);
}

/** One email and one notice for each time a connection fails for an hour. Run after the sends, so one that has recovered isn't mentioned. */
export async function tellAboutFailing(db: SupabaseClient, now: Date = new Date()): Promise<Pick<WaitingSummary, "told" | "errors">> {
  const out: Pick<WaitingSummary, "told" | "errors"> = { told: 0, errors: [] };
  const since = new Date(now.getTime() - TELL_AFTER_MINUTES * 60_000).toISOString();
  const due = (await connections(db, out.errors)).filter((c) => c.failing_since && Date.parse(c.failing_since) <= Date.parse(since) && (!c.failing_told_at || Date.parse(c.failing_told_at) < Date.parse(c.failing_since)));
  for (const c of due) {
    try {
      // First, so an email is never sent twice for the same trouble.
      const { error } = await db.from("siem_integrations").update({ failing_told_at: now.toISOString() }).eq("id", c.id);
      if (error) throw new Error(error.message);
      await recordNotice(db, { owner: c.owner, kind: "siem-failing", title: `${c.name} isn't accepting the events we send it`, path: "/dashboard/integrations" });
      const { data, error: unread } = await db.from("users").select("email").eq("id", c.owner).maybeSingle();
      const email = (data as { email: string | null } | null)?.email;
      if (unread || !email) throw new Error("the owner's address couldn't be read");
      const { data: reason, error: noReason } = await db.from("siem_integrations").select("last_error").eq("id", c.id).maybeSingle();
      if (noReason) throw new Error(noReason.message);
      const mail = failingEmail(c.name, (reason as { last_error: string | null } | null)?.last_error ?? null);
      if (!(await sendPlainEmail(email, mail.subject, mail.text))) throw new Error("the email wasn't sent");
      out.told += 1;
    } catch (err) {
      out.errors.push(`telling the owner of connection ${c.id}: ${(err as Error).message}`);
    }
  }
  return out;
}

export function failingEmail(name: string, reason: string | null): { subject: string; text: string } {
  return {
    subject: "Your monitoring system isn't accepting our events",
    text: [
      `We have been trying to send events to "${name.replace(/\s+/g, " ")}" for over an hour, and it isn't accepting them.${reason ? ` The last problem was: ${reason.replace(/\s+/g, " ")}` : ""}`,
      `We try again every 10 minutes or so. Completed scans and Threat Watch alerts wait for up to ${WAITING_DAYS} days and are sent once it accepts them. If you send it your activity log, that carries on from where it stopped.`,
      `Your scans and alerts are still running, and you can see them in your dashboard.`,
      `If its address or sign-in has changed, choose "Change address" beside it on your Integrations page: ${SITE_URL}/dashboard/integrations`,
    ].join("\n\n"),
  };
}

/** How many events wait for each connection. Null when that can't be read. */
export async function countWaiting(db: SupabaseClient, ids: string[], now: Date = new Date()): Promise<Map<string, number | null>> {
  return new Map(
    await Promise.all(
      ids.map(async (id): Promise<[string, number | null]> => {
        const { count, error } = await db.from("siem_waiting").select("id", { count: "exact", head: true }).eq("integration_id", id).gte("created_at", cutoff(now));
        return [id, error ? null : (count ?? null)];
      })
    )
  );
}

/** Events too old to send, including those of a paused connection or a plan that has ended. */
export async function deleteOldWaiting(db: SupabaseClient, now: Date = new Date()): Promise<{ deleted: number; error: string | null }> {
  const { count, error } = await db.from("siem_waiting").delete({ count: "exact" }).lt("created_at", cutoff(now));
  if (error) return { deleted: 0, error: isMissingSchemaError(error) ? null : error.message };
  return { deleted: count ?? 0, error: null };
}
