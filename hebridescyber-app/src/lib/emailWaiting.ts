// Emails that weren't accepted (email_waiting, migration 218): sent again until
// they are, or for a few days. Without this an urgent finding is lost whenever
// our email provider has an outage, or the day's allowance is used up.
//
// Only for an email nothing else will send again. A job that tries again on its
// next run mustn't also leave a copy here, and neither must one that carries a
// link that signs someone in or opens a document.
//
// Run every 10 minutes or so by src/scripts/deliver-webhooks.ts.
import { createHash, randomUUID } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { sendEmail, type SendEmailResult } from "./email";
import { loadAssignees } from "./findingAssignments";
import { forPublicLog } from "./publicLog";

export const KEEP_DAYS = 3;
/** Emails sent in one run, so a long list can't hold up the rest of the job. */
export const MAX_A_RUN = 50;

/** `owner` is whose account it is about; `person` is who it goes to, them or a colleague. */
export type EmailTo = { owner: string; person: string; email: string };
type Mail = { subject: string; html: string };
type Waiting = Mail & { id: string; owner: string; person: string; attempts: number; version: string; created_at: string };
export type EmailWaitingSummary = { sent: number; waiting: number; dropped: number; errors: string[] };

/**
 * Sends an email, and keeps it to send again if it isn't accepted. Two with the
 * same `topic` are about the same thing: only the later is kept. Never throws.
 */
export async function sendEmailOrKeep(db: SupabaseClient, to: EmailTo, mail: Mail, topic?: string): Promise<SendEmailResult> {
  const result = await sendEmail({ to: to.email, ...mail }).catch((err: Error): SendEmailResult => ({ ok: false, error: err.message }));
  try {
    if (result.ok) {
      // What waited on this topic is out of date now.
      if (topic) await done(db.from("email_waiting").delete().eq("owner", to.owner).eq("person", to.person).eq("topic", topic));
    } else if (!result.refused && !result.unconfigured) {
      const now = Date.now();
      await done(
        db.from("email_waiting").upsert(
          {
            owner: to.owner,
            person: to.person,
            topic: topic ?? `email:${createHash("sha256").update(`${mail.subject}\n${mail.html}`).digest("hex")}`,
            subject: mail.subject,
            html: mail.html,
            attempts: 1,
            version: randomUUID(),
            created_at: new Date(now).toISOString(),
            expires_at: new Date(now + KEEP_DAYS * 86_400_000).toISOString(),
          },
          { onConflict: "owner,person,topic" }
        )
      );
    }
  } catch (err) {
    console.error("[email-waiting] could not keep or clear an email:", forPublicLog((err as Error).message));
  }
  return result;
}

async function done(query: PromiseLike<{ error: { message: string } | null }>): Promise<void> {
  const { error } = await query;
  if (error) throw new Error(error.message);
}

function sentLate(html: string, firstTried: string): string {
  const at = new Date(firstTried);
  const day = at.toLocaleDateString("en-GB", { timeZone: "Europe/London", day: "numeric", month: "long" });
  const time = at.toLocaleTimeString("en-GB", { timeZone: "Europe/London", hour: "2-digit", minute: "2-digit" });
  return `<p style="margin:0 0 12px;font-size:13px;color:#4b5563;">Sent late: first tried on ${day} at ${time} (UK time).</p>${html}`;
}

export async function sendWaitingEmails(db: SupabaseClient, now: Date = new Date()): Promise<EmailWaitingSummary> {
  const out: EmailWaitingSummary = { sent: 0, waiting: 0, dropped: 0, errors: [] };
  // Least tried first, so one that keeps failing can't block the rest.
  const due = await db.from("email_waiting").select("id").gt("expires_at", now.toISOString()).order("attempts", { ascending: true }).order("created_at", { ascending: true }).limit(MAX_A_RUN);
  if (due.error) {
    if (!isMissingSchemaError(due.error)) out.errors.push(`emails waiting: ${due.error.message}`);
    return out;
  }
  const ids = ((due.data ?? []) as Array<{ id: string }>).map((r) => r.id);
  out.waiting = ids.length;
  for (const id of ids) {
    try {
      if (!(await sendOne(db, id, out))) break;
    } catch (err) {
      out.errors.push(`waiting email ${id}: ${(err as Error).message}`);
    }
  }
  return out;
}

/** False when the provider isn't taking anything, so there is no point in trying the next. */
async function sendOne(db: SupabaseClient, id: string, out: EmailWaitingSummary): Promise<boolean> {
  // Read again just before sending: something newer may have replaced or removed it.
  const { data, error } = await db.from("email_waiting").select("id, owner, person, subject, html, attempts, version, created_at").eq("id", id).maybeSingle();
  if (error) throw new Error(error.message);
  const row = data as Waiting | null;
  if (!row) {
    out.waiting--;
    return true;
  }
  const forget = async () => {
    await done(db.from("email_waiting").delete().eq("id", id).eq("version", row.version));
    out.waiting--;
  };
  // The address as it is now, and only while they still belong to the account.
  const people = await loadAssignees(db, row.owner);
  if (!people.ok) throw new Error("who it goes to couldn't be read");
  const email = people.assignees.find((p) => p.id === row.person)?.email;
  if (!email) {
    await forget();
    out.dropped++;
    return true;
  }
  const result = await sendEmail({ to: email, subject: row.subject, html: sentLate(row.html, row.created_at), idempotencyKey: `waiting-${row.version}` });
  if (result.ok) {
    out.sent++;
    await forget();
    return true;
  }
  if (result.refused) {
    console.error("[email-waiting] an email was refused for good:", forPublicLog(result.error));
    await forget();
    out.dropped++;
    return true;
  }
  await done(db.from("email_waiting").update({ attempts: row.attempts + 1 }).eq("id", id).eq("version", row.version));
  return false;
}

/** Emails too old to send. */
export async function deleteExpiredEmails(db: SupabaseClient, now: Date = new Date()): Promise<{ deleted: number; error: string | null }> {
  const { count, error } = await db.from("email_waiting").delete({ count: "exact" }).lt("expires_at", now.toISOString());
  if (error) return { deleted: 0, error: isMissingSchemaError(error) ? null : error.message };
  return { deleted: count ?? 0, error: null };
}
