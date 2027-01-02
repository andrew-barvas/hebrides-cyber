// Tells an account's owner when the Cyber Essentials certificate they told us
// about is running out: 60 days before, 14 days before, and once it has. The
// scheme has no grace period, and a contract can depend on it. Migration 211
// keeps which of the three has gone. Run daily by src/scripts/send-due-reminders.ts.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { escapeHtml, sendEmail } from "./email";
import { recordNotice } from "./notices";
import { readAllRows } from "./pagedRead";
import { forPublicLog } from "./publicLog";

const DAY_MS = 86_400_000;
const EARLY_DAYS = 60;
const SOON_DAYS = 14;
/** One that ran out longer ago than this isn't written about, however late the job runs. */
const LOOK_BACK_DAYS = 30;
const PATH = "/dashboard/cyber-essentials" as const;

type Stage = "early" | "soon" | "ended";
type Row = { id: string; owner: string; certificate_expires_on: string; renewal_notice: Stage | null };

const dayOf = (d: Date) => d.toISOString().slice(0, 10);
const written = (date: string) => new Date(`${date}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

/** The certificate still counts on the day it runs out. */
export function renewalStage(expiresOn: string, now: Date): Stage | null {
  const days = Math.round((Date.parse(`${expiresOn}T00:00:00Z`) - Date.parse(`${dayOf(now)}T00:00:00Z`)) / DAY_MS);
  return days < 0 ? "ended" : days <= SOON_DAYS ? "soon" : days <= EARLY_DAYS ? "early" : null;
}

export function renewalEmail(expiresOn: string, stage: Stage, siteUrl: string): { subject: string; html: string } {
  const subject = `Your Cyber Essentials certificate ${stage === "ended" ? "ran" : "runs"} out on ${written(expiresOn)}`;
  const body =
    stage === "ended"
      ? "If you've renewed, put the new date on your Cyber Essentials page. If you haven't, you no longer hold a current certificate, so check any contract that asks for one."
      : "Renewing means answering the current questions again, and they may have changed since last time. Your Cyber Essentials page shows what would stop you passing today.";
  return {
    subject,
    html: `<div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;color:#111827;">
      <h2 style="font-size:20px;">${escapeHtml(subject)}</h2>
      <p>${escapeHtml(body)}</p>
      <p><a href="${escapeHtml(siteUrl + PATH)}">Open your Cyber Essentials page</a></p>
      <p style="font-size:12px;color:#6b7280;">You gave us this date. Hebrides Cyber doesn't issue certificates: your certification body does.</p>
    </div>`,
  };
}

export type RenewalReminderResult = { due: number; sent: number; errors: string[] };

/** Its errors name no customer: the job's log is public. */
export async function sendCeRenewalReminders(db: SupabaseClient, { now = new Date(), siteUrl = "https://www.hebridescyber.co.uk" }: { now?: Date; siteUrl?: string } = {}): Promise<RenewalReminderResult> {
  const out: RenewalReminderResult = { due: 0, sent: 0, errors: [] };
  const at = (days: number) => dayOf(new Date(now.getTime() + days * DAY_MS));
  const read = await readAllRows<Row>(() => db.from("ce_profiles").select("id, owner, certificate_expires_on, renewal_notice").gte("certificate_expires_on", at(-LOOK_BACK_DAYS)).lte("certificate_expires_on", at(EARLY_DAYS)));
  if (!read.ok) {
    if (isMissingSchemaError(read.error)) return out; // before migration 211
    throw new Error(`Could not read the certificate dates: ${read.error.message}`);
  }
  for (const row of read.rows) {
    const stage = renewalStage(row.certificate_expires_on, now);
    if (!stage || row.renewal_notice === stage) continue;
    try {
      await tell(row, stage);
    } catch (err) {
      out.errors.push(forPublicLog((err as Error).message));
    }
  }
  return out;

  async function tell(row: Row, stage: Stage) {
    const user = await db.from("users").select("email").eq("id", row.owner).maybeSingle();
    if (user.error) throw new Error(`could not read a certificate's owner: ${user.error.message}`);
    const to = (user.data as { email: string | null } | null)?.email;
    if (!to) return;
    // Claimed before sending, so two runs can't both send it; given back if it doesn't go.
    const claim = db.from("ce_profiles").update({ renewal_notice: stage }).eq("id", row.id).eq("certificate_expires_on", row.certificate_expires_on);
    const { data, error } = await (row.renewal_notice ? claim.eq("renewal_notice", row.renewal_notice) : claim.is("renewal_notice", null)).select("id");
    if (error) throw new Error(`could not mark a certificate as written about: ${error.message}`);
    if (!data?.length) return;
    out.due++;
    let sent = false;
    try {
      const message = renewalEmail(row.certificate_expires_on, stage, siteUrl);
      sent = (await sendEmail({ to, ...message })).ok;
      if (!sent) throw new Error("an email about a certificate wasn't accepted");
      out.sent++;
      await recordNotice(db, { owner: row.owner, kind: "ce-renewal", title: message.subject, path: PATH });
    } finally {
      if (!sent) {
        const undo = await db.from("ce_profiles").update({ renewal_notice: row.renewal_notice }).eq("id", row.id).eq("renewal_notice", stage).select("id");
        if (undo.error) out.errors.push(`a notice that wasn't sent is marked as sent: ${forPublicLog(undo.error.message)}`);
      }
    }
  }
}
