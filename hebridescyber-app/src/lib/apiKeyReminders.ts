// Tells an account's owner that an API key stops working in 14 days, and again
// when it has. A build or a report that fails without warning looks like our
// fault. Migration 194 keeps which of the two we've sent. Run daily by
// src/scripts/send-due-reminders.ts.
import type { SupabaseClient } from "@supabase/supabase-js";
import { DAY_MS, ENDING_SOON_DAYS, keyEndState } from "./apiKeyExpiry";
import { isMissingSchemaError } from "./dbErrors";
import { escapeHtml, sendEmail } from "./email";
import { recordNotice } from "./notices";
import { readAllRows } from "./pagedRead";
import { forPublicLog } from "./publicLog";

/** A key that ended longer ago than this isn't written about, however late the job runs. */
const LOOK_BACK_DAYS = 30;
const PATH = "/dashboard/integrations" as const;

type Stage = "soon" | "ended";
type KeyRow = { id: string; owner: string; name: string; expires_at: string; expiry_notice: Stage | null };
type DueKey = KeyRow & { stage: Stage };

const date = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
const sentence = (k: DueKey) => (k.stage === "ended" ? `Your API key "${k.name}" has stopped working` : `Your API key "${k.name}" stops working on ${date(k.expires_at)}`);

export function keyReminderEmail(keys: readonly DueKey[], siteUrl: string): { subject: string; html: string } {
  const subject = keys.length === 1 ? sentence(keys[0]) : `${keys.length} of your API keys are ending or have ended`;
  return {
    subject,
    html: `<div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;color:#111827;">
      <h2 style="font-size:20px;">${escapeHtml(subject)}</h2>
      ${keys.length > 1 ? `<ul>${keys.map((k) => `<li>${escapeHtml(sentence(k))}</li>`).join("")}</ul>` : ""}
      <p>Anything that uses a key gets a 401 error once the key has ended. If you still need it, make a new key and put it wherever the old one is used. A key that hasn't ended yet can be given a later end date instead.</p>
      <p><a href="${escapeHtml(siteUrl + PATH)}">Open your API keys</a></p>
    </div>`,
  };
}

export type KeyReminderResult = { keys: number; sent: number; errors: string[] };

/** Its errors name no customer or key: the job's log is public. */
export async function sendApiKeyReminders(db: SupabaseClient, { now = new Date(), siteUrl = "https://www.hebridescyber.co.uk" }: { now?: Date; siteUrl?: string } = {}): Promise<KeyReminderResult> {
  const out: KeyReminderResult = { keys: 0, sent: 0, errors: [] };
  const at = (days: number) => new Date(now.getTime() + days * DAY_MS).toISOString();
  const read = await readAllRows<KeyRow>(() => db.from("api_keys").select("id, owner, name, expires_at, expiry_notice").is("revoked_at", null).gte("expires_at", at(-LOOK_BACK_DAYS)).lte("expires_at", at(ENDING_SOON_DAYS)));
  if (!read.ok) {
    if (isMissingSchemaError(read.error)) return out; // before migration 194
    throw new Error(`Could not read the API keys: ${read.error.message}`);
  }

  const byOwner = new Map<string, DueKey[]>();
  for (const row of read.rows) {
    const stage: Stage = keyEndState(row.expires_at, now) === "ended" ? "ended" : "soon";
    if (row.expiry_notice === stage) continue;
    byOwner.set(row.owner, [...(byOwner.get(row.owner) ?? []), { ...row, stage }]);
  }
  for (const [owner, keys] of byOwner) {
    try {
      await tell(owner, keys);
    } catch (err) {
      out.errors.push(forPublicLog((err as Error).message));
    }
  }
  return out;

  async function tell(owner: string, keys: DueKey[]) {
    const user = await db.from("users").select("email").eq("id", owner).maybeSingle();
    if (user.error) throw new Error(`could not read a key's owner: ${user.error.message}`);
    const to = (user.data as { email: string | null } | null)?.email;
    if (!to) return;
    // Claimed before sending, so two runs can't both send it; given back if it doesn't go.
    const claimed: DueKey[] = [];
    let sent = false;
    try {
      for (const k of keys) {
        const claim = db.from("api_keys").update({ expiry_notice: k.stage }).eq("id", k.id).eq("expires_at", k.expires_at).is("revoked_at", null);
        const { data, error } = await (k.expiry_notice ? claim.eq("expiry_notice", k.expiry_notice) : claim.is("expiry_notice", null)).select("id");
        if (error) throw new Error(`could not mark a key as written about: ${error.message}`);
        if (data?.length) claimed.push(k);
      }
      if (claimed.length === 0) return;
      out.keys += claimed.length;
      const message = keyReminderEmail(claimed, siteUrl);
      sent = (await sendEmail({ to, ...message })).ok;
      if (!sent) throw new Error("an email about an API key wasn't accepted");
      out.sent++;
      await recordNotice(db, { owner, kind: "api-key-ending", title: message.subject, path: PATH });
    } finally {
      if (!sent) {
        for (const k of claimed) {
          const undo = await db.from("api_keys").update({ expiry_notice: k.expiry_notice }).eq("id", k.id).eq("expiry_notice", k.stage).select("id");
          if (undo.error) out.errors.push(`a notice that wasn't sent is marked as sent: ${forPublicLog(undo.error.message)}`);
        }
      }
    }
  }
}
