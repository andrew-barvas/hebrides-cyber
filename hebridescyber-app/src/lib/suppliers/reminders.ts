// Tells an account's owner when a supplier's review is due or a certificate they
// gave is running out: one email for the account, and once for each date
// (suppliers.reminded_on, migration 220). Run daily by
// src/scripts/send-due-reminders.ts.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { escapeHtml, sendEmail } from "../email";
import { recordNotice } from "../notices";
import { readAllRows } from "../pagedRead";
import { forPublicLog } from "../publicLog";
import { dueNow, type SupplierCertificate } from "./types";

const PATH = "/dashboard/suppliers" as const;
/** The rest wait for the next day's run: they are still unwritten. */
const MAX_PER_EMAIL = 100;

type Row = { id: string; owner: string; name: string; certificates: SupplierCertificate[]; next_review_on: string | null; reminded_on: string | null };
type Item = { row: Row; lines: string[] };

/** What has come due for this supplier since it was last written about. */
export function newlyDue(row: Row, today: string): string[] {
  return dueNow(row, today).filter((d) => !row.reminded_on || d.on > row.reminded_on).map((d) => d.text);
}

export function supplierEmail(items: Array<{ name: string; lines: string[] }>, siteUrl: string): { subject: string; html: string } {
  const subject = items.length === 1 ? `A supplier needs a look: ${items[0].name}` : `${items.length} suppliers need a look`;
  return {
    subject,
    html: `<div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;color:#111827;">
      <h2 style="font-size:20px;">${escapeHtml(subject)}</h2>
      <p>These dates come from your supplier register.</p>
      <ul>${items.map((i) => `<li><strong>${escapeHtml(i.name)}</strong>: ${escapeHtml(i.lines.join("; "))}</li>`).join("")}</ul>
      <p>Ask for the new certificate, or check what they can still reach, then record the review.</p>
      <p><a href="${escapeHtml(siteUrl + PATH)}">Open your supplier register</a></p>
    </div>`,
  };
}

export type SupplierReminderResult = { due: number; sent: number; errors: string[] };

/** Its errors name no customer: the job's log is public. */
export async function sendSupplierReminders(db: SupabaseClient, { now = new Date(), siteUrl = "https://www.hebridescyber.co.uk" }: { now?: Date; siteUrl?: string } = {}): Promise<SupplierReminderResult> {
  const out: SupplierReminderResult = { due: 0, sent: 0, errors: [] };
  const today = now.toISOString().slice(0, 10);
  const read = await readAllRows<Row>(() => db.from("suppliers").select("id, owner, name, certificates, next_review_on, reminded_on"));
  if (!read.ok) {
    if (isMissingSchemaError(read.error)) return out; // before migration 220
    throw new Error(`Could not read the supplier registers: ${read.error.message}`);
  }
  const byOwner = new Map<string, Item[]>();
  for (const row of read.rows) {
    const lines = newlyDue(row, today);
    if (lines.length) byOwner.set(row.owner, [...(byOwner.get(row.owner) ?? []), { row, lines }]);
  }
  for (const [owner, items] of byOwner) {
    try {
      await tell(owner, items.slice(0, MAX_PER_EMAIL));
    } catch (err) {
      out.errors.push(forPublicLog((err as Error).message));
    }
  }
  return out;

  async function tell(owner: string, items: Item[]) {
    const user = await db.from("users").select("email").eq("id", owner).maybeSingle();
    if (user.error) throw new Error(`could not read a supplier register's owner: ${user.error.message}`);
    const to = (user.data as { email: string | null } | null)?.email;
    if (!to) return;
    // Claimed before sending, so two runs can't both send it; given back if it doesn't go.
    const claim = await db.from("suppliers").update({ reminded_on: today }).in("id", items.map((i) => i.row.id)).or(`reminded_on.is.null,reminded_on.lt.${today}`).select("id");
    if (claim.error) throw new Error(`could not mark suppliers as written about: ${claim.error.message}`);
    const claimed = new Set(((claim.data ?? []) as Array<{ id: string }>).map((r) => r.id));
    const mine = items.filter((i) => claimed.has(i.row.id));
    if (!mine.length) return;
    out.due += mine.length;
    const message = supplierEmail(mine.map((i) => ({ name: i.row.name, lines: i.lines })), siteUrl);
    let sent = false;
    try {
      sent = (await sendEmail({ to, ...message })).ok;
    } finally {
      if (!sent) await giveBack(mine);
    }
    if (!sent) throw new Error("an email about suppliers wasn't accepted");
    out.sent++;
    await recordNotice(db, { owner, kind: "supplier-due", title: message.subject, path: PATH });
  }

  async function giveBack(items: Item[]) {
    for (const before of new Set(items.map((i) => i.row.reminded_on))) {
      const ids = items.filter((i) => i.row.reminded_on === before).map((i) => i.row.id);
      const undo = await db.from("suppliers").update({ reminded_on: before }).in("id", ids).eq("reminded_on", today).select("id");
      if (undo.error) out.errors.push(`a supplier reminder that wasn't sent is marked as sent: ${forPublicLog(undo.error.message)}`);
    }
  }
}
