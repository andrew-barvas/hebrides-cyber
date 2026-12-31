// Tells a customer that a Lookout report has been published: the account
// owner, and the contacts they asked us to email (lookoutContacts.ts). The
// email says only that a report is ready. It never holds a finding, a system's
// name or anything else from the report, and a contact is sent no link to it.
// The report is already published by now, so nothing here may throw.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { ReportNotice } from "./lookoutReportNoticeText";
import { sendPlainEmail } from "./plainEmail";
import { recordNotice } from "./notices";

const SUBJECT = "Your Lookout report is ready";
/** Sent one at a time, to stay under the email service's rate limit. After this long the rest count as failed, so the page gets its answer. */
const TIME_LIMIT_MS = 20_000;

export function ownerNotice(reportId: string): string {
  const site = (process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk").replace(/\/$/, "");
  return `Your latest Lookout report is ready to read.\n\nSign in to read it: ${site}/dashboard/lookout/${reportId}`;
}

export const CONTACT_NOTICE =
  "A new Lookout report from Hebrides Cyber is ready for your organisation.\n\nFor privacy, this email doesn't include anything from the report. Whoever holds your organisation's Hebrides Cyber account can sign in to read it or share it with you.\n\nYou're getting this because they listed you as a contact for these reports. Ask them to take you off the list if you'd rather not get these emails.";

export async function sendReportNotices(admin: SupabaseClient, report: { id: string; customer: string }, now: () => number = Date.now): Promise<ReportNotice> {
  const stopAt = now() + TIME_LIMIT_MS;
  const send = async (to: string, text: string) => {
    if (now() >= stopAt) return false;
    return sendPlainEmail(to, SUBJECT, text).catch(() => false);
  };
  try {
    const [user, listed] = await Promise.all([
      admin.from("users").select("email").eq("id", report.customer).maybeSingle(),
      admin.from("lookout_contacts").select("email").eq("owner", report.customer).eq("gets_reports", true).order("created_at", { ascending: true }),
    ]);
    if (user.error) console.error("[lookout-notice] could not read the owner's address:", user.error.message);
    if (listed.error) console.error("[lookout-notice] could not read the contacts:", listed.error.message);

    const ownerEmail = (user.data as { email: string | null } | null)?.email ?? null;
    const owner = ownerEmail ? await send(ownerEmail, ownerNotice(report.id)) : false;
    await recordNotice(admin, { owner: report.customer, kind: "lookout-report", title: "A new Lookout report is ready", path: `/dashboard/lookout/${report.id}` });
    if (listed.error) return { owner, contacts: null };

    // Nobody is emailed twice, however the address was typed.
    const told = new Set(ownerEmail ? [ownerEmail.trim().toLowerCase()] : []);
    const contacts = { sent: 0, failed: 0 };
    for (const { email } of (listed.data ?? []) as Array<{ email: string | null }>) {
      const key = email?.trim().toLowerCase();
      if (!email || !key || told.has(key)) continue;
      told.add(key);
      if (await send(email, CONTACT_NOTICE)) contacts.sent += 1;
      else contacts.failed += 1;
    }
    return { owner, contacts };
  } catch (err) {
    console.error("[lookout-notice] stopped:", (err as Error).message);
    return { owner: false, contacts: null };
  }
}
