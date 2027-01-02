// What we keep about whether a webhook works: the failures in a row, why the
// last one failed, and when we switched it off. After 20 in a row it goes off,
// so a dead address doesn't slow every scan, and the owner gets one email.
// Without that a channel just goes quiet, which reads as good news.
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml } from "./email";
import { sendEmailOrKeep } from "./emailWaiting";
import { shownUrl } from "./webhookChat";
import { recordNotice } from "./notices";

export const DISABLE_AFTER_FAILURES = 20;
const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

export type WebhookHealthRow = { id: string; owner: string; name?: string | null; url: string; failure_count: number };

export async function recordWebhookSuccess(db: SupabaseClient, id: string, now: Date = new Date()): Promise<void> {
  const { error } = await db.from("webhooks").update({ failure_count: 0, last_success_at: now.toISOString(), last_error: null }).eq("id", id);
  if (error) console.error(`[webhooks] could not record a delivery to webhook ${id}`);
}

/** Never throws: a webhook never fails the work that triggered it. */
export async function recordWebhookFailure(db: SupabaseClient, hook: WebhookHealthRow, reason: string, now: Date = new Date()): Promise<{ failureCount: number; disabledAt: string | null }> {
  const failureCount = hook.failure_count + 1;
  const off = failureCount >= DISABLE_AFTER_FAILURES;
  const at = now.toISOString();
  const { error } = await db.from("webhooks").update({ failure_count: failureCount, last_failure_at: at, last_error: reason.slice(0, 500), ...(off && { disabled_at: at }) }).eq("id", hook.id);
  if (error) {
    console.error(`[webhooks] could not record a failed delivery to webhook ${hook.id}`);
    return { failureCount, disabledAt: null };
  }
  if (off) {
    await recordNotice(db, { owner: hook.owner, kind: "webhook-off", title: "A webhook stopped working, so we switched it off", path: "/dashboard/integrations" });
    await tellOwner(db, hook, reason);
  }
  return { failureCount, disabledAt: off ? at : null };
}

async function tellOwner(db: SupabaseClient, hook: WebhookHealthRow, reason: string): Promise<void> {
  try {
    const { data, error } = await db.from("users").select("email").eq("id", hook.owner).maybeSingle();
    const email = (data as { email: string | null } | null)?.email;
    if (error || !email) throw new Error("no address");
    const sent = await sendEmailOrKeep(db, { owner: hook.owner, person: hook.owner, email }, buildWebhookOffEmail(hook, reason));
    if (!sent.ok) throw new Error("not sent");
  } catch {
    console.error(`[webhooks] could not email the owner that webhook ${hook.id} is off`);
  }
}

export function buildWebhookOffEmail(hook: Pick<WebhookHealthRow, "name" | "url">, reason: string): { subject: string; html: string } {
  const p = (text: string) => `<p style="margin:0 0 12px;font-size:14px;line-height:1.5;color:#4b5563;">${text}</p>`;
  const which = escapeHtml(hook.name || shownUrl(hook.url));
  return {
    subject: "We've stopped sending to one of your webhooks",
    html:
      `<div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:560px;color:#111827;">` +
      `<h2 style="margin:0 0 12px;font-size:20px;">We've stopped sending to one of your webhooks</h2>` +
      p(`<strong>${which}</strong> didn't accept our last ${DISABLE_AFTER_FAILURES} messages, so we've switched it off. The last one failed with: ${escapeHtml(reason)}`) +
      p(`Your scans are still running, and their results are in your dashboard.`) +
      p(`Open <a href="${SITE_URL}/dashboard/integrations">Integrations</a> and press "Test and turn back on" beside it, or remove it if you no longer need it.`) +
      `</div>`,
  };
}
