// Tells a customer when alerts stop reaching their Slack or Teams channel.
// Without this a deleted or expired webhook fails in our logs only, and the
// customer reads a quiet channel as good news.
//
// One email per outage: the first message that isn't accepted sends it, or the
// second when the message will be tried again. Nothing more goes out until a
// message gets through or a new link is saved.
import type { SupabaseClient } from "@supabase/supabase-js";
import { sendEmail } from "./email";
import { recordNotice } from "./notices";

const TABLE = "chat_alert_failures";
const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

export type ChatChannel = "slack" | "teams";
export const CHAT_CHANNEL_NAMES: Record<ChatChannel, string> = { slack: "Slack", teams: "Microsoft Teams" };

/**
 * Sends one chat alert and keeps track of whether the channel works. Throws what
 * `send` throws, nothing else. `triedAgain`: the caller sends it again later, so
 * the owner hears only if the channel was failing already.
 */
export async function sendTracked(db: SupabaseClient, ownerId: string, channel: ChatChannel, send: () => Promise<void>, { triedAgain = false } = {}): Promise<void> {
  try {
    await send();
  } catch (err) {
    await bestEffort("record a failed alert", () => recordFailure(db, ownerId, channel, triedAgain));
    throw err;
  }
  await clearChatFailure(db, ownerId, channel);
}

/** The channel works again, or its link was replaced or removed. */
export function clearChatFailure(db: SupabaseClient, ownerId: string, channel: ChatChannel): Promise<void> {
  return bestEffort("clear a failed alert", async () => {
    const { error } = await db.from(TABLE).delete().eq("owner", ownerId).eq("channel", channel);
    if (error) throw new Error(error.message);
  });
}

/** An alert that had been kept was refused again: the owner needs to know. */
export function noteChatFailure(db: SupabaseClient, ownerId: string, channel: ChatChannel): Promise<void> {
  return bestEffort("record a failed alert", () => recordFailure(db, ownerId, channel, false));
}

async function recordFailure(db: SupabaseClient, ownerId: string, channel: ChatChannel, triedAgain: boolean): Promise<void> {
  const now = new Date().toISOString();
  let quiet = false;
  if (triedAgain) {
    const before = await db.from(TABLE).select("channel").eq("owner", ownerId).eq("channel", channel).maybeSingle();
    quiet = !before.error && !before.data;
  }
  const saved = await db.from(TABLE).upsert({ owner: ownerId, channel, last_failed_at: now }, { onConflict: "owner,channel" });
  if (saved.error) throw new Error(saved.error.message);
  if (quiet) return;

  // Claimed before sending, so two alerts failing together send one email.
  const claimed = await db.from(TABLE).update({ emailed_at: now }).eq("owner", ownerId).eq("channel", channel).is("emailed_at", null).select("channel");
  if (claimed.error) throw new Error(claimed.error.message);
  if (!claimed.data?.length) return;

  if (!(await emailOwner(db, ownerId, channel))) {
    // Not sent: let the next failure try again.
    const released = await db.from(TABLE).update({ emailed_at: null }).eq("owner", ownerId).eq("channel", channel);
    if (released.error) throw new Error(released.error.message);
  }
}

async function emailOwner(db: SupabaseClient, ownerId: string, channel: ChatChannel): Promise<boolean> {
  const { data, error } = await db.from("users").select("email").eq("id", ownerId).maybeSingle();
  const email = (data as { email: string | null } | null)?.email;
  if (error || !email) return false;
  const message = buildChatFailureEmail(channel);
  const { ok } = await sendEmail({ to: email, ...message });
  if (ok) await recordNotice(db, { owner: ownerId, kind: "chat-broken", title: message.subject, path: "/dashboard/integrations" });
  return ok;
}

export function buildChatFailureEmail(channel: ChatChannel): { subject: string; html: string } {
  const name = CHAT_CHANNEL_NAMES[channel];
  const link = `${SITE_URL}/dashboard/integrations`;
  const p = (text: string) => `<p style="margin:0 0 12px;font-size:14px;line-height:1.5;color:#4b5563;">${text}</p>`;
  return {
    subject: `An alert didn't reach your ${name} channel`,
    html:
      `<div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:560px;color:#111827;">` +
      `<h2 style="margin:0 0 12px;font-size:20px;">An alert didn't reach your ${name} channel</h2>` +
      p(`We tried to post an alert to ${name}, but it wasn't accepted. The link may have been removed or replaced. Your scans are still running, and their results are in your dashboard.`) +
      p(`Open <a href="${link}">Integrations</a> and press "Send test" next to ${name}. If the test fails, create a new link in ${name} and save it there.`) +
      p(`Most alerts that don't get through are kept for 3 days and sent when ${name} is working. We won't email you about this again until ${name} is working.`) +
      `</div>`,
  };
}

async function bestEffort(what: string, run: () => Promise<void>): Promise<void> {
  try {
    await run();
  } catch (err) {
    console.error(`[chat-alert-health] could not ${what}:`, (err as Error).message);
  }
}
