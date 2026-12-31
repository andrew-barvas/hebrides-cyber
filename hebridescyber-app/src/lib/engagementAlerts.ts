// Tells the customer when something happens in their engagement (migration 114):
// testing opened, testing stopped, paused or restarted, a critical finding was confirmed, the report
// is ready. Always by email to the account's owner, and to their Slack or Teams
// only when they turned that on for this engagement. An alert says what happened
// and where to read it, never a finding, a system's name or a credential.
//
// Nothing here throws or fails the action it is about: the page has it either way.
import { sendTracked, type ChatChannel } from "./chatAlertHealth";
import type { SupabaseClient } from "@supabase/supabase-js";
import { channelsFor, type OwnerContext } from "./emergingThreatAlerts";
import { engagementUrl, notifyCustomer } from "./engagementNotify";
import { PAUSE_EFFECT } from "./engagementPauseRules";
import { STOP_EFFECT } from "./engagementStatus";
import type { Loaded } from "./engagementProgress";
import { sendTeamsNotice } from "./msTeams";
import { sendSlackNotice } from "./slack";

export type EngagementEvent = "testing_started" | "stopped" | "critical_finding" | "report_published" | "paused" | "restarted";
export type AlertRecord = { event: EngagementEvent; sent_to: string[]; created_at: string };

export const EVENT_TEXT: Record<EngagementEvent, { what: string; detail: string }> = {
  testing_started: { what: "testing has started", detail: "The testing window is open, so testing may now be running. You can follow it, or stop it at any time, on your engagement page." },
  stopped: { what: "testing has stopped", detail: `This engagement was stopped. ${STOP_EFFECT}` },
  paused: { what: "testing is paused", detail: `${PAUSE_EFFECT} Who paused it, and why, is on your engagement page.` },
  restarted: { what: "testing has restarted", detail: "The pause has been lifted, so testing may run again during the agreed times. You can pause it, or stop it for good, at any time on your engagement page." },
  critical_finding: { what: "a critical finding needs you now", detail: "We've confirmed a critical finding, and we're telling you now rather than waiting for the report. What it is, and what to do about it, is on your engagement page." },
  report_published: { what: "your report is ready", detail: "Your security testing report is ready to read and download on your engagement page." },
};

type Target = { id: string; owner: string; reference: string };

async function sendToChat(admin: SupabaseClient, engagement: Target, title: string, detail: string): Promise<string[]> {
  const [choice, sub, user] = await Promise.all([
    admin.from("engagements").select("chat_alerts").eq("id", engagement.id).maybeSingle(),
    admin.from("subscriptions").select("plan, status, slack_webhook_url, ms_teams_webhook_url").eq("owner", engagement.owner).maybeSingle(),
    admin.from("users").select("is_admin").eq("id", engagement.owner).maybeSingle(),
  ]);
  const failed = choice.error ?? sub.error ?? user.error;
  if (failed) throw new Error(failed.message);
  if (!(choice.data as { chat_alerts: boolean } | null)?.chat_alerts) return [];
  const s = sub.data as { plan: string | null; status: string | null; slack_webhook_url: string | null; ms_teams_webhook_url: string | null } | null;
  const owner: OwnerContext = {
    ownerId: engagement.owner,
    plan: s?.plan ?? null,
    status: s?.status ?? null,
    isAdmin: Boolean((user.data as { is_admin: boolean | null } | null)?.is_admin),
    slackWebhookUrl: s?.slack_webhook_url ?? null,
    teamsWebhookUrl: s?.ms_teams_webhook_url ?? null,
  };
  const on = channelsFor(owner);
  const url = engagementUrl(engagement.id);
  const sent: string[] = [];
  const attempt = async (name: ChatChannel, go: () => Promise<void>) => {
    try {
      await sendTracked(admin, engagement.owner, name, go);
      sent.push(name);
    } catch (e) {
      console.error(`[engagement-alerts] ${name} failed:`, (e as Error).message);
    }
  };
  await Promise.all([on.slack && attempt("slack", () => sendSlackNotice(owner.slackWebhookUrl!, title, [detail], url)), on.teams && attempt("teams", () => sendTeamsNotice(owner.teamsWebhookUrl!, title, [detail], url))]);
  return sent;
}

/** Sends one event's alert, once. `subject` tells apart events that can happen again (which finding, which publication). */
export async function alertCustomer(admin: SupabaseClient, engagement: Target, event: EngagementEvent, subject = ""): Promise<void> {
  try {
    const claimed = await admin.from("engagement_alerts").insert({ engagement_id: engagement.id, owner: engagement.owner, event, subject, sent_to: [] }).select("id").single();
    if (claimed.error?.code === "23505") return;
    // Without its record an alert could repeat, but one that never arrives is worse.
    if (claimed.error) console.error("[engagement-alerts] could not record the alert:", claimed.error.message);
    const { what, detail } = EVENT_TEXT[event];
    const [email, chat] = await Promise.all([
      notifyCustomer(admin, engagement, what, detail),
      sendToChat(admin, engagement, `Engagement ${engagement.reference}: ${what}`, detail).catch((e: Error) => {
        console.error("[engagement-alerts] chat alerts could not be sent:", e.message);
        return [] as string[];
      }),
    ]);
    const sentTo = [...(email ? ["email"] : []), ...chat];
    if (claimed.data && sentTo.length > 0) {
      const { error } = await admin.from("engagement_alerts").update({ sent_to: sentTo }).eq("id", (claimed.data as { id: string }).id);
      if (error) console.error("[engagement-alerts] could not record where the alert went:", error.message);
    }
  } catch (e) {
    console.error(`[engagement-alerts] ${event} alert failed:`, (e as Error).message);
  }
}

export async function listAlerts(admin: SupabaseClient, engagementId: string): Promise<Loaded<AlertRecord[]>> {
  const { data, error } = await admin.from("engagement_alerts").select("event, sent_to, created_at").eq("engagement_id", engagementId).order("created_at", { ascending: true }).limit(100);
  return error ? { ok: false, error } : { ok: true, data: (data ?? []) as AlertRecord[] };
}
