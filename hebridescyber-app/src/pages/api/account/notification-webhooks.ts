// POST /api/account/notification-webhooks — saves slack_webhook_url/
// ms_teams_webhook_url on the caller's own subscriptions row.
//
// GET lists the channels whose last alert wasn't accepted (chatAlertHealth.ts),
// and how many alerts wait to be sent again (chatWaiting.ts).
//
// Replaces two raw browser-side `supabase.from("subscriptions").update(...)`
// calls (src/app/dashboard/page.tsx's saveSlackWebhook/saveTeamsWebhook)
// that relied on 002_improvements.sql's now-removed client UPDATE policy —
// see 024_subscriptions_lockdown.sql for why that policy had to go (it
// granted UPDATE on the *entire* row, including plan/status, letting any
// customer self-escalate to a paid plan for free from the browser console).
//
// This route never reads plan/status from the request body at all — there
// is no code path here, client-supplied or otherwise, that can set those
// two columns to anything. The only place that still sets them is
// src/pages/api/stripe/webhook.ts's own upsert.
//
// The one exception: an admin account with NO subscriptions row yet
// (never went through Stripe checkout, since admin access doesn't require
// a paid plan) has nowhere to store a webhook URL — plan is NOT NULL with
// no default, so a row can't exist without one. For an admin ONLY, this
// route creates one with a fixed default (agency/active) so the account
// has somewhere to persist the setting; this is not a new privilege for
// that account (an admin already has full system access via the admin
// panel) and is gated on the server-verified users.is_admin flag, never on
// anything the client sends.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { isRetiredTeamsWebhookUrl, isValidSlackWebhookUrl, isValidTeamsWebhookUrl, RETIRED_TEAMS_URL_MESSAGE } from "@/lib/webhookUrlValidation";
import { parseBody } from "@/lib/validate";
import { clearChatFailure } from "@/lib/chatAlertHealth";
import { dropChatAlerts } from "@/lib/chatWaiting";
import { respondInternalError } from "@/lib/apiError";

const bodySchema = z.object({
  slackWebhookUrl: z.string().url().nullish(),
  msTeamsWebhookUrl: z.string().url().nullish(),
});

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST" && req.method !== "GET") return res.status(405).json({ error: "Method not allowed" });

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") {
    return res.status(403).json({ error: "Notification webhooks can only be managed from a logged-in session, not with an API key." });
  }

  if (req.method === "GET") {
    const [{ data, error }, kept] = await Promise.all([
      supabaseAdmin.from("chat_alert_failures").select("channel, last_failed_at").eq("owner", caller.ownerId),
      supabaseAdmin.from("chat_waiting").select("channel").eq("owner", caller.ownerId).gt("expires_at", new Date().toISOString()),
    ]);
    if (error || kept.error) return respondInternalError(res, "account/notification-webhooks", error ?? kept.error);
    const count = (channel: string) => ((kept.data ?? []) as Array<{ channel: string }>).filter((w) => w.channel === channel).length;
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).json({ failures: data ?? [], waiting: { slack: count("slack"), teams: count("teams") } });
  }

  const parsed = parseBody(bodySchema, req.body, res);
  if (!parsed) return;
  const { slackWebhookUrl, msTeamsWebhookUrl } = parsed;

  // Defense in depth, not the primary control — a bare "starts with
  // https://" check here was previously trivially satisfiable by any
  // attacker-controlled endpoint, since these fields fan out to a real
  // outbound fetch() on every scan completion (src/lib/slack.ts,
  // src/lib/msTeams.ts). Those two files now enforce the same allowlist at
  // the actual fetch call site, which is what actually matters; this check
  // just gives the customer an immediate error instead of a silently
  // dropped alert later.
  if (slackWebhookUrl && !isValidSlackWebhookUrl(slackWebhookUrl)) {
    return res.status(400).json({ error: "slackWebhookUrl must be a hooks.slack.com https:// URL" });
  }
  if (msTeamsWebhookUrl && isRetiredTeamsWebhookUrl(msTeamsWebhookUrl)) {
    return res.status(400).json({ error: RETIRED_TEAMS_URL_MESSAGE });
  }
  if (msTeamsWebhookUrl && !isValidTeamsWebhookUrl(msTeamsWebhookUrl)) {
    return res.status(400).json({ error: "That isn't a Teams webhook link. Copy the webhook URL from the workflow's details page in Teams." });
  }

  const { data: user, error: userError } = await supabaseAdmin.from("users").select("is_admin").eq("id", caller.ownerId).maybeSingle();
  if (userError) return respondInternalError(res, "account/notification-webhooks", userError);
  const isAdmin = Boolean(user?.is_admin);

  const { data: existing, error: existingError } = await supabaseAdmin
    .from("subscriptions")
    .select("owner")
    .eq("owner", caller.ownerId)
    .maybeSingle();
  if (existingError) return respondInternalError(res, "account/notification-webhooks", existingError);

  const webhookFields = {
    ...(slackWebhookUrl !== undefined && { slack_webhook_url: slackWebhookUrl || null }),
    ...(msTeamsWebhookUrl !== undefined && { ms_teams_webhook_url: msTeamsWebhookUrl || null }),
  };

  // A new or removed link starts afresh.
  const clearFailures = async () => {
    if (slackWebhookUrl !== undefined) await clearChatFailure(supabaseAdmin, caller.ownerId, "slack");
    if (msTeamsWebhookUrl !== undefined) await clearChatFailure(supabaseAdmin, caller.ownerId, "teams");
    // A new link gets what was waiting; a removed channel gets nothing. The sender
    // drops these too, so a failure here only leaves them until its next run.
    for (const channel of [slackWebhookUrl === null && ("slack" as const), msTeamsWebhookUrl === null && ("teams" as const)]) {
      if (!channel) continue;
      const failed = await dropChatAlerts(supabaseAdmin, caller.ownerId, channel);
      if (failed) console.error("[account/notification-webhooks] could not drop waiting alerts:", failed);
    }
  };

  if (!existing) {
    if (!isAdmin) {
      return res.status(409).json({ error: "An active subscription is required before configuring alert webhooks." });
    }
    // Admin-only bootstrap row — see module header. Fixed values, never
    // read from the request body.
    const { error } = await supabaseAdmin.from("subscriptions").insert({
      owner: caller.ownerId,
      plan: "agency",
      status: "active",
      ...webhookFields,
    });
    if (error) return respondInternalError(res, "account/notification-webhooks", error);
    await clearFailures();
    return res.status(200).json({ ok: true });
  }

  const { error } = await supabaseAdmin.from("subscriptions").update(webhookFields).eq("owner", caller.ownerId);
  if (error) return respondInternalError(res, "account/notification-webhooks", error);
  await clearFailures();
  return res.status(200).json({ ok: true });
}
