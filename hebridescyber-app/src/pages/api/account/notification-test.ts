// POST /api/account/notification-test { provider: "slack" | "teams" } sends a
// test message to the caller's saved chat webhook, so a wrong link shows up now
// and not as a missed alert. Only the saved link is used, never one in the request.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { CHAT_CHANNEL_NAMES, clearChatFailure } from "@/lib/chatAlertHealth";
import { respondInternalError } from "@/lib/apiError";
import { sendTeamsNotice } from "@/lib/msTeams";
import { planGate } from "@/lib/planAccess";
import { checkRateLimit } from "@/lib/rateLimit";
import { sendSlackNotice } from "@/lib/slack";
import { parseBody } from "@/lib/validate";
import { isRetiredTeamsWebhookUrl, RETIRED_TEAMS_URL_MESSAGE } from "@/lib/webhookUrlValidation";

const ROUTE = "account/notification-test";
const bodySchema = z.object({ provider: z.enum(["slack", "teams"]) });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") {
    return res.status(403).json({ error: "Notification webhooks can only be managed from a logged-in session, not with an API key." });
  }

  const parsed = parseBody(bodySchema, req.body, res);
  if (!parsed) return;
  const name = CHAT_CHANNEL_NAMES[parsed.provider];

  // The plan the alerts themselves need: a test that works must mean alerts will.
  const gate = await planGate(supabaseAdmin, caller.ownerId, "pro");
  if (gate === "error") return respondInternalError(res, ROUTE, { message: "could not read the plan" });
  if (gate === "denied") return res.status(403).json({ error: "Slack and Microsoft Teams alerts need the Pro or Agency plan." });

  const limit = await checkRateLimit(caller.ownerId, "notification-test", { max: 10, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many test messages. Try again later." });
  }

  const { data, error } = await supabaseAdmin
    .from("subscriptions")
    .select("slack_webhook_url, ms_teams_webhook_url")
    .eq("owner", caller.ownerId)
    .maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error);
  const url = (parsed.provider === "slack" ? data?.slack_webhook_url : data?.ms_teams_webhook_url) as string | null | undefined;
  if (!url) return res.status(409).json({ error: `Save a ${name} link first.` });
  if (parsed.provider === "teams" && isRetiredTeamsWebhookUrl(url)) return res.status(409).json({ error: RETIRED_TEAMS_URL_MESSAGE });

  const send = parsed.provider === "slack" ? sendSlackNotice : sendTeamsNotice;
  const site = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  try {
    await send(url, "Test message from Hebrides Cyber", ["Alerts for your account will be posted here."], `${site}/dashboard/integrations`);
  } catch (err) {
    console.error("[account/notification-test] test message refused:", name, (err as Error).message);
    return res.status(502).json({ error: `${name} didn't accept the test message. Check the link, or create a new one.` });
  }
  await clearChatFailure(supabaseAdmin, caller.ownerId, parsed.provider);
  return res.status(200).json({ ok: true });
}
