// Down / recovered notifications for the bring-your-own uptime offering.
// One message per outage (uptimeService.ts's decideUptimeAlert decides when),
// sent to every channel the owner already configured: Slack and Teams
// webhooks on their subscription, and email. Never throws; a channel that
// fails is logged and the others still go out. False when every channel the
// owner has failed, or their settings couldn't be read.
import { sendTracked } from "./chatAlertHealth";
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml, sendEmail } from "./email";
import { forPublicLog } from "./publicLog";
import { sendPushAlert } from "./pushAlerts";
import { readForSure } from "./saveForSure";
import { sendSlackNotice } from "./slack";
import { sendTeamsNotice } from "./msTeams";
import { hostnameFromUrl } from "./ownership";
import type { UptimeAlertKind } from "./uptimeService";
import { recordNotice } from "./notices";

const SITE_URL = (process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk").replace(/\/$/, "");

export function buildUptimeMessage(kind: UptimeAlertKind, targetUrl: string): { subject: string; title: string; lines: string[] } {
  let host = targetUrl;
  try {
    host = hostnameFromUrl(targetUrl);
  } catch {
    // keep the raw value
  }
  if (kind === "down") {
    return {
      subject: `${host} is down`,
      title: `Site down: ${host}`,
      lines: [`Your UptimeRobot monitor reports ${host} as down.`, "You will get one more message when it recovers."],
    };
  }
  return {
    subject: `${host} is back up`,
    title: `Recovered: ${host}`,
    lines: [`Your UptimeRobot monitor reports ${host} as up again.`],
  };
}

export async function sendUptimeAlert(db: SupabaseClient, ownerId: string, kind: UptimeAlertKind, targetUrl: string): Promise<boolean> {
  try {
    const { subject, title, lines } = buildUptimeMessage(kind, targetUrl);
    const dashboard = `${SITE_URL}/dashboard/integrations`;
    const [sub, user] = await Promise.all([
      readForSure("the alert channels", () => db.from("subscriptions").select("slack_webhook_url, ms_teams_webhook_url").eq("owner", ownerId).maybeSingle()),
      readForSure("the owner's email", () => db.from("users").select("email").eq("id", ownerId).maybeSingle()),
    ]);

    const sends: Array<Promise<boolean>> = [];
    const outcome = (channel: string, sent: Promise<unknown>) =>
      sent.then(
        () => true,
        (err) => {
          console.error(`[uptimeAlerts] ${channel} failed:`, forPublicLog((err as Error).message));
          return false;
        }
      );
    if (sub?.slack_webhook_url) {
      sends.push(outcome("Slack", sendTracked(db, ownerId, "slack", () => sendSlackNotice(sub.slack_webhook_url as string, title, lines, dashboard))));
    }
    if (sub?.ms_teams_webhook_url) {
      sends.push(outcome("Teams", sendTracked(db, ownerId, "teams", () => sendTeamsNotice(sub.ms_teams_webhook_url as string, title, lines, dashboard))));
    }
    if (user?.email) {
      const html =
        `<div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:560px;color:#111827;">` +
        `<h2 style="margin:0 0 8px;font-size:20px;">${escapeHtml(title)}</h2>` +
        lines.map((l) => `<p style="margin:0 0 8px;font-size:14px;color:#4b5563;">${escapeHtml(l)}</p>`).join("") +
        `<p style="margin:16px 0 0;"><a href="${dashboard}">Open your uptime dashboard</a></p>` +
        `<p style="margin:16px 0 0;font-size:12px;color:#9ca3af;">Sent because you connected your UptimeRobot account to Hebrides Cyber.</p></div>`;
      const email = sendEmail({ to: user.email as string, subject, html }).then((r) => {
        if (!r.ok) throw new Error(r.error ?? "refused");
      });
      sends.push(outcome("email", email));
    }
    const sent = await Promise.all(sends);
    if (kind === "down") await sendPushAlert(db, ownerId, "/dashboard/integrations");
    // Listed when it goes: one no channel took is tried again.
    const done = sent.length === 0 || sent.includes(true);
    if (done) await recordNotice(db, { owner: ownerId, kind: "site-down", title: subject, path: "/dashboard/integrations" });
    return done;
  } catch (err) {
    console.error("[uptimeAlerts] failed:", (err as Error).message);
    return false;
  }
}
