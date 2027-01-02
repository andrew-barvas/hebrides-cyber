// Microsoft Teams alert integration — parity with src/lib/slack.ts's
// sendSlackAlert, posted to a user-configured incoming webhook URL set per-
// subscription (subscriptions.ms_teams_webhook_url — see
// sql/migrations/012_ms_teams_webhook.sql for why it's not called
// teams_webhook_url).
//
// Sends an Adaptive Card in the "message" envelope that Teams' Workflows
// webhooks take. Microsoft retired the older connector webhooks in May 2026.
//
// A 2xx means the workflow accepted the request, not that the card reached the
// channel: Power Automate posts it afterwards and doesn't report back.
import { THREAT_ALERT_ITEM_CAP, threatItemSummary, type SlackAlertPayload, type ThreatAlertItem } from "./slack";
import { isRetiredTeamsWebhookUrl, isValidTeamsWebhookUrl } from "./webhookUrlValidation";

type TextStyle = { weight?: "Bolder"; size?: "Medium"; color?: "Attention" | "Warning" | "Good"; isSubtle?: true };
type Link = { title: string; url: string };

// A TextRun is shown exactly as written. A TextBlock or FactSet reads
// markdown, and hostnames and vulnerability names aren't our text.
export function teamsLine(text: string, style: TextStyle = {}) {
  return { type: "RichTextBlock", inlines: [{ type: "TextRun", text, ...style }] };
}

const heading = (text: string, color?: TextStyle["color"]) => teamsLine(text, { weight: "Bolder", size: "Medium", ...(color && { color }) });

function scoreColor(score: number): TextStyle["color"] {
  if (score < 40) return "Attention";
  if (score < 70) return "Warning";
  return "Good";
}

function cardMessage(summary: string, body: object[], links: Link[]) {
  return {
    type: "message",
    summary,
    attachments: [
      {
        contentType: "application/vnd.microsoft.card.adaptive",
        content: {
          $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
          type: "AdaptiveCard",
          version: "1.4",
          body,
          actions: links.map((link) => ({ type: "Action.OpenUrl", ...link })),
        },
      },
    ],
  };
}

/** A titled list of lines with a dashboard link, ready to post. */
export const teamsNoticeMessage = (title: string, lines: string[], dashboardUrl: string) =>
  cardMessage(title, [heading(title), ...lines.map((text) => teamsLine(text))], [{ title: "Open dashboard", url: dashboardUrl }]);

/** Posts one card. Throws unless the workflow accepted it. */
export async function postTeams(webhookUrl: string, message: object): Promise<void> {
  if (isRetiredTeamsWebhookUrl(webhookUrl)) {
    throw new Error("Refusing to send Teams alert: Microsoft has retired this kind of webhook");
  }
  // SSRF guard: webhookUrl is customer-supplied (subscriptions.ms_teams_webhook_url)
  // and this fetch runs server-side, so refuse anything that isn't a real
  // Teams webhook host rather than trusting the "https://" check alone.
  if (!isValidTeamsWebhookUrl(webhookUrl)) {
    throw new Error("Refusing to send Teams alert: URL is not a recognised Teams webhook host");
  }
  const res = await fetch(webhookUrl, {
    method: "POST",
    redirect: "manual",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(message),
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) throw new Error(`Teams responded ${res.status}`);
}

/** New findings after a scan. Throws if it wasn't accepted, as the others do. */
export async function sendTeamsAlert(webhookUrl: string, payload: SlackAlertPayload): Promise<void> {
  await postTeams(webhookUrl, teamsAlertMessage(payload));
}

/** New findings after a scan, ready to post. */
export function teamsAlertMessage(payload: SlackAlertPayload) {
  const {
    scanId,
    targetUrl,
    score,
    findingsCount,
    criticalCount,
    highCount,
    dashboardUrl,
    newFindingsCount,
    fixedFindingsCount,
  } = payload;

  const hasChangeData = typeof newFindingsCount === "number";
  const reportUrl = `${dashboardUrl}/dashboard/scans/${scanId}`;

  const facts = hasChangeData
    ? [
        { title: "New findings", value: String(newFindingsCount) },
        { title: "Fixed since last scan", value: String(fixedFindingsCount ?? 0) },
      ]
    : [
        { title: "Critical", value: String(criticalCount) },
        { title: "High", value: String(highCount) },
      ];

  // "summary" is the plain-text preview Teams shows in notification toasts —
  // the one place findingsCount matters here, since the card body itself
  // uses the more specific new/fixed or critical/high facts above.
  const summaryLine = hasChangeData
    ? `Hebrides Cyber — ${targetUrl} scored ${score}/100, ${newFindingsCount} new finding${newFindingsCount === 1 ? "" : "s"}`
    : `Hebrides Cyber — ${targetUrl} scored ${score}/100 (${findingsCount} finding${findingsCount === 1 ? "" : "s"})`;

  return cardMessage(
    summaryLine,
    [
      heading(hasChangeData ? "Hebrides Cyber: new findings detected" : "Hebrides Cyber: scan complete"),
      teamsLine(targetUrl),
      teamsLine(`Score ${score}/100`, { weight: "Bolder", color: scoreColor(score) }),
      { type: "FactSet", facts },
    ],
    [{ title: "View full report", url: reportUrl }],
  );
}

/**
 * Emerging-threat alert (src/lib/emergingThreatAlerts.ts), parity with
 * slack.ts's sendSlackThreatAlert. Throws on a non-2xx response so the caller
 * only marks an alert delivered after a send that was accepted.
 */
export async function sendTeamsThreatAlert(webhookUrl: string, items: ThreatAlertItem[], dashboardUrl: string): Promise<void> {
  if (items.length > 0) await postTeams(webhookUrl, teamsThreatMessage(items, dashboardUrl));
}

/** Newly exploited flaws that match, ready to post. */
export function teamsThreatMessage(items: ThreatAlertItem[], dashboardUrl: string) {
  const shown = items.slice(0, THREAT_ALERT_ITEM_CAP);
  const title =
    items.length === 1
      ? "Hebrides Cyber: a newly exploited vulnerability matches your site"
      : `Hebrides Cyber: ${items.length} newly exploited vulnerabilities match your sites`;
  const lines = shown.flatMap((item) => [
    teamsLine(`${item.cveId} on ${item.host}`, { weight: "Bolder" }),
    teamsLine(`${item.vulnerabilityName ? `${item.vulnerabilityName}. ` : ""}${threatItemSummary(item)}.`),
  ]);
  if (items.length > shown.length) lines.push(teamsLine(`${items.length - shown.length} more in the email`));

  return cardMessage(
    title,
    [
      heading(title, "Attention"),
      teamsLine("CISA has added these to its Known Exploited Vulnerabilities catalog: attackers are using them now.", { isSubtle: true }),
      ...lines,
    ],
    [
      { title: "Open dashboard", url: `${dashboardUrl}/dashboard` },
      ...(items.length === 1 ? [{ title: "Latest report", url: items[0].reportUrl }] : []),
    ],
  );
}

/**
 * A titled list of lines with a dashboard link: for change notices
 * (attackSurfaceMonitor.ts). Throws on a non-2xx response.
 */
export async function sendTeamsNotice(webhookUrl: string, title: string, lines: string[], dashboardUrl: string): Promise<void> {
  await postTeams(webhookUrl, teamsNoticeMessage(title, lines, dashboardUrl));
}
