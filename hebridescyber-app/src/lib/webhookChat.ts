// Webhooks pointed at a Slack or Teams channel. Neither can read our events:
// Teams' workflow takes only an Adaptive Card and Slack only its own format.
// So a link to either gets the event as a readable message instead, and an
// account can post to as many channels as it has webhooks.
import { slackNoticeMessage } from "./slack";
import { teamsNoticeMessage } from "./msTeams";
import { isRetiredTeamsWebhookUrl, isSlackHost, isTeamsHost, isValidTeamsWebhookUrl, RETIRED_TEAMS_URL_MESSAGE } from "./webhookUrlValidation";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
export const NOT_A_TEAMS_LINK = "That isn't a Teams webhook link. Copy the webhook URL from the workflow's details page in Teams.";
const MAX_FINDINGS = 10;
const MAX_LINE = 300;

export type WebhookKind = "slack" | "teams";

export function chatKind(url: string): WebhookKind | null {
  if (isSlackHost(url)) return "slack";
  return isTeamsHost(url) || isRetiredTeamsWebhookUrl(url) ? "teams" : null;
}

/** Why a chat link can't work, or null. */
export function chatLinkProblem(url: string): string | null {
  if (isRetiredTeamsWebhookUrl(url)) return RETIRED_TEAMS_URL_MESSAGE;
  return isTeamsHost(url) && !isValidTeamsWebhookUrl(url) ? NOT_A_TEAMS_LINK : null;
}

/** An address as we show or record it: a chat link's path, and any link's query, can be the key to it. */
export function shownUrl(url: string): string {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return "…";
  }
  if (chatKind(url)) return `${u.origin}/…`;
  return `${u.origin}${u.pathname}${u.search ? "?…" : ""}`;
}

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v && typeof v === "object" ? (v as Obj) : {});
const str = (v: unknown): string => (typeof v === "string" ? v.slice(0, MAX_LINE) : "");
const num = (v: unknown): number => (typeof v === "number" ? v : 0);
const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

type Message = { title: string; lines: string[]; url: string };

const TITLES: Record<string, string> = {
  "threat.exposure.opened": "Threat Watch: newly exposed",
  "threat.exposure.changed": "Threat Watch: exposure changed",
  "threat.exposure.resolved": "Threat Watch: exposure resolved",
  "engagement.finding_confirmed": "Penetration test: finding confirmed",
  "engagement.report_published": "Penetration test: report published",
  "engagement.retest_recorded": "Penetration test: retest result recorded",
};

const scoreLine = (score: unknown) => (typeof score === "number" ? `Score ${score}/100` : "No score for this scan");

function describe(event: string, data: Obj): Message {
  const links = obj(data.links);
  const url = str(links.scan) || str(links.exposure) || str(links.engagement) || `${SITE_URL}/dashboard`;
  if (event === "webhook.test") {
    return { title: "Test message from Hebrides Cyber", lines: ["Alerts for your account will be posted here."], url: `${SITE_URL}/dashboard/integrations` };
  }
  if (event === "scan.completed") {
    const counts = ["critical", "high", "medium", "low"].filter((s) => num(obj(data.counts)[s]) > 0).map((s) => `${num(obj(data.counts)[s])} ${s}`);
    const change = typeof data.new_finding_count === "number" ? `${data.new_finding_count} new, ${num(data.fixed_finding_count)} fixed since the last scan` : "";
    return { title: "Scan complete", lines: [str(data.target_url), scoreLine(data.score), counts.join(", "), change], url: `${SITE_URL}/dashboard/scans/${encodeURIComponent(str(data.scan_id))}` };
  }
  if (event === "scan.failed") return { title: "Scan failed", lines: [str(data.target_url), str(data.message)], url };
  if (event === "findings.new") {
    const listed = (Array.isArray(data.findings) ? data.findings : []).slice(0, MAX_FINDINGS).map(obj);
    const total = num(data.new_finding_count);
    const more = total - listed.length;
    return {
      title: `${total} new finding${total === 1 ? "" : "s"}`,
      lines: [str(data.target_url), scoreLine(data.score), ...listed.map((f) => `${capital(str(f.severity))}: ${str(f.title)}`), more > 0 ? `${more} more in the report` : ""],
      url,
    };
  }
  if (event === "threat.published") {
    const search = obj(data.search);
    const listed = (Array.isArray(data.threats) ? data.threats : []).slice(0, MAX_FINDINGS).map(obj);
    const total = num(data.total);
    return {
      title: `${total} new threat${total === 1 ? "" : "s"}: ${str(search.description)}`,
      lines: [...listed.map((t) => `${str(t.product)}: ${str(t.name)}${t.exploited === true ? ". Being exploited" : ""}`), total > listed.length ? `${total - listed.length} more on the list` : ""],
      url: str(search.url) || `${SITE_URL}/threats`,
    };
  }
  if (event.startsWith("threat.")) {
    const exposure = obj(data.exposure);
    return { title: TITLES[event] ?? "Threat Watch", lines: [str(obj(data.threat).name), str(obj(exposure.asset).label), str(exposure.reason_text)], url };
  }
  return { title: TITLES[event] ?? `Hebrides Cyber: ${event}`, lines: [str(data.reference), capital(str(data.severity))], url };
}

/** The message for a chat link, or null for an address that takes the event itself. Throws when the link can't work. */
export function forChat(url: string, body: { event?: unknown; data?: unknown }): string | null {
  const kind = chatKind(url);
  if (!kind) return null;
  const problem = chatLinkProblem(url);
  if (problem) throw new Error(problem);
  const { title, lines, url: link } = describe(String(body.event ?? "update"), obj(body.data));
  const shown = lines.filter(Boolean);
  return JSON.stringify(kind === "teams" ? teamsNoticeMessage(title, shown, link) : slackNoticeMessage(title, shown.length > 0 ? shown : [title], link));
}
