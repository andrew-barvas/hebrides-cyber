// Hostname allowlist for vendor "incoming webhook" URLs (Slack, MS Teams).
//
// These fields are advertised to customers as "paste your Slack/Teams
// webhook URL" — they're only ever supposed to point at the vendor's own
// service. That makes this a narrower, stronger fix than the generic
// SSRF check src/lib/ownership.ts's validateNoSsrf() does for a genuinely
// arbitrary customer URL (see src/lib/webhooks.ts, which uses that
// instead): here, nothing except the vendor's real hostnames should ever
// be accepted, so a public attacker-controlled HTTPS endpoint is rejected
// just as much as a private IP is. Without this, "Slack webhook URL" was
// validated only as "starts with https://" (still true standalone for any
// other https:// field), which makes it a free, customer-configurable
// SSRF/exfiltration proxy that fires on every scan completion.
//
// Exact-or-subdomain matching only — `hooks.slack.com.evil.com` must not
// match `hooks.slack.com`.
function matchesAllowedHost(hostname: string, allowedHosts: readonly string[]): boolean {
  const lower = hostname.toLowerCase();
  return allowedHosts.some((host) => lower === host || lower.endsWith(`.${host}`));
}

const SLACK_HOSTS = ["hooks.slack.com"] as const;

// A webhook made with Teams' Workflows app (Power Automate) lives at
// <environment>.environment.api.powerplatform.com/…/triggers/manual/paths/invoke.
const TEAMS_HOSTS = ["environment.api.powerplatform.com"] as const;
const TEAMS_PATH = /\/triggers\/[^/]+\/paths\/invoke\/?$/;

// Links Microsoft has switched off: Office 365 connectors (retired May 2026)
// and the first Workflows addresses (stopped 30 November 2025).
const RETIRED_TEAMS_HOSTS = ["outlook.office.com", "outlook.office365.com", "webhook.office.com", "logic.azure.com"] as const;

export const RETIRED_TEAMS_URL_MESSAGE =
  "Microsoft has switched off this kind of Teams link. Create a new one with the Workflows app in Teams and paste it here.";

function isValidVendorWebhookUrl(url: string, allowedHosts: readonly string[]): boolean {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  return parsed.protocol === "https:" && matchesAllowedHost(parsed.hostname, allowedHosts);
}

/** Slack's or Teams' own host, whatever the rest of the link says. */
export const isSlackHost = (url: string) => isValidVendorWebhookUrl(url, SLACK_HOSTS);
export const isTeamsHost = (url: string) => isValidVendorWebhookUrl(url, TEAMS_HOSTS);

export function isValidSlackWebhookUrl(url: string): boolean {
  return isValidVendorWebhookUrl(url, SLACK_HOSTS);
}

export function isValidTeamsWebhookUrl(url: string): boolean {
  return isValidVendorWebhookUrl(url, TEAMS_HOSTS) && TEAMS_PATH.test(new URL(url).pathname);
}

/** A saved or pasted Teams link that can no longer deliver anything. */
export function isRetiredTeamsWebhookUrl(url: string): boolean {
  return isValidVendorWebhookUrl(url, RETIRED_TEAMS_HOSTS);
}
