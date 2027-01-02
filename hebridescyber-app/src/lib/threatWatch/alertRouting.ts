// Threat Watch alert routing (docs/THREAT-WATCH.md §8.2, §8.3, §14). Pure and
// dependency-free: which route an exposure takes, which channels that route
// uses for this account, and the webhook/SIEM event shapes.
//
// Routes (defaults, §8.2):
//   urgent    Exposed, and the threat is critical or on CISA's KEV list:
//             email to the owner and team admins, Slack, Teams, webhooks, SIEM
//   exposed   Exposed, anything else: email to the owner, Slack, Teams, webhooks
//   possibly  Possibly exposed: one email per threat per account (a digest of
//             the assets), Slack, Teams
// Owners can switch each channel per route, and add team members to the email.
//
// Plans (§14): email on every paid plan; Slack, Teams, webhooks and
// escalation on Pro and up; SIEM on Agency and up. A channel the plan doesn't
// include is never sent, whatever the route says.
import { z } from "zod";
import { exploitLaunched } from "../exploitLaunch";
import type { Verdict } from "./reasons";

export const ALERT_ROUTES = ["urgent", "exposed", "possibly"] as const;
export type AlertRoute = (typeof ALERT_ROUTES)[number];

export const ALERT_CHANNELS = ["email", "slack", "teams", "webhooks", "siem"] as const;
export type AlertChannel = (typeof ALERT_CHANNELS)[number];

export type RouteChannels = Record<AlertChannel, boolean>;
export type RoutingTable = Record<AlertRoute, RouteChannels>;

export const DEFAULT_ROUTING: RoutingTable = {
  urgent: { email: true, slack: true, teams: true, webhooks: true, siem: true },
  exposed: { email: true, slack: true, teams: true, webhooks: true, siem: false },
  possibly: { email: true, slack: true, teams: true, webhooks: false, siem: false },
};

export const ROUTE_LABELS: Record<AlertRoute, { label: string; help: string }> = {
  urgent: { label: "Exposed, urgent", help: "Exposed to a critical threat, or one on CISA's list of actively exploited flaws." },
  exposed: { label: "Exposed", help: "Exposed to any other threat." },
  possibly: { label: "Possibly exposed", help: "We can see the software but not whether it has the fix. One message per threat, listing the assets." },
};

export const CHANNEL_LABELS: Record<AlertChannel, string> = {
  email: "Email",
  slack: "Slack",
  teams: "Microsoft Teams",
  webhooks: "Webhooks",
  siem: "SIEM",
};

/** Escalation defaults (§8.4): an urgent exposure still open and unassigned after 24 hours, and still open at 7 days. */
export const DEFAULT_ESCALATE_FIRST_HOURS = 24;
export const DEFAULT_ESCALATE_SECOND_HOURS = 168;

/** 1 = Possibly exposed, 2 = Exposed: the ledger's verdict level (§8.3). */
export function verdictRank(verdict: Verdict): 1 | 2 | null {
  return verdict === "exposed" ? 2 : verdict === "possibly_exposed" ? 1 : null;
}

export function routeFor(rank: 1 | 2, threat: { severity: string; kev: boolean }): AlertRoute {
  if (rank === 1) return "possibly";
  return threat.severity === "critical" || threat.kev ? "urgent" : "exposed";
}

const channelsSchema = z.object({
  email: z.boolean().optional(),
  slack: z.boolean().optional(),
  teams: z.boolean().optional(),
  webhooks: z.boolean().optional(),
  siem: z.boolean().optional(),
}).strict();

export const routingOverridesSchema = z.object({
  urgent: channelsSchema.optional(),
  exposed: channelsSchema.optional(),
  possibly: channelsSchema.optional(),
}).strict();
export type RoutingOverrides = z.infer<typeof routingOverridesSchema>;

/** The account's table: stored overrides over the defaults. Anything unreadable is ignored, so a bad row never silences alerts. */
export function resolveRouting(stored: unknown): RoutingTable {
  const parsed = routingOverridesSchema.safeParse(stored ?? {});
  const o: RoutingOverrides = parsed.success ? parsed.data : {};
  const out = {} as RoutingTable;
  for (const r of ALERT_ROUTES) out[r] = { ...DEFAULT_ROUTING[r], ...(o[r] ?? {}) };
  return out;
}

/** What the account's plan allows (§14). */
export type PlanChannels = { email: boolean; chat: boolean; webhooks: boolean; siem: boolean; escalation: boolean };

export function planChannels(access: { paid: boolean; pro: boolean; agency: boolean }): PlanChannels {
  return { email: access.paid, chat: access.pro, webhooks: access.pro, siem: access.agency, escalation: access.pro };
}

/** What the account has set up: a channel with nowhere to send is skipped, never counted as failed. */
export type Configured = { email: boolean; slack: boolean; teams: boolean; webhooks: boolean; siem: boolean };

/** The people channels (email, Slack, Teams) a route sends for this account: the ledger waits on exactly these. */
export function peopleChannels(route: AlertRoute, routing: RoutingTable, plan: PlanChannels, configured: Configured): Array<"email" | "slack" | "teams"> {
  const r = routing[route];
  const out: Array<"email" | "slack" | "teams"> = [];
  if (r.email && plan.email && configured.email) out.push("email");
  if (r.slack && plan.chat && configured.slack) out.push("slack");
  if (r.teams && plan.chat && configured.teams) out.push("teams");
  return out;
}

/** Whether a route sends webhook and SIEM events for this account. */
export function machineChannels(route: AlertRoute, routing: RoutingTable, plan: PlanChannels): { webhooks: boolean; siem: boolean } {
  const r = routing[route];
  return { webhooks: r.webhooks && plan.webhooks, siem: r.siem && plan.siem };
}

// ---- Webhook and SIEM events (§7.3, §7.4) ------------------------------------------------

export const THREAT_EVENT_TYPES = ["threat.exposure.opened", "threat.exposure.changed", "threat.exposure.resolved"] as const;
export type ThreatEventType = (typeof THREAT_EVENT_TYPES)[number];

/** New threats matching a saved search (threatSearchChannels.ts). About the public list, not an asset. */
export const PUBLISHED_EVENT = "threat.published";

/** Exploit's, which isn't launched (engagementEvents.ts, exploitLaunch.ts). */
export const ENGAGEMENT_EVENT_TYPES = ["engagement.finding_confirmed", "engagement.report_published", "engagement.retest_recorded"] as const;
export type EngagementEventType = (typeof ENGAGEMENT_EVENT_TYPES)[number];

/** Every event a webhook can subscribe to. scan.completed keeps its inline delivery (§7.3); the rest are queued. */
export const WEBHOOK_EVENT_TYPES = ["scan.completed", "scan.failed", "findings.new", PUBLISHED_EVENT, ...THREAT_EVENT_TYPES, ...ENGAGEMENT_EVENT_TYPES] as const;
export type WebhookEventType = (typeof WEBHOOK_EVENT_TYPES)[number];

/** The events to show. Without an engagement, only the ones we advertise. */
export function offeredEvents(hasEngagement: boolean): WebhookEventType[] {
  return WEBHOOK_EVENT_TYPES.filter((e) => hasEngagement || exploitLaunched() || !(ENGAGEMENT_EVENT_TYPES as readonly string[]).includes(e));
}

export function isWebhookEventType(value: unknown): value is WebhookEventType {
  return typeof value === "string" && (WEBHOOK_EVENT_TYPES as readonly string[]).includes(value);
}

/** The exposure as a webhook or SIEM event carries it: no raw evidence, only the summary in words. */
export type ThreatEventData = {
  threat: { slug: string; name: string; severity: string; kev: boolean; cves: string[] };
  exposure: {
    id: string;
    asset: { kind: string; label: string };
    verdict: Verdict;
    confidence: string;
    reason: string;
    reason_text: string;
    status: string | null;
    previous_verdict?: string | null;
    previous_status?: string | null;
    first_seen_at: string;
    last_changed_at: string;
  };
  links: { exposure: string };
};

export type ThreatEventBody = { id: string; event: ThreatEventType; created_at: string; data: ThreatEventData };
