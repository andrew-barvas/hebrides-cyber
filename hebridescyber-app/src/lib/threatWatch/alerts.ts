// Threat Watch alerts (docs/THREAT-WATCH.md §7.3, §7.4, §8), run by
// src/scripts/run-threat-watch.ts after the engine.
//
// 1. Read threat_exposure_events after the `alerts` watermark (its numeric id;
//    the table is append-only, so the id only grows). Note which exposures
//    changed, and how.
// 2. Ledger (§8.3): an exposure that is now Exposed or Possibly exposed, and
//    not closed, gets a threat_alerts row for its verdict level, unless it has
//    one. The ledger is unique per (owner, threat, asset, level), so it alerts
//    once per asset per level, and a Possibly → Exposed upgrade adds a row and
//    alerts again. A resolved exposure's rows are deleted, so a reopen alerts
//    again.
// 3. Webhook and SIEM events: threat.exposure.opened (first row), .changed
//    (verdict or status) and .resolved, queued with a stable event id.
// 4. The watermark moves only when steps 2 and 3 wrote everything.
// 5. Send: unsent ledger rows, grouped per account, threat and route, so
//    several assets on one threat in one run go as one message (a digest for
//    Possibly exposed). Each channel that delivers is recorded on the rows
//    (channels_sent), so a failed channel is retried by the next run and a
//    delivered one never repeats; notified_at is stamped once every channel
//    the route needs has delivered. After MAX_SEND_ATTEMPTS, or after
//    UNSENT_MAX_DAYS, the row is given up on and audited.
// 6. Escalation (§8.4): an urgent Exposed exposure still open and unassigned
//    escalate_first_hours after its alert goes to the team admins and the
//    on-call integration; still open at escalate_second_hours, again.
//
// Copy is defensive only: the threat, what we saw, and where the fix is.
import { membersTurnedAway } from "../teamTwoStep";
import { NO_CHANNEL, TOO_LATE } from "./alertHistoryText";
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent, type AuditEvent } from "../audit";
import { isMissingSchemaError } from "../dbErrors";
import { chunk, readAllRows } from "../pagedRead";
import { AGENT_AVAILABLE } from "../deviceAgent/agentRelease";
import { loadEligibleOwners, type OwnerContext } from "../emergingThreatAlerts";
import { escapeHtml, sendEmail, type SendEmailInput, type SendEmailResult } from "../email";
import { sendTeamsNotice } from "../msTeams";
import { triggerOncallNotice, type OncallNotice } from "../oncallAlerts";
import { sendPushAlert } from "../pushAlerts";
import { planIncludes } from "../planAccess";
import { forwardToSiem, type SiemPayload } from "../siemIntegration";
import { sendSlackNotice } from "../slack";
import { enqueueWebhookEvent, eventIdFor, type EnqueueOutcome, type QueuedEvent } from "../webhookQueue";
import {
  DEFAULT_ESCALATE_FIRST_HOURS,
  DEFAULT_ESCALATE_SECOND_HOURS,
  machineChannels,
  peopleChannels,
  planChannels,
  resolveRouting,
  routeFor,
  verdictRank,
  type AlertRoute,
  type PlanChannels,
  type RoutingTable,
  type ThreatEventBody,
  type ThreatEventType,
} from "./alertRouting";
import { personKey, responsibleFor } from "./alertResponsible";
import { readThreatSwitches, threatWatchEnabled } from "./config";
import { toExposureView, type ExposureDbRow, type ExposureView } from "./exposures";
import type { AssetKind } from "./reasons";
import { SETTLED_STATUSES, type ExposureStatus } from "./transitions";
import { RUN_JOBS } from "./watermark";
import { recordNotice } from "../notices";

export { DEFAULT_ESCALATE_FIRST_HOURS, DEFAULT_ESCALATE_SECOND_HOURS };
export const ALERT_JOB = RUN_JOBS.alerts;
export const FIRST_RUN_LOOKBACK_DAYS = 7;
/** A run that died holding the lease loses it after this long. */
export const LEASE_MINUTES = 20;
export const EVENT_PAGE = 1000;
export const MAX_EVENTS_PER_RUN = 10_000;
/**
 * When each try at sending an alert is due, in hours after the alert was made.
 * The gaps grow, so an outage of a day or two at the email provider delays an
 * alert rather than losing it.
 */
export const RETRY_AFTER_HOURS = [0, 1, 2, 4, 8, 16, 32, 48, 72] as const;
export const MAX_SEND_ATTEMPTS = RETRY_AFTER_HOURS.length;
/** The hourly run doesn't start on the minute: one a little early still counts. */
const RETRY_EARLY_MS = 10 * 60_000;
export const UNSENT_MAX_DAYS = 14;
const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

/** Is the next try at sending this due? The first always is. */
export function retryDue(attempts: number, createdAt: string, now: Date): boolean {
  return attempts === 0 || now.getTime() >= Date.parse(createdAt) + RETRY_AFTER_HOURS[Math.min(attempts, MAX_SEND_ATTEMPTS - 1)] * HOUR_MS - RETRY_EARLY_MS;
}

/** Events that make a change worth a threat.exposure.changed. */
const CHANGE_KINDS = new Set(["verdict_changed", "status_changed", "risk_requested", "risk_accepted", "risk_rejected", "acceptance_expired", "reopened", "not_affected_requested", "not_affected_approved", "not_affected_rejected"]);
/** Events after which earlier alerts no longer stand: a reopen alerts afresh. */
const RESET_KINDS = new Set(["verified", "closed", "reopened"]);

export type AlertDeps = {
  sendEmail: (input: SendEmailInput) => Promise<SendEmailResult>;
  sendSlack: (url: string, title: string, lines: string[], link: string) => Promise<void>;
  sendTeams: (url: string, title: string, lines: string[], link: string) => Promise<void>;
  forwardSiem: (supabase: SupabaseClient, ownerId: string, payload: SiemPayload) => Promise<void>;
  triggerOncall: (supabase: SupabaseClient, ownerId: string, notice: OncallNotice) => Promise<{ sent: number; errors: string[] }>;
  push: (supabase: SupabaseClient, ownerId: string, url: `/${string}`) => Promise<void>;
  enqueueWebhook: (supabase: SupabaseClient, ownerId: string, event: QueuedEvent) => Promise<EnqueueOutcome>;
  audit: (supabase: SupabaseClient, event: AuditEvent) => Promise<void>;
};

export const realDeps: AlertDeps = {
  sendEmail,
  sendSlack: sendSlackNotice,
  sendTeams: sendTeamsNotice,
  forwardSiem: forwardToSiem,
  triggerOncall: triggerOncallNotice,
  push: sendPushAlert,
  enqueueWebhook: enqueueWebhookEvent,
  audit: logAuditEvent,
};

export type AlertRunOptions = {
  now?: Date;
  dryRun?: boolean;
  siteUrl?: string;
  log?: (line: string) => void;
  deps?: Partial<AlertDeps>;
};

export type AlertRunSummary = {
  skipped: string | null;
  migrationPending: boolean;
  eventsRead: number;
  watermark: number | null;
  ledgerAdded: number;
  ledgerCleared: number;
  machineEvents: number;
  messagesSent: number;
  alertsNotified: number;
  gaveUp: number;
  escalations: number;
  errors: string[];
};

// ---- Reads ----------------------------------------------------------------------------------

type EventRow = { id: number; exposure_id: string; owner: string; kind: string; from_value: string | null; to_value: string | null };

type ExposureRow = ExposureDbRow & { owner: string; threat_id: string; assignee: string | null; first_alerted_at: string | null };
const EXPOSURE_SELECT = "id, owner, threat_id, asset_id, verdict, confidence, reason, evidence, status, check_error, assignee, first_seen_at, last_checked_at, last_changed_at, first_alerted_at";

type LedgerRow = {
  id: string;
  owner: string;
  threat_id: string;
  asset_id: string;
  exposure_id: string;
  verdict_rank: 1 | 2;
  route: AlertRoute;
  channels_sent: string[];
  attempts: number;
  created_at: string;
  notified_at: string | null;
  escalated_first_at: string | null;
  escalated_second_at: string | null;
};
const LEDGER_SELECT = "id, owner, threat_id, asset_id, exposure_id, verdict_rank, route, channels_sent, attempts, created_at, notified_at, escalated_first_at, escalated_second_at";

export type ThreatMeta = { id: string; slug: string; name: string; severity: string; kev: boolean; cves: string[] };

type Fail = { message: string; code?: string } | null;

function chunks<T>(items: T[], size = 200): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}

export async function selectIn<T>(supabase: SupabaseClient, table: string, columns: string, col: string, ids: string[]): Promise<T[]> {
  const out: T[] = [];
  for (const part of chunks([...new Set(ids)])) {
    const { data, error } = await supabase.from(table).select(columns).in(col, part);
    if (error) throw new Error(`Could not read ${table}: ${(error as Fail)!.message}`);
    out.push(...((data ?? []) as T[]));
  }
  return out;
}

export async function loadThreatMeta(supabase: SupabaseClient, ids: string[]): Promise<Map<string, ThreatMeta>> {
  const out = new Map<string, ThreatMeta>();
  if (ids.length === 0) return out;
  const threats = await selectIn<{ id: string; slug: string; name: string; severity: string }>(supabase, "threats", "id, slug, name, severity", "id", ids);
  const cves = await selectIn<{ threat_id: string; cve_id: string; kev_date_added: string | null }>(supabase, "threat_cves", "threat_id, cve_id, kev_date_added", "threat_id", ids);
  for (const t of threats) out.set(t.id, { ...t, kev: false, cves: [] });
  for (const c of cves) {
    const t = out.get(c.threat_id);
    if (!t) continue;
    t.cves.push(c.cve_id);
    if (c.kev_date_added) t.kev = true;
  }
  return out;
}

export type OwnerSettings = { routing: RoutingTable; extraRecipients: string[]; firstHours: number; secondHours: number; changeAlerts: boolean; emailResponsible: boolean };

export async function loadOwnerSettings(supabase: SupabaseClient, owners: string[]): Promise<Map<string, OwnerSettings>> {
  const rows = await selectIn<{ owner: string; channels: unknown; extra_recipients: string[] | null; escalate_first_hours: number; escalate_second_hours: number; change_alerts?: boolean; email_responsible?: boolean }>(
    supabase, "threat_alert_routes", "*", "owner", owners
  );
  const out = new Map<string, OwnerSettings>();
  for (const r of rows) {
    out.set(r.owner, { routing: resolveRouting(r.channels), extraRecipients: r.extra_recipients ?? [], firstHours: r.escalate_first_hours, secondHours: r.escalate_second_hours, changeAlerts: r.change_alerts !== false, emailResponsible: r.email_responsible === true });
  }
  return out;
}

export function settingsFor(settings: Map<string, OwnerSettings>, owner: string): OwnerSettings {
  return settings.get(owner) ?? { routing: resolveRouting(null), extraRecipients: [], firstHours: DEFAULT_ESCALATE_FIRST_HOURS, secondHours: DEFAULT_ESCALATE_SECOND_HOURS, changeAlerts: true, emailResponsible: false };
}

export function accessFor(owner: OwnerContext): PlanChannels {
  const active = owner.isAdmin || owner.status === "active";
  return planChannels({ paid: active, pro: owner.isAdmin || (active && planIncludes(owner.plan, "pro")), agency: owner.isAdmin || (active && planIncludes(owner.plan, "agency")) });
}

/** Who to tell, by user id: the owner, team admins on urgent routes, and the extra recipients who are still on the team. */
export async function recipientIds(supabase: SupabaseClient, ownerId: string, withAdmins: boolean, extra: string[]): Promise<string[]> {
  // A failed read throws: "couldn't look up who to tell" must never read as "nobody to tell".
  const ids = new Set<string>([ownerId]);
  if (withAdmins || extra.length > 0) {
    const { data: team, error: teamError } = await supabase.from("teams").select("id, two_step_required_from").eq("owner_id", ownerId).maybeSingle();
    if (teamError) throw new Error(`could not read the team: ${teamError.message}`);
    if (team) {
      const { data: members, error: memberError } = await supabase.from("team_members").select("user_id, role").eq("team_id", (team as { id: string }).id);
      if (memberError) throw new Error(`could not read team members: ${memberError.message}`);
      const away = await membersTurnedAway(supabase, team as { id: string; two_step_required_from: string | null });
      for (const m of (members ?? []) as Array<{ user_id: string; role: string }>) {
        if (away.has(m.user_id)) continue;
        if ((withAdmins && m.role === "admin") || extra.includes(m.user_id)) ids.add(m.user_id);
      }
    }
  }
  return [...ids].slice(0, 25);
}

export async function emailsOf(supabase: SupabaseClient, ids: string[]): Promise<string[]> {
  const { data: users, error: userError } = await supabase.from("users").select("id, email").in("id", ids);
  if (userError) throw new Error(`could not read recipients: ${userError.message}`);
  const emails = ((users ?? []) as Array<{ email: string | null }>).map((u) => u.email).filter((e): e is string => typeof e === "string" && e.includes("@"));
  return [...new Set(emails)];
}

// ---- Message copy ---------------------------------------------------------------------------

/** A page of ours, opened on the account it is about: whoever reads the message may only be on its team. */
export const onAccount = <P extends `/${string}`>(path: P, owner: string) => `${path}?account=${encodeURIComponent(owner)}` as const;
export const threatPath = (slug: string, owner: string) => onAccount(`/dashboard/threats/${encodeURIComponent(slug)}`, owner);

export function threatLink(siteUrl: string, slug: string, owner: string): string {
  return `${siteUrl}${threatPath(slug, owner)}`;
}

export function alertTitle(route: AlertRoute, threat: ThreatMeta, assetCount: number): string {
  const n = assetCount === 1 ? "1 asset" : `${assetCount} assets`;
  if (route === "possibly") return `Possibly exposed: ${threat.name} (${n})`;
  return `${route === "urgent" ? "Urgent: " : ""}Exposed: ${threat.name} (${n})`;
}

export function alertLines(views: ExposureView[]): string[] {
  const lines = views.slice(0, 20).map((v) => `${v.asset.label} (${v.asset.kindLabel}): ${v.reasonText}`);
  if (views.length > 20) lines.push(`…and ${views.length - 20} more on the threat page.`);
  return lines;
}

const ACCOUNT_FOOTER = "You get this because Threat Watch alerts are on for your account. Change where they go under Integrations, Threat Watch alerts.";
const RESPONSIBLE_FOOTER = "You get this because you're down as responsible for these assets. The account owner can change that in the asset register, or turn these emails off.";

export function alertEmail(route: AlertRoute, threat: ThreatMeta, views: ExposureView[], siteUrl: string, owner: string, agentAvailable = AGENT_AVAILABLE, footer = ACCOUNT_FOOTER): { subject: string; html: string } {
  const subject = alertTitle(route, threat, views.length);
  const intro = route === "possibly"
    ? `We can see software affected by this threat, but not whether it has the fix. Check the version on each of these${agentAvailable ? ", or install the device agent so we can tell you" : ""}.`
    : "We saw a version this threat's fix doesn't cover. Apply the vendor's fix, then we'll confirm it on the next check.";
  const why = threat.kev ? "<p>This flaw is on CISA's list of vulnerabilities that are being exploited now.</p>" : "";
  const items = alertLines(views).map((l) => `<li>${escapeHtml(l)}</li>`).join("");
  const link = threatLink(siteUrl, threat.slug, owner);
  const html = `<p>${escapeHtml(intro)}</p>${why}<ul>${items}</ul><p><a href="${escapeHtml(link)}">See the fix and every affected asset</a></p><p style="color:#666;font-size:12px">${escapeHtml(footer)}</p>`;
  return { subject, html };
}

export function escalationEmail(level: 1 | 2, threat: ThreatMeta, views: ExposureView[], hours: number, siteUrl: string, owner: string): { subject: string; html: string } {
  const age = hours >= 48 ? `${Math.round(hours / 24)} days` : `${hours} hours`;
  const subject = `${level === 2 ? "Still open" : "Not picked up yet"}: ${threat.name} (${views.length === 1 ? "1 asset" : `${views.length} assets`})`;
  const lead = level === 2
    ? `These assets have been exposed to ${threat.name} for ${age} and are still open.`
    : `These assets have been exposed to ${threat.name} for ${age} and nobody has picked them up yet.`;
  const items = alertLines(views).map((l) => `<li>${escapeHtml(l)}</li>`).join("");
  const link = threatLink(siteUrl, threat.slug, owner);
  const html = `<p>${escapeHtml(lead)} Assign someone and apply the fix.</p><ul>${items}</ul><p><a href="${escapeHtml(link)}">Open the threat</a></p>`;
  return { subject, html };
}

/** The webhook and SIEM body for one exposure (§7.3). No raw evidence: the reason in words. */
export function threatEventBody(type: ThreatEventType, eventId: string, createdAt: string, threat: ThreatMeta, view: ExposureView, siteUrl: string, owner: string, previous: { verdict?: string | null; status?: string | null } = {}): ThreatEventBody {
  return {
    id: eventId,
    event: type,
    created_at: createdAt,
    data: {
      threat: { slug: threat.slug, name: threat.name, severity: threat.severity, kev: threat.kev, cves: threat.cves },
      exposure: {
        id: view.id,
        asset: { kind: view.asset.kind, label: view.asset.label },
        verdict: view.verdict,
        confidence: view.confidence,
        reason: view.reason,
        reason_text: view.reasonText,
        status: view.status,
        ...(previous.verdict !== undefined ? { previous_verdict: previous.verdict } : {}),
        ...(previous.status !== undefined ? { previous_status: previous.status } : {}),
        first_seen_at: view.firstSeenAt,
        last_changed_at: view.lastChangedAt,
      },
      links: { exposure: threatLink(siteUrl, threat.slug, owner) },
    },
  };
}

// ---- Planning (pure) ------------------------------------------------------------------------

export type ExposureChange = {
  exposureId: string;
  maxEventId: number;
  kinds: Set<string>;
  firstFrom: { verdict: string | null; status: string | null };
};

/** Folds a page of events into one change per exposure. */
export function foldEvents(events: EventRow[]): Map<string, ExposureChange> {
  const out = new Map<string, ExposureChange>();
  const STATUS_KINDS = new Set(["opened", "reopened", "verified", "closed", "status_changed", "risk_requested", "risk_accepted", "risk_rejected", "acceptance_expired", "not_affected_requested", "not_affected_approved", "not_affected_rejected"]);
  for (const e of events) {
    let c = out.get(e.exposure_id);
    if (!c) {
      c = { exposureId: e.exposure_id, maxEventId: e.id, kinds: new Set(), firstFrom: { verdict: null, status: null } };
      out.set(e.exposure_id, c);
    }
    c.maxEventId = Math.max(c.maxEventId, e.id);
    c.kinds.add(e.kind);
    if (e.kind === "verdict_changed" && c.firstFrom.verdict === null) c.firstFrom.verdict = e.from_value;
    if (STATUS_KINDS.has(e.kind) && c.firstFrom.status === null) c.firstFrom.status = e.from_value;
  }
  return out;
}

export type LedgerPlan = {
  insert: Array<{ owner: string; threat_id: string; asset_id: string; exposure_id: string; verdict_rank: 1 | 2; route: AlertRoute }>;
  clearExposure: boolean;
  machine: { type: ThreatEventType; route: AlertRoute } | null;
};

/** What one exposure's change means for the ledger and the machine events. Pure. */
export function planLedger(exposure: Pick<ExposureRow, "id" | "owner" | "threat_id" | "asset_id" | "verdict" | "status">, change: ExposureChange, existing: Array<Pick<LedgerRow, "verdict_rank" | "route">>, threat: { severity: string; kev: boolean }): LedgerPlan {
  const rank = verdictRank(exposure.verdict);
  const active = rank !== null && exposure.status !== null && !SETTLED_STATUSES.has(exposure.status as ExposureStatus);
  const reset = [...change.kinds].some((k) => RESET_KINDS.has(k));
  const standing = reset ? [] : existing;
  const highestRoute = (rows: Array<Pick<LedgerRow, "verdict_rank" | "route">>): AlertRoute | null =>
    rows.length === 0 ? null : [...rows].sort((a, b) => b.verdict_rank - a.verdict_rank)[0].route;

  if (!active) {
    const route = highestRoute(existing);
    if (existing.length === 0 || route === null) return { insert: [], clearExposure: false, machine: null };
    return { insert: [], clearExposure: true, machine: { type: "threat.exposure.resolved", route } };
  }

  const route = routeFor(rank!, threat);
  const has = standing.some((r) => r.verdict_rank === rank);
  const insert = has ? [] : [{ owner: exposure.owner, threat_id: exposure.threat_id, asset_id: exposure.asset_id, exposure_id: exposure.id, verdict_rank: rank!, route }];
  let machine: LedgerPlan["machine"] = null;
  if (standing.length === 0) machine = { type: "threat.exposure.opened", route };
  else if (insert.length > 0 || [...change.kinds].some((k) => CHANGE_KINDS.has(k))) machine = { type: "threat.exposure.changed", route };
  return { insert, clearExposure: reset && existing.length > 0, machine };
}

// ---- The run --------------------------------------------------------------------------------

async function readWatermark(supabase: SupabaseClient): Promise<{ id: number | null; exists: boolean; migrationPending: boolean }> {
  const { data, error } = await supabase.from("threat_watch_runs").select("job, watermark_id").eq("job", ALERT_JOB).maybeSingle();
  if (error) {
    if (isMissingSchemaError(error)) return { id: null, exists: false, migrationPending: true };
    throw new Error(`Could not read the alerts watermark: ${error.message}`);
  }
  const row = data as { watermark_id: number | string | null } | null;
  return { id: row?.watermark_id === null || row?.watermark_id === undefined ? null : Number(row.watermark_id), exists: Boolean(row), migrationPending: false };
}

async function readEvents(supabase: SupabaseClient, watermark: number | null, now: Date): Promise<EventRow[]> {
  const out: EventRow[] = [];
  let after = watermark;
  const since = new Date(now.getTime() - FIRST_RUN_LOOKBACK_DAYS * DAY_MS).toISOString();
  while (out.length < MAX_EVENTS_PER_RUN) {
    let q = supabase.from("threat_exposure_events").select("id, exposure_id, owner, kind, from_value, to_value");
    q = after === null ? q.gte("at", since) : q.gt("id", after);
    const { data, error } = await q.order("id", { ascending: true }).limit(EVENT_PAGE);
    if (error) throw new Error(`Could not read exposure events: ${error.message}`);
    const page = ((data ?? []) as EventRow[]).map((e) => ({ ...e, id: Number(e.id) }));
    out.push(...page);
    if (page.length < EVENT_PAGE) break;
    after = page[page.length - 1].id;
  }
  return out;
}

/** How long an evaluation may take to write an exposure's history after the exposure itself. */
const SETTLE_MS = HOUR_MS;

/**
 * Open exposures that were never alerted, as if they had just opened. An
 * exposure is saved before its history, and only the history leads here: when
 * that write fails, the next evaluation sees nothing new, so without this
 * nobody would ever be told.
 */
async function unalerted(supabase: SupabaseClient, owners: Map<string, OwnerContext>, now: Date): Promise<ExposureChange[]> {
  type Open = Pick<ExposureRow, "id" | "owner" | "verdict" | "last_changed_at">;
  const open = await readAllRows<Open>(() =>
    supabase
      .from("threat_exposures")
      .select("id, owner, verdict, last_changed_at")
      .eq("status", "open")
      .in("verdict", ["exposed", "possibly_exposed"])
      .gte("last_changed_at", new Date(now.getTime() - FIRST_RUN_LOOKBACK_DAYS * DAY_MS).toISOString())
      .lt("last_changed_at", new Date(now.getTime() - SETTLE_MS).toISOString())
  );
  if (!open.ok) throw new Error(`Could not look for exposures nobody was told about: ${open.error.message}`);
  const mine = open.rows.filter((e) => owners.has(e.owner));
  const told = new Map<string, number>();
  for (const l of await selectIn<Pick<LedgerRow, "exposure_id" | "verdict_rank">>(supabase, "threat_alerts", "exposure_id, verdict_rank", "exposure_id", mine.map((e) => e.id))) {
    told.set(l.exposure_id, Math.max(told.get(l.exposure_id) ?? 0, l.verdict_rank));
  }
  return mine
    .filter((e) => (told.get(e.id) ?? 0) < verdictRank(e.verdict)!)
    // No event to number it by: the time it changed stays the same if this has to be tried again.
    .map((e) => ({ exposureId: e.id, maxEventId: Date.parse(e.last_changed_at), kinds: new Set(["opened"]), firstFrom: { verdict: null, status: null } }));
}

function emptySummary(): AlertRunSummary {
  return { skipped: null, migrationPending: false, eventsRead: 0, watermark: null, ledgerAdded: 0, ledgerCleared: 0, machineEvents: 0, messagesSent: 0, alertsNotified: 0, gaveUp: 0, escalations: 0, errors: [] };
}

export async function runThreatAlerts(supabase: SupabaseClient, opts: AlertRunOptions = {}): Promise<AlertRunSummary> {
  const now = opts.now ?? new Date();
  const nowIso = now.toISOString();
  const log = opts.log ?? (() => {});
  const deps: AlertDeps = { ...realDeps, ...(opts.deps ?? {}) };
  const siteUrl = opts.siteUrl ?? process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  const summary = emptySummary();
  if (!threatWatchEnabled()) return { ...summary, skipped: "THREAT_WATCH_ENABLED is not true" };
  const off = await readThreatSwitches(supabase);
  if (off === null) return { ...summary, skipped: "could not read the kill switches", errors: ["Could not read tool_kill_switches; not sending alerts."] };
  if (off.has("threat_watch.alerts")) return { ...summary, skipped: "the threat_watch.alerts switch is off" };

  const mark = await readWatermark(supabase);
  if (mark.migrationPending) return { ...summary, migrationPending: true, skipped: "migration 094 is not applied" };

  // One alert run at a time: the 6-hourly and hourly workflows can overlap, and
  // two runs sending the same unsent rows would send them twice.
  if (!opts.dryRun) {
    const lease = await takeLease(supabase, now);
    if (lease !== true) return { ...summary, skipped: lease === false ? "another alert run is in progress" : lease, errors: lease === false ? [] : [lease] };
  }
  try {
    const owners = new Map((await loadEligibleOwners(supabase)).map((o) => [o.ownerId, o]));

    // 1–4: events → ledger and machine events → watermark.
    const events = await readEvents(supabase, mark.id, now);
    summary.eventsRead = events.length;
    const changes = foldEvents(events.filter((e) => owners.has(e.owner)));
    try {
      for (const c of await unalerted(supabase, owners, now)) if (!changes.has(c.exposureId)) changes.set(c.exposureId, c);
    } catch (err) {
      // The alerts we do know about still go.
      summary.errors.push((err as Error).message);
    }
    let stepError = false;
    if (changes.size > 0) {
      try {
        const r = await applyChanges(supabase, changes, owners, now, siteUrl, deps, opts.dryRun === true);
        summary.ledgerAdded = r.added;
        summary.ledgerCleared = r.cleared;
        summary.machineEvents = r.machine;
        summary.errors.push(...r.errors);
        stepError = r.errors.length > 0;
      } catch (err) {
        summary.errors.push((err as Error).message);
        stepError = true;
      }
    }
    const newMark = events.length > 0 ? events[events.length - 1].id : mark.id;
    summary.watermark = newMark;
    if (!opts.dryRun && !stepError) {
      const { error } = await supabase.from("threat_watch_runs").upsert(
        { job: ALERT_JOB, watermark_id: newMark ?? 0, last_success_at: nowIso, last_error: null, updated_at: nowIso },
        { onConflict: "job" }
      );
      if (error) summary.errors.push(`Could not move the alerts watermark: ${error.message}`);
    }
    log(`Threat Watch alerts: ${events.length} event(s) read, ${summary.ledgerAdded} alert(s) recorded, ${summary.ledgerCleared} cleared, ${summary.machineEvents} webhook/SIEM event(s).`);

    if (opts.dryRun) return summary;

    // 5: send.
    try {
      const sent = await sendUnsent(supabase, owners, now, siteUrl, deps);
      summary.messagesSent = sent.messages;
      summary.alertsNotified = sent.notified;
      summary.gaveUp = sent.gaveUp;
      summary.errors.push(...sent.errors);
    } catch (err) {
      summary.errors.push((err as Error).message);
    }

    // 6: escalate.
    try {
      const esc = await escalate(supabase, owners, now, siteUrl, deps);
      summary.escalations = esc.escalations;
      summary.errors.push(...esc.errors);
    } catch (err) {
      summary.errors.push((err as Error).message);
    }
    log(`Threat Watch alerts: ${summary.messagesSent} message(s) sent, ${summary.alertsNotified} alert(s) complete, ${summary.gaveUp} given up, ${summary.escalations} escalation(s).`);
    return summary;
  } finally {
    if (!opts.dryRun) await releaseLease(supabase);
  }
}

/** Takes the alerts run's lease: true, false when another run holds it (for under LEASE_MINUTES), or an error. */
export async function takeLease(supabase: SupabaseClient, now: Date): Promise<true | false | string> {
  const nowIso = now.toISOString();
  const stale = new Date(now.getTime() - LEASE_MINUTES * 60_000).toISOString();
  const { error: ensureError } = await supabase.from("threat_watch_runs").upsert({ job: ALERT_JOB, updated_at: nowIso }, { onConflict: "job", ignoreDuplicates: true });
  if (ensureError) return `Could not prepare the alerts run: ${ensureError.message}`;
  const { data, error } = await supabase
    .from("threat_watch_runs")
    .update({ last_started_at: nowIso, updated_at: nowIso })
    .eq("job", ALERT_JOB)
    .or(`last_started_at.is.null,last_started_at.lt."${stale}"`)
    .select("job");
  if (error) return `Could not take the alerts lease: ${error.message}`;
  return ((data ?? []) as unknown[]).length > 0;
}

export async function releaseLease(supabase: SupabaseClient): Promise<void> {
  await supabase.from("threat_watch_runs").update({ last_started_at: null }).eq("job", ALERT_JOB);
}

async function loadViews(supabase: SupabaseClient, exposures: ExposureRow[]): Promise<Map<string, ExposureView>> {
  const assets = await selectIn<{ id: string; kind: AssetKind; label: string }>(supabase, "threat_assets", "id, kind, label", "id", exposures.map((e) => e.asset_id));
  const byId = new Map(assets.map((a) => [a.id, a]));
  return new Map(exposures.map((e) => [e.id, toExposureView(e, byId.get(e.asset_id))]));
}

async function applyChanges(
  supabase: SupabaseClient,
  changes: Map<string, ExposureChange>,
  owners: Map<string, OwnerContext>,
  now: Date,
  siteUrl: string,
  deps: AlertDeps,
  dryRun: boolean
): Promise<{ added: number; cleared: number; machine: number; errors: string[] }> {
  const out = { added: 0, cleared: 0, machine: 0, errors: [] as string[] };
  const exposures = await selectIn<ExposureRow>(supabase, "threat_exposures", EXPOSURE_SELECT, "id", [...changes.keys()]);
  const ledger = await selectIn<LedgerRow>(supabase, "threat_alerts", LEDGER_SELECT, "exposure_id", exposures.map((e) => e.id));
  const threats = await loadThreatMeta(supabase, exposures.map((e) => e.threat_id));
  const settings = await loadOwnerSettings(supabase, [...new Set(exposures.map((e) => e.owner))]);
  const views = await loadViews(supabase, exposures);
  const ledgerFor = new Map<string, LedgerRow[]>();
  for (const l of ledger) ledgerFor.set(l.exposure_id, [...(ledgerFor.get(l.exposure_id) ?? []), l]);

  for (const exposure of exposures) {
    const change = changes.get(exposure.id)!;
    const threat = threats.get(exposure.threat_id);
    const owner = owners.get(exposure.owner);
    const view = views.get(exposure.id);
    if (!threat || !owner || !view) continue;
    const plan = planLedger(exposure, change, ledgerFor.get(exposure.id) ?? [], threat);
    if (dryRun) {
      out.added += plan.insert.length;
      out.cleared += plan.clearExposure ? 1 : 0;
      out.machine += plan.machine ? 1 : 0;
      continue;
    }
    if (plan.clearExposure) {
      const { error } = await supabase.from("threat_alerts").delete().eq("exposure_id", exposure.id);
      if (error) {
        out.errors.push(`${exposure.owner}: could not clear alerts for exposure ${exposure.id}: ${error.message}`);
        continue;
      }
      out.cleared++;
    }
    if (plan.insert.length > 0) {
      const { error } = await supabase.from("threat_alerts").upsert(plan.insert, { onConflict: "owner,threat_id,asset_id,verdict_rank", ignoreDuplicates: true });
      if (error) {
        out.errors.push(`${exposure.owner}: could not record the alert for exposure ${exposure.id}: ${error.message}`);
        continue;
      }
      out.added += plan.insert.length;
    }
    if (plan.machine) {
      const access = accessFor(owner);
      const routing = settingsFor(settings, exposure.owner).routing;
      const channels = machineChannels(plan.machine.route, routing, access);
      if (!channels.webhooks && !channels.siem) continue;
      const eventId = eventIdFor(`${exposure.id}:${plan.machine.type}:${change.maxEventId}`);
      const previous = plan.machine.type === "threat.exposure.opened" ? {} : { verdict: change.firstFrom.verdict, status: change.firstFrom.status };
      const body = threatEventBody(plan.machine.type, eventId, now.toISOString(), threat, view, siteUrl, exposure.owner, previous);
      if (channels.webhooks) {
        const q = await deps.enqueueWebhook(supabase, exposure.owner, { id: eventId, type: plan.machine.type, body: body as unknown as Record<string, unknown> });
        if (q.error) {
          out.errors.push(`${exposure.owner}: ${q.error}`);
          continue;
        }
      }
      if (channels.siem) {
        await deps.forwardSiem(supabase, exposure.owner, {
          eventType: plan.machine.type,
          timestamp: now.toISOString(),
          actorId: null,
          resourceType: "threat_exposure",
          resourceId: exposure.id,
          severity: plan.machine.route === "urgent" ? "critical" : plan.machine.route === "exposed" ? "high" : "medium",
          metadata: { event_id: eventId, ...body.data },
        });
      }
      out.machine++;
    }
  }
  return out;
}

const ROUTE_ORDER: readonly AlertRoute[] = ["urgent", "exposed", "possibly"];

type Group = { owner: string; threatId: string; route: AlertRoute; rows: LedgerRow[] };

function groupRows(rows: LedgerRow[]): Group[] {
  const groups = new Map<string, Group>();
  for (const r of rows) {
    const key = `${r.owner}|${r.threat_id}|${r.route}`;
    const g = groups.get(key) ?? { owner: r.owner, threatId: r.threat_id, route: r.route, rows: [] };
    g.rows.push(r);
    groups.set(key, g);
  }
  return [...groups.values()];
}

async function sendUnsent(
  supabase: SupabaseClient,
  owners: Map<string, OwnerContext>,
  now: Date,
  siteUrl: string,
  deps: AlertDeps
): Promise<{ messages: number; notified: number; gaveUp: number; errors: string[] }> {
  const out = { messages: 0, notified: 0, gaveUp: 0, errors: [] as string[] };
  // All of them: alerts for accounts that have left stay on this list, and would fill a first page for good.
  const unsent = await readAllRows<LedgerRow>(() => supabase.from("threat_alerts").select(LEDGER_SELECT).is("notified_at", null).is("gave_up_at", null));
  if (!unsent.ok) throw new Error(`Could not read unsent alerts: ${unsent.error.message}`);
  // The most serious first, then the longest waiting: a run that stops early leaves the least important.
  const rows = unsent.rows
    .filter((r) => owners.has(r.owner) && retryDue(r.attempts, r.created_at, now))
    .sort((a, b) => ROUTE_ORDER.indexOf(a.route) - ROUTE_ORDER.indexOf(b.route) || a.created_at.localeCompare(b.created_at));
  if (rows.length === 0) return out;

  const nowIso = now.toISOString();
  const tooOld = new Date(now.getTime() - UNSENT_MAX_DAYS * DAY_MS).toISOString();
  const stale = rows.filter((r) => r.created_at < tooOld);
  if (stale.length > 0) {
    for (const ids of chunk(stale.map((r) => r.id))) {
      const { error: e } = await supabase.from("threat_alerts").update({ gave_up_at: nowIso, last_error: TOO_LATE }).in("id", ids);
      if (e) out.errors.push(`Could not give up on old alerts: ${e.message}`);
      else out.gaveUp += ids.length;
    }
  }
  const fresh = rows.filter((r) => r.created_at >= tooOld);
  if (fresh.length === 0) return out;

  const exposures = await selectIn<ExposureRow>(supabase, "threat_exposures", EXPOSURE_SELECT, "id", fresh.map((r) => r.exposure_id));
  const views = await loadViews(supabase, exposures);
  const threats = await loadThreatMeta(supabase, fresh.map((r) => r.threat_id));
  const settings = await loadOwnerSettings(supabase, [...new Set(fresh.map((r) => r.owner))]);

  for (const g of groupRows(fresh)) {
    const owner = owners.get(g.owner)!;
    const threat = threats.get(g.threatId);
    if (!threat) continue;
    const s = settingsFor(settings, g.owner);
    const access = accessFor(owner);
    let people: string[];
    let emails: string[];
    /** Alert row id → the team member responsible for its asset, when they aren't told already. */
    const responsible = new Map<string, string>();
    try {
      people = await recipientIds(supabase, g.owner, g.route === "urgent" && access.escalation, access.chat ? s.extraRecipients : []);
      emails = await emailsOf(supabase, people);
      if (s.emailResponsible && access.chat && s.routing[g.route].email) {
        const named = await responsibleFor(supabase, g.owner, g.rows.map((r) => r.asset_id));
        // The same check as the extra recipients: still on the team, and not turned away.
        const current = named.size > 0 ? await recipientIds(supabase, g.owner, false, [...new Set(named.values())]) : [];
        for (const r of g.rows) {
          const who = named.get(r.asset_id);
          if (who && current.includes(who) && !people.includes(who)) responsible.set(r.id, who);
        }
      }
    } catch (err) {
      // Left as they are: the next run tries again.
      out.errors.push(`${g.owner} ${threat.slug}: ${(err as Error).message}`);
      continue;
    }
    // Once, on the first try: a retry is for a channel that failed.
    if (g.route === "urgent" && threat.kev && g.rows.some((r) => r.attempts === 0)) await deps.push(supabase, g.owner, threatPath(threat.slug, g.owner));
    const needed = peopleChannels(g.route, s.routing, access, {
      email: emails.length > 0,
      slack: Boolean(owner.slackWebhookUrl),
      teams: Boolean(owner.teamsWebhookUrl),
      webhooks: true,
      siem: true,
    });
    if (needed.length === 0) {
      // The owner switched every channel off for this route (or has none set up): nothing to send, nothing to retry.
      const { error: e } = await supabase.from("threat_alerts").update({ notified_at: nowIso, last_error: NO_CHANNEL }).in("id", g.rows.map((r) => r.id));
      if (e) out.errors.push(`${g.owner}: could not record a route with no channels: ${e.message}`);
      continue;
    }
    // Also once for each asset.
    const firstTry = g.rows.filter((r) => r.attempts === 0).length;
    if (firstTry > 0) await recordNotice(supabase, { owner: g.owner, people, kind: "threat-exposure", title: alertTitle(g.route, threat, firstTry), path: threatPath(threat.slug, g.owner) });
    const sentNow = new Map<string, Set<string>>(g.rows.map((r) => [r.id, new Set(r.channels_sent ?? [])]));
    const failures: string[] = [];

    for (const channel of needed) {
      const lacking = g.rows.filter((r) => !sentNow.get(r.id)!.has(channel));
      const lackingViews = lacking.map((r) => views.get(r.exposure_id)).filter((v): v is ExposureView => Boolean(v));
      if (lacking.length === 0 || lackingViews.length === 0) continue;
      const title = alertTitle(g.route, threat, lackingViews.length);
      const link = threatLink(siteUrl, threat.slug, g.owner);
      try {
        if (channel === "email") {
          const { subject, html } = alertEmail(g.route, threat, lackingViews, siteUrl, g.owner);
          const r = await deps.sendEmail({ to: emails, subject, html });
          if (!r.ok) throw new Error(r.error ?? "the email provider refused it");
        } else if (channel === "slack") {
          await deps.sendSlack(owner.slackWebhookUrl!, title, alertLines(lackingViews), link);
        } else {
          await deps.sendTeams(owner.teamsWebhookUrl!, title, alertLines(lackingViews), link);
        }
        out.messages++;
        for (const r of lacking) sentNow.get(r.id)!.add(channel);
      } catch (err) {
        failures.push(`${channel}: ${(err as Error).message}`.slice(0, 300));
      }
    }

    // One email each, about their own assets only.
    for (const who of new Set(responsible.values())) {
      const key = personKey(who);
      const theirs = g.rows.filter((r) => responsible.get(r.id) === who && !sentNow.get(r.id)!.has(key));
      const theirViews = theirs.map((r) => views.get(r.exposure_id)).filter((v): v is ExposureView => Boolean(v));
      if (theirViews.length === 0) continue;
      try {
        const to = await emailsOf(supabase, [who]);
        if (to.length > 0) {
          const { subject, html } = alertEmail(g.route, threat, theirViews, siteUrl, g.owner, AGENT_AVAILABLE, RESPONSIBLE_FOOTER);
          const r = await deps.sendEmail({ to, subject, html });
          if (!r.ok) throw new Error(r.error ?? "the email provider refused it");
          out.messages++;
          await recordNotice(supabase, { owner: g.owner, people: [who], kind: "threat-exposure", title: subject, path: threatPath(threat.slug, g.owner) });
        }
        for (const r of theirs) sentNow.get(r.id)!.add(key);
      } catch (err) {
        failures.push(`email to the person responsible: ${(err as Error).message}`.slice(0, 300));
      }
    }

    const done: LedgerRow[] = [];
    for (const r of g.rows) {
      const channels = [...sentNow.get(r.id)!];
      const who = responsible.get(r.id);
      const complete = needed.every((c) => channels.includes(c)) && (!who || channels.includes(personKey(who)));
      const attempts = r.attempts + 1;
      const patch: Record<string, unknown> = { channels_sent: channels, attempts };
      if (complete) patch.notified_at = nowIso;
      else {
        patch.last_error = failures.join("; ").slice(0, 1000) || "Not delivered.";
        if (attempts >= MAX_SEND_ATTEMPTS) patch.gave_up_at = nowIso;
      }
      const { error: e } = await supabase.from("threat_alerts").update(patch).eq("id", r.id);
      if (e) {
        out.errors.push(`${g.owner}: delivered alert ${r.id} but could not record it: ${e.message}`);
        continue;
      }
      if (complete) done.push(r);
      else if (attempts >= MAX_SEND_ATTEMPTS) {
        out.gaveUp++;
        await deps.audit(supabase, {
          actorId: null, ownerId: g.owner, action: "threat_alert.failed", resourceType: "threat_alert", resourceId: r.id,
          metadata: { source: "threat-watch-alerts", threat: threat.slug, route: g.route, exposure_id: r.exposure_id, channels_sent: channels, error: patch.last_error },
        });
      }
    }
    if (failures.length > 0) out.errors.push(`${g.owner} ${threat.slug}: ${failures.join("; ")}`);
    if (done.length > 0) {
      out.notified += done.length;
      const first = done.map((r) => r.exposure_id);
      const { error: e } = await supabase.from("threat_exposures").update({ first_alerted_at: nowIso }).in("id", first).is("first_alerted_at", null);
      if (e) out.errors.push(`${g.owner}: could not stamp first_alerted_at: ${e.message}`);
      await deps.audit(supabase, {
        actorId: null, ownerId: g.owner, action: "threat_alert.sent", resourceType: "threat", resourceId: g.threatId,
        metadata: { source: "threat-watch-alerts", threat: threat.slug, route: g.route, exposure_ids: first, channels: needed },
      });
    }
  }
  return out;
}

async function escalate(
  supabase: SupabaseClient,
  owners: Map<string, OwnerContext>,
  now: Date,
  siteUrl: string,
  deps: AlertDeps
): Promise<{ escalations: number; errors: string[] }> {
  const out = { escalations: 0, errors: [] as string[] };
  const minAge = new Date(now.getTime() - HOUR_MS).toISOString();
  // One whose channels haven't all worked counts from when it was made: a dead
  // chat link mustn't stop an urgent exposure being chased.
  const since = (r: LedgerRow) => r.notified_at ?? r.created_at;
  // All of them: one whose exposure was fixed in time is never escalated, so it stays on this list.
  const waiting = await readAllRows<LedgerRow>(() =>
    supabase.from("threat_alerts").select(LEDGER_SELECT).eq("route", "urgent").is("escalated_second_at", null).lt("created_at", minAge)
  );
  if (!waiting.ok) throw new Error(`Could not read alerts to escalate: ${waiting.error.message}`);
  const rows = waiting.rows
    .filter((r) => {
      const o = owners.get(r.owner);
      return Boolean(o && accessFor(o).escalation && since(r) < minAge);
    })
    .sort((a, b) => since(a).localeCompare(since(b)));
  if (rows.length === 0) return out;

  const exposures = new Map((await selectIn<ExposureRow>(supabase, "threat_exposures", EXPOSURE_SELECT, "id", rows.map((r) => r.exposure_id))).map((e) => [e.id, e]));
  const settings = await loadOwnerSettings(supabase, [...new Set(rows.map((r) => r.owner))]);

  type Due = { row: LedgerRow; level: 1 | 2 };
  const due: Due[] = [];
  for (const r of rows) {
    const e = exposures.get(r.exposure_id);
    if (!e || e.status !== "open") continue;
    const s = settingsFor(settings, r.owner);
    const ageH = (now.getTime() - Date.parse(since(r))) / HOUR_MS;
    if (ageH >= s.secondHours) due.push({ row: r, level: 2 });
    else if (!r.escalated_first_at && !e.assignee && ageH >= s.firstHours) due.push({ row: r, level: 1 });
  }
  if (due.length === 0) return out;

  const views = await loadViews(supabase, due.map((d) => exposures.get(d.row.exposure_id)!));
  const threats = await loadThreatMeta(supabase, due.map((d) => d.row.threat_id));
  const byGroup = new Map<string, Due[]>();
  for (const d of due) {
    const k = `${d.row.owner}|${d.row.threat_id}|${d.level}`;
    byGroup.set(k, [...(byGroup.get(k) ?? []), d]);
  }

  for (const items of byGroup.values()) {
    const { owner, threat_id } = items[0].row;
    const level = items[0].level;
    const threat = threats.get(threat_id);
    if (!threat) continue;
    const s = settingsFor(settings, owner);
    const hours = level === 2 ? s.secondHours : s.firstHours;
    const groupViews = items.map((d) => views.get(d.row.exposure_id)).filter((v): v is ExposureView => Boolean(v));
    let people: string[];
    let emails: string[];
    try {
      people = await recipientIds(supabase, owner, true, []);
      emails = await emailsOf(supabase, people);
    } catch (err) {
      out.errors.push(`${owner} ${threat.slug}: escalation: ${(err as Error).message}`);
      continue;
    }
    let delivered = false;
    const errors: string[] = [];
    if (emails.length > 0) {
      const { subject, html } = escalationEmail(level, threat, groupViews, hours, siteUrl, owner);
      const r = await deps.sendEmail({ to: emails, subject, html });
      if (r.ok) delivered = true;
      else errors.push(`email: ${r.error ?? "refused"}`);
    }
    const oncall = await deps.triggerOncall(supabase, owner, {
      dedupKey: eventIdFor(`escalation:${owner}:${threat_id}:${level}`),
      summary: `${level === 2 ? "Still open" : "Not picked up"}: ${threat.name} (${groupViews.length} asset${groupViews.length === 1 ? "" : "s"})`,
      description: alertLines(groupViews).join("\n"),
      severity: "critical",
      detailsUrl: threatLink(siteUrl, threat.slug, owner),
    });
    if (oncall.sent > 0) delivered = true;
    errors.push(...oncall.errors);
    if (!delivered) {
      if (errors.length > 0) out.errors.push(`${owner} ${threat.slug}: escalation not delivered: ${errors.join("; ")}`);
      continue;
    }
    await recordNotice(supabase, { owner, people, kind: "threat-exposure", title: `${level === 2 ? "Still open" : "Not picked up"}: ${threat.name} (${groupViews.length} asset${groupViews.length === 1 ? "" : "s"})`, path: threatPath(threat.slug, owner) });
    const nowIso = now.toISOString();
    const patch = level === 2 ? { escalated_second_at: nowIso } : { escalated_first_at: nowIso };
    const ids = items.map((d) => d.row.id);
    const { error: e } = await supabase.from("threat_alerts").update(patch).in("id", ids);
    if (e) out.errors.push(`${owner}: escalated but could not record it: ${e.message}`);
    if (level === 2) {
      const firsts = items.filter((d) => !d.row.escalated_first_at).map((d) => d.row.id);
      if (firsts.length > 0) await supabase.from("threat_alerts").update({ escalated_first_at: nowIso }).in("id", firsts);
    }
    out.escalations++;
    await deps.audit(supabase, {
      actorId: null, ownerId: owner, action: "threat_alert.escalated", resourceType: "threat", resourceId: threat_id,
      metadata: { source: "threat-watch-alerts", threat: threat.slug, level, exposure_ids: items.map((d) => d.row.exposure_id), oncall: oncall.sent },
    });
  }
  return out;
}
