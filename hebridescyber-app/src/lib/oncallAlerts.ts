// E-54: PagerDuty / Opsgenie on-call alerting — fires when a completed scan
// surfaces a new Critical severity finding, and resolves the corresponding
// incident/alert once a later scan confirms the finding is gone.
//
// Reuses ticket_integrations (provider 'pagerduty'/'opsgenie', see
// sql/migrations/028_oncall_integrations.sql +
// sql/migrations/039_oncall_credential_columns.sql) rather than a new table —
// same one-row-per-owner+provider shape as jira/linear. Unlike jira/linear,
// there is no auto_close_enabled gate here: for these two providers a row
// existing IS the "active" signal, matching the Slack/Teams webhook
// precedent (slack_webhook_url — set = active, see CLAUDE.md). auto_close_
// enabled stays scoped to ticketAutoClose.ts's jira/linear ticket-closing
// feature and is never read by this module.
//
// A page that isn't accepted is kept and sent again (oncallPages.ts,
// oncallWaiting.ts). One that is accepted isn't recorded, unlike ticket_links.ts. PagerDuty's dedup_key and
// Opsgenie's alias are both caller-supplied idempotent identifiers, so a
// deterministic key computed from (owner, target host, check id) lets a
// repeat trigger update the same incident instead of duplicating it, and lets
// resolve() recompute the identical key without ever having stored one.
// Resolving a dedup_key/alias that was never triggered (e.g. we never had a
// pagerduty integration configured when the finding first appeared) is a
// harmless no-op in both APIs — resolvePagerDutyIncident/resolveOpsgenieAlert
// already swallow the response and just return a boolean either way.
//
// Trigger condition is deliberately narrower than sendCriticalAlertEmail's:
// only NEW findings at severity "critical" (not "high") — matches E-54's
// literal spec ("new Critical severity finding"). On-call paging is for the
// smaller, louder set; email already covers critical+high.
//
// Never throws — same contract as scanAlerts.ts/ticketAutoClose.ts, since
// this runs inside executeScan's post-completion phase where a failure must
// not affect a scan that has already succeeded and been recorded.
import crypto from "crypto";
import { readForSure } from "./saveForSure";
import type { SupabaseClient } from "@supabase/supabase-js";
import { openConnection, sendOrKeep, type OncallConnection } from "./oncallPages";
import { ticketHostOf } from "./ticketLinks";
import type { ScanReport } from "./scanReport";

/** How long a page that wasn't accepted is worth sending. Threat Watch can't say when one is over, so it waits less. */
const FINDING_HOURS = 7 * 24;
const NOTICE_HOURS = 24;

/**
 * Deterministic dedup_key (PagerDuty) / alias (Opsgenie) for one owner's
 * finding on one host. Same inputs always produce the same key — that's the
 * whole mechanism this module relies on to resolve later without a ledger.
 * Prefixed so a key showing up in a PagerDuty/Opsgenie UI is recognisable as
 * coming from Hebrides Cyber.
 */
export function computeOncallDedupKey(ownerId: string, targetHost: string, checkId: string): string {
  const hash = crypto.createHash("sha256").update(`${ownerId}:${targetHost}:${checkId}`).digest("hex").slice(0, 40);
  return `hc-${hash}`;
}

async function fetchOncallIntegrations(supabaseAdmin: SupabaseClient, ownerId: string): Promise<OncallConnection[]> {
  // Every column: naming one a migration hasn't added yet would stop all paging.
  const data = await readForSure("the on-call connections", () =>
    supabaseAdmin.from("ticket_integrations").select("*").eq("owner", ownerId).in("provider", ["pagerduty", "opsgenie"])
  );
  return ((data as OncallConnection[] | null) ?? []).flatMap((row) => openConnection(row) ?? []);
}

function siteUrl(): string {
  return process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
}

/**
 * Opens a PagerDuty incident / Opsgenie alert for every new critical finding
 * in this report, for every pagerduty/opsgenie integration this owner has
 * configured (an owner can have both — fires to both). A finding the owner
 * has triaged (accepted / false positive / snoozed) never pages anyone.
 */
export async function triggerOncallAlerts(supabaseAdmin: SupabaseClient, ownerId: string, report: ScanReport): Promise<void> {
  try {
    const newCriticalFindings = report.findings.filter((f) => f.status === "new" && f.severity === "critical" && !f.triage);
    if (newCriticalFindings.length === 0) return;

    const integrations = await fetchOncallIntegrations(supabaseAdmin, ownerId);
    if (integrations.length === 0) return;

    const targetHost = ticketHostOf(report.target_url);
    const detailsUrl = `${siteUrl()}/dashboard/scans/${report.scan_id}`;

    const items = newCriticalFindings.flatMap((finding) => {
      if (!finding.check_id) return []; // no stable identity to dedup/resolve against
      const key = computeOncallDedupKey(ownerId, targetHost, finding.check_id);
      return [{ key, page: { dedupKey: key, summary: finding.title, description: finding.detail, severity: finding.severity, sourceUrl: report.target_url, detailsUrl } }];
    });
    await sendOrKeep(supabaseAdmin, ownerId, integrations, items, FINDING_HOURS);
  } catch (err) {
    console.error(`[oncallAlerts] triggerOncallAlerts threw for scan ${report.scan_id}:`, (err as Error).message);
  }
}

/**
 * Resolves the PagerDuty incident / Opsgenie alert for every fixed finding
 * in this report (any severity — see module header for why resolving a
 * never-triggered key is harmless), for every configured integration.
 */
export async function resolveOncallAlerts(supabaseAdmin: SupabaseClient, ownerId: string, report: ScanReport): Promise<void> {
  try {
    const fixedFindings = (report.fixed_findings ?? []).filter((f): f is typeof f & { check_id: string } => Boolean(f.check_id));
    if (fixedFindings.length === 0) return;

    const integrations = await fetchOncallIntegrations(supabaseAdmin, ownerId);
    if (integrations.length === 0) return;

    const targetHost = ticketHostOf(report.target_url);

    const items = fixedFindings.map((finding) => ({ key: computeOncallDedupKey(ownerId, targetHost, finding.check_id), page: null }));
    await sendOrKeep(supabaseAdmin, ownerId, integrations, items, FINDING_HOURS);
  } catch (err) {
    console.error(`[oncallAlerts] resolveOncallAlerts threw for scan ${report.scan_id}:`, (err as Error).message);
  }
}

/** A page that isn't a scan finding: Threat Watch escalations (docs/THREAT-WATCH.md §8.4). */
export type OncallNotice = { dedupKey: string; summary: string; description: string; severity: string; detailsUrl: string };

/**
 * Opens one PagerDuty incident / Opsgenie alert per on-call integration the
 * owner has. Never throws: it reports how many were accepted and what failed,
 * so the caller can stamp only what was delivered. What failed is kept and sent
 * again for a day.
 */
export async function triggerOncallNotice(supabaseAdmin: SupabaseClient, ownerId: string, notice: OncallNotice): Promise<{ sent: number; errors: string[] }> {
  try {
    const integrations = await fetchOncallIntegrations(supabaseAdmin, ownerId);
    const page = { ...notice, sourceUrl: notice.detailsUrl };
    return await sendOrKeep(supabaseAdmin, ownerId, integrations, [{ key: notice.dedupKey, page }], NOTICE_HOURS);
  } catch (err) {
    return { sent: 0, errors: [`on-call: ${(err as Error).message}`] };
  }
}
