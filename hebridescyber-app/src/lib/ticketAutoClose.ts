// Closes the Jira/Linear issues for findings a later scan confirmed gone.
//
// The retest half of the ticket lifecycle: create-ticket.ts opens an issue
// and records it in ticket_links, and this closes that issue once the
// finding stops appearing. The "did it stop appearing" judgement is not made
// here. ScanReport.fixed_findings carries what this scan found fixed, and
// finding_lifecycle what an earlier one did: a close the tracker refused then
// is tried again after each scan, because this scan has nothing new to say
// about it. A scan that couldn't have seen the finding closes nothing.
//
// OPT-IN, and off unless ticket_integrations.auto_close_enabled is true
// (see sql/migrations/016_ticket_links.sql). Transitioning an issue in
// someone else's tracker is a visible action in a system this app doesn't
// own, and an account that connected Jira before this existed must not find
// its board moving on its own.
//
// Never throws — same contract as sendCriticalAlertEmail/sendChangeAlertIfDue,
// since this runs inside executeScan's post-completion phase where a failure
// must not affect a scan that has already succeeded and been recorded.
import type { SupabaseClient } from "@supabase/supabase-js";
import {
  buildProviderClient,
  findOpenTicketLinks,
  findTicketIntegration,
  markTicketLinkClosed,
  ticketHostOf,
  type TicketLink,
} from "./ticketLinks";
import type { ScanReport } from "./scanReport";
import { forPublicLog } from "./publicLog";

export type AutoCloseSummary = {
  closed: number;
  failed: number;
  /** Open tickets whose finding is still present — left alone, counted for logging. */
  stillOpen: number;
};

const NOOP: AutoCloseSummary = { closed: 0, failed: 0, stillOpen: 0 };

/** Could this scan have seen the finding? From canDetectFromResults (findingLifecycle.ts). */
export type CouldSee = (finding: { checkId: string; lastSeenAt?: string | null }) => boolean;

/**
 * Which of these tickets' findings, not in this scan, an earlier one saw fixed
 * after the ticket was opened. None when that can't be read: the next scan asks
 * again. The history alone isn't enough: folding a duplicate into another
 * finding also marks its row resolved, so this scan must have looked as well.
 */
async function fixedEarlier(supabaseAdmin: SupabaseClient, ownerId: string, host: string, links: TicketLink[], couldSee: CouldSee): Promise<string[]> {
  const fixed: string[] = [];
  for (let i = 0; i < links.length; i += 100) {
    const some = links.slice(i, i + 100);
    const { data, error } = await supabaseAdmin
      .from("finding_lifecycle")
      .select("check_id, resolved_at, last_seen_at")
      .eq("owner", ownerId)
      .eq("target_host", host)
      .in("check_id", some.map((l) => l.check_id));
    if (error) {
      console.error("[ticketAutoClose] could not read which findings were fixed before:", forPublicLog(error.message));
      return fixed;
    }
    const history = new Map(((data ?? []) as Array<{ check_id: string; resolved_at: string | null; last_seen_at: string | null }>).map((r) => [r.check_id, r]));
    for (const l of some) {
      const row = history.get(l.check_id);
      if (!row?.resolved_at || Date.parse(row.resolved_at) < Date.parse(l.first_seen_at)) continue;
      if (couldSee({ checkId: l.check_id, lastSeenAt: row.last_seen_at })) fixed.push(l.check_id);
    }
  }
  return fixed;
}

export async function autoCloseFixedFindingTickets(
  supabaseAdmin: SupabaseClient,
  ownerId: string,
  report: ScanReport,
  couldSee: CouldSee
): Promise<AutoCloseSummary> {
  try {
    // No previous scan to compare against means nothing can be *known* to be
    // fixed — a first-ever scan finding nothing is not evidence that anything
    // was resolved.
    if (!report.fixed_findings) return NOOP;
    const fixedCheckIds = new Set(report.fixed_findings.map((f) => f.check_id).filter((id): id is string => Boolean(id)));

    // Trackers only — before findTicketIntegration filtered by provider,
    // connecting PagerDuty or Opsgenie (same table, 028) after Jira made this
    // pick the on-call row and silently stop auto-closing.
    const integration = await findTicketIntegration(supabaseAdmin, ownerId);

    if (!integration?.auto_close_enabled) return NOOP;

    const client = buildProviderClient(integration);
    if (!client) {
      console.error(`[ticketAutoClose] ${integration.provider} integration for owner ${ownerId} is missing credentials — skipping`);
      return NOOP;
    }

    const targetHost = ticketHostOf(report.target_url);
    const openLinks = await findOpenTicketLinks(supabaseAdmin, ownerId, client.provider, targetHost);
    if (openLinks.length === 0) return NOOP;

    const present = new Set(report.findings.flatMap((f) => [f.check_id, ...(f.corroborated_by ?? []).map((c) => c.check_id)]));
    const earlier = openLinks.filter((l) => !fixedCheckIds.has(l.check_id) && !present.has(l.check_id));
    for (const id of await fixedEarlier(supabaseAdmin, ownerId, targetHost, earlier, couldSee)) fixedCheckIds.add(id);

    const summary: AutoCloseSummary = { closed: 0, failed: 0, stillOpen: 0 };

    for (const link of openLinks) {
      if (!fixedCheckIds.has(link.check_id)) {
        summary.stillOpen++;
        continue;
      }

      // Close first, comment only on success. A workflow that can't reach a
      // done status from the issue's current one would otherwise collect an
      // identical "verified as fixed" comment on every nightly scan forever,
      // since nothing records that we already said it — the ledger row stays
      // open precisely because the close didn't happen.
      const closed = await client.closeIssue(link.issue_key);
      if (!closed.ok) {
        summary.failed++;
        console.error(`[ticketAutoClose] could not close ${link.issue_key} for ${link.check_id.split(":")[0]}: ${forPublicLog(closed.error)}`);
        continue;
      }

      // Recorded before the comment: a ticket we think is open is closed again
      // after the next scan, and would get the same comment each time.
      if (!(await markTicketLinkClosed(supabaseAdmin, link.id))) {
        summary.failed++;
        continue;
      }
      await client.addComment(
        link.issue_key,
        `Automatically verified as fixed on ${new Date().toISOString()} — this finding was no longer detected on ${report.target_url} by Hebrides Cyber.`
      );
      summary.closed++;
    }

    return summary;
  } catch (err) {
    console.error(`[ticketAutoClose] threw for scan ${report.scan_id}:`, (err as Error).message);
    return NOOP;
  }
}
