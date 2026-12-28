// Tickets from Threat Watch exposures (docs/THREAT-WATCH.md §3.8, §4.5,
// E-80 phase 7b), through the account's existing ticket integration (Jira,
// Linear, GitHub or ServiceNow: ticketLinks.ts).
//
//   - createThreatTicket(): one exposure, one ticket. The ledger is
//     ticket_links (016) with check_id threat_watch.<slug>, target_host the
//     asset key and exposure_id the exposure, so the same duplicate rules as a
//     scan finding's ticket hold (decideTicketAction()).
//   - closeVerifiedThreatTickets(): the engine confirmed a fix, so its ticket
//     closes, if the account turned automatic closing on (ticket_integrations
//     .auto_close_enabled, as for scan findings). Never throws.
//   - pollResolvedThreatTickets(): retries closing a confirmed fix's ticket
//     that didn't close at the time, then asks each tracker
//     about open Threat Watch tickets. When someone resolved one, it queues a
//     "check it's fixed" for the exposure, within requestRecheck()'s limits
//     and allowlist. Resolving a ticket never marks anything fixed: only the
//     engine's fix evidence does.
//
// The ticket says what we found and links to the threat's page. It carries no
// exploit detail, only what to fix and where to read more.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "../audit";
import { isMissingSchemaError } from "../dbErrors";
import { chunk, readAllRows } from "../pagedRead";
import {
  buildProviderClient,
  decideTicketAction,
  findTicketIntegration,
  markTicketLinkClosed,
  TICKET_LINK_COLUMNS,
  type TicketIntegrationRow,
  type TicketLink,
  type TicketProviderClient,
} from "../ticketLinks";
import { requestRecheck, type RecheckDeps } from "./recheck";
import type { AssetKind } from "./reasons";
import { SETTLED_STATUSES, type ExposureStatus } from "./transitions";
import { forPublicLog } from "../publicLog";

const SITE_URL = () => process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
export const threatCheckId = (slug: string) => `threat_watch.${slug}`;
/** How many open Threat Watch tickets one poll asks a tracker about, per account. */
export const POLL_PER_ACCOUNT = 50;

const VERDICT_WORDS: Record<string, string> = {
  exposed: "is exposed to",
  possibly_exposed: "may be exposed to",
  not_seen: "was checked for",
  error: "couldn't be checked for",
};

export type ThreatTicketFailure = { ok: false; status: 404 | 409 | 500 | 502 | 503; error: string; code?: string };
export type ThreatTicketResult = { ok: true; created: boolean; issueKey: string; issueUrl: string } | ThreatTicketFailure;

type ExposureFacts = {
  id: string;
  owner: string;
  status: ExposureStatus | null;
  verdict: string;
  due_at: string | null;
  threat: { id: string; slug: string; name: string; cves: string[] };
  asset: { kind: AssetKind; key: string; label: string };
};

async function readFacts(supabase: SupabaseClient, ownerId: string, exposureId: string): Promise<ExposureFacts | ThreatTicketFailure> {
  const { data, error } = await supabase.from("threat_exposures").select("id, owner, threat_id, asset_id, status, verdict, due_at").eq("id", exposureId).eq("owner", ownerId).maybeSingle();
  if (error) return { ok: false, status: isMissingSchemaError(error) ? 503 : 500, error: error.message };
  const row = data as { id: string; owner: string; threat_id: string; asset_id: string; status: ExposureStatus | null; verdict: string; due_at: string | null } | null;
  if (!row) return { ok: false, status: 404, error: "Exposure not found" };
  const [threat, asset, cves] = await Promise.all([
    supabase.from("threats").select("id, slug, name").eq("id", row.threat_id).maybeSingle(),
    supabase.from("threat_assets").select("kind, asset_key, label").eq("id", row.asset_id).eq("owner", ownerId).maybeSingle(),
    supabase.from("threat_cves").select("cve_id").eq("threat_id", row.threat_id),
  ]);
  const failure = threat.error ?? asset.error ?? cves.error;
  if (failure) return { ok: false, status: 500, error: failure.message };
  const t = threat.data as { id: string; slug: string; name: string } | null;
  const a = asset.data as { kind: AssetKind; asset_key: string; label: string } | null;
  if (!t || !a) return { ok: false, status: 404, error: "Exposure not found" };
  return {
    id: row.id,
    owner: row.owner,
    status: row.status,
    verdict: row.verdict,
    due_at: row.due_at,
    threat: { ...t, cves: ((cves.data ?? []) as Array<{ cve_id: string }>).map((c) => c.cve_id).sort() },
    asset: { kind: a.kind, key: a.asset_key, label: a.label },
  };
}

/** The ticket's words. Pure, so a test can read every line of it. */
export function threatTicketText(f: Pick<ExposureFacts, "verdict" | "due_at" | "threat" | "asset" | "owner">, siteUrl: string): { title: string; body: string; reportUrl: string } {
  const reportUrl = `${siteUrl}/dashboard/threats/${encodeURIComponent(f.threat.slug)}?account=${encodeURIComponent(f.owner)}`;
  const lines = [
    `Hebrides Cyber's Threat Watch found that ${f.asset.label} ${VERDICT_WORDS[f.verdict] ?? "is listed for"} ${f.threat.name}${f.threat.cves.length ? ` (${f.threat.cves.join(", ")})` : ""}.`,
    "",
    f.due_at ? `Fix by: ${f.due_at.slice(0, 10)}.` : "",
    `What to do and the evidence we saw: ${reportUrl}`,
    "",
    "Closing this ticket doesn't mark it fixed. When it is resolved, Hebrides Cyber checks the asset again where it can, and only that check confirms the fix.",
  ].filter((line, i, all) => line !== "" || (i > 0 && all[i - 1] !== ""));
  return { title: `[Threat Watch] ${f.threat.name} on ${f.asset.label}`.slice(0, 250), body: lines.join("\n"), reportUrl };
}

type IntegrationReady = { integration: TicketIntegrationRow; client: TicketProviderClient } | ThreatTicketFailure;

async function trackerFor(supabase: SupabaseClient, ownerId: string): Promise<IntegrationReady> {
  let integration: TicketIntegrationRow | null;
  try {
    integration = await findTicketIntegration(supabase, ownerId);
  } catch (err) {
    return { ok: false, status: 500, error: (err as Error).message };
  }
  if (!integration) return { ok: false, status: 409, error: "Connect a ticket tracker under Integrations first.", code: "no_integration" };
  const client = buildProviderClient(integration);
  if (!client) return { ok: false, status: 409, error: "Your ticket tracker's connection is missing its credentials. Connect it again under Integrations.", code: "integration_incomplete" };
  return { integration, client };
}

export async function createThreatTicket(
  supabase: SupabaseClient,
  args: { ownerId: string; actorId: string; exposureId: string; siteUrl?: string; tracker?: IntegrationReady; source?: string }
): Promise<ThreatTicketResult> {
  const facts = await readFacts(supabase, args.ownerId, args.exposureId);
  if ("ok" in facts) return facts;
  if (facts.status === null || SETTLED_STATUSES.has(facts.status)) return { ok: false, status: 409, error: "There's nothing open to fix on this asset.", code: "nothing_open" };
  const ready = args.tracker ?? (await trackerFor(supabase, args.ownerId));
  if ("ok" in ready) return ready;
  const { client } = ready;

  const checkId = threatCheckId(facts.threat.slug);
  const { data: linkData, error: linkError } = await supabase
    .from("ticket_links")
    .select(TICKET_LINK_COLUMNS)
    .eq("owner", args.ownerId)
    .eq("provider", client.provider)
    .eq("target_host", facts.asset.key)
    .eq("check_id", checkId)
    .maybeSingle();
  if (linkError) return { ok: false, status: 500, error: linkError.message };
  const link = linkData as TicketLink | null;
  const state = link && !link.closed_at ? await client.getIssue(link.issue_key) : null;
  const decision = decideTicketAction(link, state);
  if (decision.action === "blocked") return { ok: false, status: 502, error: "We couldn't reach your ticket tracker to check for an existing ticket. Try again later.", code: "tracker_unreachable" };
  if (decision.action === "existing") return { ok: true, created: false, issueKey: decision.issueKey, issueUrl: decision.issueUrl };

  const text = threatTicketText(facts, args.siteUrl ?? SITE_URL());
  const outcome = await client.createIssue(text);
  if (!outcome.ok) {
    console.error(`[threatTickets] ${client.provider} refused a ticket for exposure ${facts.id}: ${forPublicLog(outcome.error)}`);
    return { ok: false, status: 502, error: "Your ticket tracker didn't accept the ticket. Check its connection under Integrations.", code: "tracker_refused" };
  }
  const nowIso = new Date().toISOString();
  const { error: saveError } = await supabase.from("ticket_links").upsert(
    {
      owner: args.ownerId,
      provider: client.provider,
      target_host: facts.asset.key,
      check_id: checkId,
      exposure_id: facts.id,
      issue_key: outcome.issueKey,
      issue_url: outcome.url,
      first_seen_at: nowIso,
      last_seen_at: nowIso,
      closed_at: null,
      resolved_seen_at: null,
    },
    { onConflict: "owner,provider,target_host,check_id" }
  );
  // The ticket exists either way; without the ledger row it won't close by itself.
  if (saveError) console.error(`[threatTickets] ticket ${outcome.issueKey} made for exposure ${facts.id} but not recorded: ${saveError.message}`);
  const { error: eventError } = await supabase
    .from("threat_exposure_events")
    .insert({ exposure_id: facts.id, owner: args.ownerId, actor: args.actorId, at: nowIso, kind: "ticket_created", from_value: null, to_value: null, detail: { provider: client.provider, issue_key: outcome.issueKey } });
  if (eventError) console.error(`[threatTickets] ticket ${outcome.issueKey} made but the exposure's history could not be written: ${eventError.message}`);
  await logAuditEvent(supabase, {
    actorId: args.actorId,
    ownerId: args.ownerId,
    action: "threat_ticket.created",
    resourceType: "threat_exposure",
    resourceId: facts.id,
    metadata: { threat_id: facts.threat.id, provider: client.provider, issue_key: outcome.issueKey, ...(args.source ? { source: args.source } : {}) },
  });
  return { ok: true, created: true, issueKey: outcome.issueKey, issueUrl: outcome.url };
}

/** For a bulk action: the tracker is looked up once for the whole selection. */
export const threatTracker = trackerFor;

type OpenThreatLink = TicketLink & { exposure_id: string; resolved_seen_at: string | null };

export async function closeVerifiedThreatTickets(supabase: SupabaseClient, ownerId: string, exposureIds: readonly string[]): Promise<{ closed: number; failed: number }> {
  const out = { closed: 0, failed: 0 };
  try {
    if (exposureIds.length === 0) return out;
    const integration = await findTicketIntegration(supabase, ownerId);
    if (!integration?.auto_close_enabled) return out;
    const client = buildProviderClient(integration);
    if (!client) return out;
    const links: OpenThreatLink[] = [];
    for (const ids of chunk(exposureIds)) {
      const read = await readAllRows<OpenThreatLink>(() =>
        supabase.from("ticket_links").select(`${TICKET_LINK_COLUMNS}, exposure_id, resolved_seen_at`).eq("owner", ownerId).eq("provider", client.provider).in("exposure_id", ids).is("closed_at", null)
      );
      if (!read.ok) {
        if (!isMissingSchemaError(read.error)) console.error(`[threatTickets] could not read tickets to close for ${ownerId}: ${read.error.message}`);
        return out;
      }
      links.push(...read.rows);
    }
    for (const link of links) {
      const closed = await client.closeIssue(link.issue_key);
      if (!closed.ok) {
        out.failed++;
        console.error(`[threatTickets] could not close ${link.issue_key}: ${forPublicLog(closed.error)}`);
        continue;
      }
      await client.addComment(link.issue_key, `Hebrides Cyber confirmed this fixed on ${new Date().toISOString().slice(0, 10)}: a check found evidence that the vulnerable version is gone.`);
      await markTicketLinkClosed(supabase, link.id);
      await logAuditEvent(supabase, { actorId: null, ownerId, action: "threat_ticket.closed", resourceType: "threat_exposure", resourceId: link.exposure_id, metadata: { provider: client.provider, issue_key: link.issue_key, source: "threat-watch" } });
      out.closed++;
    }
  } catch (err) {
    console.error(`[threatTickets] closing tickets for ${ownerId} threw: ${(err as Error).message}`);
  }
  return out;
}

export type TicketPollResult = { accounts: number; asked: number; resolved: number; rechecks: number; deferred: number; closed: number; errors: string[] };

/**
 * What to do about one ticket the tracker says is resolved. Pure.
 *   recheck  — ask for "check it's fixed" now.
 *   settled  — nothing to check: the exposure is already fixed, gone or not affected.
 */
export function resolvedTicketAction(status: ExposureStatus | null): "recheck" | "settled" {
  return status === null || SETTLED_STATUSES.has(status) ? "settled" : "recheck";
}

/**
 * Ask each tracker about the open Threat Watch tickets. A resolved ticket
 * queues one recheck. One that the recheck limits refused stays unanswered,
 * so the next run asks again. A ticket reopened in the tracker can ask once
 * more when it's resolved again.
 */
export async function pollResolvedThreatTickets(supabase: SupabaseClient, opts: { now?: Date; recheckDeps?: Partial<RecheckDeps>; ownerIds?: readonly string[] } = {}): Promise<TicketPollResult> {
  const now = opts.now ?? new Date();
  const nowIso = now.toISOString();
  const out: TicketPollResult = { accounts: 0, asked: 0, resolved: 0, rechecks: 0, deferred: 0, closed: 0, errors: [] };
  let query = supabase.from("ticket_links").select(`${TICKET_LINK_COLUMNS}, owner, exposure_id, resolved_seen_at`).not("exposure_id", "is", null).is("closed_at", null).order("last_seen_at", { ascending: true }).limit(1000);
  if (opts.ownerIds) query = query.in("owner", [...opts.ownerIds]);
  const { data, error } = await query;
  if (error) {
    if (!isMissingSchemaError(error)) out.errors.push(`Could not read Threat Watch tickets: ${error.message}`);
    return out;
  }
  const byOwner = new Map<string, Array<OpenThreatLink & { owner: string }>>();
  for (const link of (data ?? []) as Array<OpenThreatLink & { owner: string }>) byOwner.set(link.owner, [...(byOwner.get(link.owner) ?? []), link]);

  for (const [ownerId, links] of byOwner) {
    out.accounts++;
    const ready = await trackerFor(supabase, ownerId);
    if ("ok" in ready) continue;
    const exposureIds = [...new Set(links.map((l) => l.exposure_id))];
    const { data: rows, error: rowsError } = await supabase.from("threat_exposures").select("id, status").eq("owner", ownerId).in("id", exposureIds);
    if (rowsError) {
      out.errors.push(`Could not read exposures for ${ownerId}: ${rowsError.message}`);
      continue;
    }
    const status = new Map(((rows ?? []) as Array<{ id: string; status: ExposureStatus | null }>).map((r) => [r.id, r.status]));
    // A confirmed fix whose ticket didn't close when it was confirmed: try again.
    const confirmed = exposureIds.filter((id) => status.get(id) === "verified_fixed");
    if (confirmed.length > 0) out.closed += (await closeVerifiedThreatTickets(supabase, ownerId, confirmed)).closed;
    for (const link of links.filter((l) => l.provider === ready.client.provider && status.get(l.exposure_id) !== "verified_fixed").slice(0, POLL_PER_ACCOUNT)) {
      const state = await ready.client.getIssue(link.issue_key);
      out.asked++;
      await supabase.from("ticket_links").update({ last_seen_at: nowIso }).eq("id", link.id);
      if (state.status === "open" && link.resolved_seen_at) {
        // Reopened in the tracker: the next resolution asks again.
        await supabase.from("ticket_links").update({ resolved_seen_at: null }).eq("id", link.id);
        continue;
      }
      if (state.status !== "done" || link.resolved_seen_at) continue;
      out.resolved++;
      const action = resolvedTicketAction(status.get(link.exposure_id) ?? null);
      let note: string;
      if (action === "recheck") {
        const r = await requestRecheck(supabase, { ownerId, actorId: null, exposureId: link.exposure_id, now, deps: opts.recheckDeps, source: "ticket_resolved" });
        if (!r.ok && (r.status === 429 || r.status === 503 || r.status === 500)) {
          // Over the limits, paused or a failed read: ask again on the next run.
          out.deferred++;
          continue;
        }
        if (r.ok) out.rechecks++;
        note = r.ok ? "recheck_queued" : (r.code ?? "recheck_refused");
      } else {
        note = "already_settled";
      }
      await supabase.from("ticket_links").update({ resolved_seen_at: nowIso }).eq("id", link.id);
      const { error: eventError } = await supabase
        .from("threat_exposure_events")
        .insert({ exposure_id: link.exposure_id, owner: ownerId, actor: null, at: nowIso, kind: "ticket_resolved", from_value: null, to_value: null, detail: { provider: link.provider, issue_key: link.issue_key, outcome: note } });
      if (eventError) out.errors.push(`Could not record a resolved ticket for ${link.exposure_id}: ${eventError.message}`);
      await logAuditEvent(supabase, { actorId: null, ownerId, action: "threat_ticket.resolved", resourceType: "threat_exposure", resourceId: link.exposure_id, metadata: { provider: link.provider, issue_key: link.issue_key, outcome: note, source: "threat-watch" } });
    }
  }
  return out;
}
