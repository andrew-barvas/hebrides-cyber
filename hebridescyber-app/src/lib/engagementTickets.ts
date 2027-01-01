// A ticket that follows a penetration-test finding, from confirmed to retested
// (migration 204, docs/WORK-LIST.md). The customer turns it on for each test:
//   - each confirmed finding gets one ticket in their own tracker;
//   - when somebody closes that ticket, the finding is ready for a retest, and the
//     owner hears once. Closing is never taken as a fix;
//   - a retest's result is added to the ticket, and the ticket is closed only when
//     it was fixed and the account already lets us close tickets.
//
// followTestTickets() does all of it, and is what the regular job runs
// (src/scripts/follow-test-tickets.ts). The pages that confirm a finding and record
// a retest call followTestTicketsNow() so the customer isn't kept waiting for it.
// Neither ever fails what it was called from.
//
// A ticket says what's wrong, why it matters and how to fix it: never our evidence,
// which can show how to do it, and never a retester's note.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "./audit";
import { notifyCustomer } from "./engagementNotify";
import type { RetestResultKind } from "./engagementReportRules";
import { readAllRows } from "./pagedRead";
import { forPublicLog } from "./publicLog";
import { buildProviderClient, findTicketIntegration, summariseTicketIntegration, type TicketIntegrationRow, type TicketIntegrationSummary, type TicketProviderClient } from "./ticketLinks";
import { isConfirmedFixed, loadTestFindings, type TestFinding } from "./workList";

type Engagement = { id: string; owner: string; reference: string };
type Failure = { message: string; code?: string };

/** A claim older than this belongs to nobody: whoever made it never came back. */
const CLAIM_MS = 2 * 60_000;
/** Refusals in a row before we leave this account's tracker alone until next time. */
const MAX_REFUSALS = 3;

const siteUrl = () => (process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk").replace(/\/$/, "");
const testUrl = (engagementId: string) => `${siteUrl()}/dashboard/engagements/${engagementId}`;

// ---- What we keep about a ticket ----

type TicketRow = {
  id: string;
  host: string;
  check_id: string;
  issue_key: string | null;
  issue_url: string | null;
  ticket_claimed_at: string | null;
  ticket_failed_at: string | null;
  ticket_checked_at: string | null;
  ticket_closed_at: string | null;
  ticket_result: string | null;
};
const COLUMNS = "id, host, check_id, issue_key, issue_url, ticket_claimed_at, ticket_failed_at, ticket_checked_at, ticket_closed_at, ticket_result";
const keyOf = (f: { host: string; check_id: string }) => `${f.host} ${f.check_id}`;

async function loadRows(sb: SupabaseClient, engagementId: string): Promise<Map<string, TicketRow>> {
  const read = await readAllRows<TicketRow>(() => sb.from("engagement_finding_work").select(COLUMNS).eq("engagement_id", engagementId));
  if (!read.ok) throw new Error(read.error.message);
  return new Map(read.rows.map((r) => [keyOf(r), r]));
}

/** Something to fix, that nobody has fixed or decided to live with. */
const needsTicket = (f: TestFinding) => f.severity !== "info" && !f.accepted && !isConfirmedFixed(f);
const wanting = (f: TestFinding, row: TicketRow | undefined) => needsTicket(f) && !row?.issue_url && !row?.ticket_claimed_at;

const time = (at: string | null) => (at ? Date.parse(at) : 0);

/** What the ticket is told. Typed so that a new kind of result has to be decided on here. */
const RESULT_TEXT: Record<RetestResultKind, (day: string) => string> = {
  fixed: (day) => `We tested this again on ${day} and it's fixed.`,
  partly_fixed: (day) => `We tested this again on ${day} and part of it is still there. If this ticket is closed, please reopen it.`,
  still_present: (day) => `We tested this again on ${day} and it's still there. If this ticket is closed, please reopen it.`,
  could_not_retest: (day) => `We couldn't test this again on ${day}. That says nothing about whether it's fixed.`,
};
/** When a retest last gave an answer. One that couldn't look isn't one. */
const answeredAt = (f: TestFinding) => (f.retest === "not_retested" || f.retest === "could_not_retest" ? 0 : time(f.retestedAt));
const resultOf = (f: TestFinding) => (f.retest === "not_retested" || !f.retestedAt ? null : `${f.retest} ${new Date(f.retestedAt).toISOString()}`);

function resultText(f: TestFinding, before: string | null): string {
  const day = new Date(f.retestedAt!).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "Europe/London" });
  const corrects = before?.split(" ")[1] === new Date(f.retestedAt!).toISOString();
  return `${corrects ? "Correction: " : ""}${RESULT_TEXT[f.retest as RetestResultKind](day)}\n\n${testUrl(f.engagementId)}`;
}

/** Closed since we last tested it, so the next move is a retest. */
const isReady = (f: TestFinding, row: TicketRow) => row.ticket_closed_at !== null && !isConfirmedFixed(f) && time(row.ticket_closed_at) > answeredAt(f);

/**
 * Whether a ticket is in the tracker that is connected now. A key means nothing
 * anywhere else: issue 12 of another repository is somebody else's ticket.
 */
export function ticketBelongsTo(integration: TicketIntegrationRow, issueUrl: string): boolean {
  try {
    const url = new URL(issueUrl);
    switch (integration.provider) {
      case "jira":
        return url.origin === new URL(integration.jira_base_url ?? "").origin;
      case "servicenow":
        return url.origin === new URL(integration.servicenow_instance_url ?? "").origin;
      case "linear":
        return url.origin === "https://linear.app";
      case "github":
        return url.origin === "https://github.com" && url.pathname.toLowerCase().startsWith(`/${integration.github_owner}/${integration.github_repo}/`.toLowerCase());
      default:
        return false;
    }
  } catch {
    return false;
  }
}

// ---- Making one ----

export type MadeTicket =
  | { outcome: "made" | "has"; issueKey: string; issueUrl: string }
  | { outcome: "busy" }
  /** The tracker didn't make one, so it's safe to try again. */
  | { outcome: "failed"; error: string }
  /** It may have made one. Trying again could make a second. */
  | { outcome: "unsure"; error: string }
  /** Our own fault. `issueUrl` when there is a ticket that we couldn't save. */
  | { outcome: "error"; error: Failure; issueUrl?: string };

/**
 * One ticket for one finding, however many of us ask at once. `by` is who pressed
 * the button, or null when we do it for them. Only a person may try again after
 * "unsure": they can look in the tracker first.
 */
export async function makeTestTicket(sb: SupabaseClient, client: TicketProviderClient, owner: string, f: TestFinding, opts: { by: string | null; now?: Date }): Promise<MadeTicket> {
  const now = opts.now ?? new Date();
  const at = now.toISOString();
  const key = { engagement_id: f.engagementId, host: f.host, check_id: f.check_id };
  const made = await sb.from("engagement_finding_work").upsert({ ...key, owner, status: "open", status_at: at }, { onConflict: "engagement_id,host,check_id", ignoreDuplicates: true });
  if (made.error) return { outcome: "error", error: made.error };

  const mine = () => sb.from("engagement_finding_work");
  const claim = mine().update({ ticket_claimed_at: at }).match(key).eq("owner", owner).is("issue_url", null);
  const claimed = await (opts.by ? claim.or(`ticket_claimed_at.is.null,ticket_claimed_at.lt.${new Date(now.getTime() - CLAIM_MS).toISOString()}`) : claim.is("ticket_claimed_at", null)).select("id");
  if (claimed.error) return { outcome: "error", error: claimed.error };
  const id = (claimed.data as Array<{ id: string }> | null)?.[0]?.id;
  if (!id) {
    const { data, error } = await mine().select("issue_key, issue_url").match(key).eq("owner", owner).maybeSingle();
    if (error) return { outcome: "error", error };
    const has = data as { issue_key: string | null; issue_url: string | null } | null;
    return has?.issue_url ? { outcome: "has", issueKey: has.issue_key ?? "", issueUrl: has.issue_url } : { outcome: "busy" };
  }

  const answer = await client.createIssue({
    title: `[${f.severity.toUpperCase()}] ${f.title}`,
    body: [`Found on ${f.host} in penetration test ${f.reference}.`, f.business_impact, f.remediation && `How to fix it:\n${f.remediation}`].filter(Boolean).join("\n\n"),
    reportUrl: testUrl(f.engagementId),
  });
  if (!answer.ok) {
    const { error } = await mine().update({ ticket_failed_at: at, ...(answer.maybeMade ? {} : { ticket_claimed_at: null }) }).eq("id", id);
    // Couldn't let go of it: it will read as unsure, which only holds it back.
    if (error) console.error("[test-tickets] could not record a refused ticket:", forPublicLog(error.message));
    return { outcome: answer.maybeMade ? "unsure" : "failed", error: answer.error };
  }
  const saved = await mine()
    .update({ issue_key: answer.issueKey, issue_url: answer.url, ticket_claimed_at: null, ticket_failed_at: null, ticket_checked_at: at, ticket_closed_at: null, ticket_result: resultOf(f), updated_by: opts.by, updated_at: at })
    .eq("id", id);
  // The claim stays, so nobody makes a second one.
  if (saved.error) return { outcome: "error", error: { message: `the ticket was created but not saved: ${saved.error.message}` }, issueUrl: answer.url };
  await logAuditEvent(sb, { actorId: opts.by, ownerId: owner, action: "engagement_finding.ticket_created", resourceType: "engagement", resourceId: f.engagementId, metadata: { finding: f.id, issue_key: answer.issueKey, provider: client.provider } });
  return { outcome: "made", issueKey: answer.issueKey, issueUrl: answer.url };
}

// ---- Following them ----

export type FollowPart = "make" | "results" | "closed";
export type FollowResult = { tests: number; made: number; waiting: number; unsure: number; results: number; closed: number; errors: string[] };
type FollowOptions = { now?: Date; budgetMs?: number; engagementId?: string; parts?: readonly FollowPart[] };

/** Everything still to do for every test that has this on, or for one. Counts and error text only: the job's log is public. */
export async function followTestTickets(sb: SupabaseClient, opts: FollowOptions = {}): Promise<FollowResult> {
  const now = opts.now ?? new Date();
  const at = now.toISOString();
  const parts = opts.parts ?? ["make", "results", "closed"];
  const until = Date.now() + (opts.budgetMs ?? 5 * 60_000);
  const inTime = () => Date.now() < until;
  const out: FollowResult = { tests: 0, made: 0, waiting: 0, unsure: 0, results: 0, closed: 0, errors: [] };

  const on = await readAllRows<Engagement>(() => {
    const q = sb.from("engagements").select("id, owner, reference").eq("auto_tickets", true);
    return opts.engagementId ? q.eq("id", opts.engagementId) : q;
  });
  if (!on.ok) return { ...out, errors: [`could not read the tests: ${on.error.message}`] };
  const byOwner = new Map<string, Engagement[]>();
  for (const e of on.rows) byOwner.set(e.owner, [...(byOwner.get(e.owner) ?? []), e]);

  for (const [owner, engagements] of byOwner) {
    try {
      const integration = await findTicketIntegration(sb, owner);
      const client = integration && buildProviderClient(integration);
      if (!client) continue; // Nothing connected: the page says so.
      const findings = await loadTestFindings(sb, owner, now);
      const tracker = { refusals: 0 };
      for (const e of engagements) {
        out.tests++;
        await followOne(e, integration, client, findings.filter((f) => f.engagementId === e.id), tracker);
      }
    } catch (err) {
      out.errors.push(`one account: ${(err as Error).message}`);
    }
  }
  return out;

  async function followOne(e: Engagement, integration: TicketIntegrationRow, client: TicketProviderClient, findings: TestFinding[], tracker: { refusals: number }) {
    const rows = await loadRows(sb, e.id);
    const rowOf = (f: TestFinding) => rows.get(keyOf(f));

    if (parts.includes("make")) {
      // One it refused last time waits behind the ones not tried yet.
      const todo = findings.filter((f) => wanting(f, rowOf(f))).sort((a, b) => time(rowOf(a)?.ticket_failed_at ?? null) - time(rowOf(b)?.ticket_failed_at ?? null));
      for (const f of todo) {
        if (tracker.refusals >= MAX_REFUSALS || !inTime()) {
          out.waiting++;
          continue;
        }
        const r = await makeTestTicket(sb, client, e.owner, f, { by: null, now });
        if (r.outcome === "error") throw new Error(r.error.message);
        if (r.outcome === "made") out.made++;
        if (r.outcome === "unsure") out.unsure++;
        if (r.outcome === "failed") out.waiting++;
        tracker.refusals = r.outcome === "failed" || r.outcome === "unsure" ? tracker.refusals + 1 : 0;
      }
    }

    let closed = 0;
    for (const f of findings) {
      const row = rowOf(f);
      if (!row?.issue_url || !row.issue_key || !inTime() || !ticketBelongsTo(integration, row.issue_url)) continue;
      const change = async (values: Partial<TicketRow>, was: "ticket_result" | "ticket_closed_at") => {
        // Only from what we read, so two of us can't both act on it.
        const q = sb.from("engagement_finding_work").update(values).eq("id", row.id);
        const { data, error } = await (row[was] === null ? q.is(was, null) : q.eq(was, row[was])).select("id");
        if (error) throw new Error(error.message);
        return (data?.length ?? 0) > 0;
      };
      const result = resultOf(f);
      let told = result === row.ticket_result;
      if (parts.includes("results") && result && !told && (await change({ ticket_result: result }, "ticket_result"))) {
        const said = await client.addComment(row.issue_key, resultText(f, row.ticket_result));
        told = said.ok;
        if (said.ok) {
          out.results++;
          await logAuditEvent(sb, { actorId: null, ownerId: e.owner, action: "engagement_finding.ticket_updated", resourceType: "engagement", resourceId: e.id, metadata: { finding: f.id, issue_key: row.issue_key, result: f.retest } });
        } else {
          const back = await sb.from("engagement_finding_work").update({ ticket_result: row.ticket_result }).eq("id", row.id).eq("ticket_result", result);
          if (back.error) throw new Error(back.error.message);
        }
      }

      if (isConfirmedFixed(f)) {
        // The result goes on first, so nobody finds a closed ticket that doesn't say why.
        if (!told || !integration.auto_close_enabled || row.ticket_closed_at || !(parts.includes("results") || parts.includes("closed"))) continue;
        const state = await client.getIssue(row.issue_key);
        if (state.status === "done" || (state.status === "open" && (await client.closeIssue(row.issue_key)).ok)) await change({ ticket_closed_at: at }, "ticket_closed_at");
        continue;
      }
      if (!parts.includes("closed")) continue;
      const state = await client.getIssue(row.issue_key);
      if (state.status === "open") {
        await change({ ticket_checked_at: at, ticket_closed_at: null }, "ticket_closed_at");
      } else if (state.status === "done" && !row.ticket_closed_at) {
        // Tested since we last knew it was open: that retest already answered this closing.
        const answered = answeredAt(f) > time(row.ticket_checked_at);
        if ((await change({ ticket_closed_at: answered ? f.retestedAt : at }, "ticket_closed_at")) && !answered && !f.accepted) closed++;
      }
    }
    if (closed === 0) return;
    out.closed += closed;
    await logAuditEvent(sb, { actorId: null, ownerId: e.owner, action: "engagement_finding.ticket_closed", resourceType: "engagement", resourceId: e.id, metadata: { count: closed } });
    await notifyCustomer(
      sb,
      e,
      closed === 1 ? "a ticket was closed, ready for a retest" : `${closed} tickets were closed, ready for a retest`,
      `Somebody closed ${closed === 1 ? "a ticket for one of your test findings" : `${closed} tickets for your test findings`} in your tracker. That doesn't count as fixed until we test it again. Once your report is published, you can ask for a retest on your engagement page.`,
    );
  }
}

/** The same for one test, from the page that just changed it. Never throws, and never takes long: the regular job does the rest. */
export async function followTestTicketsNow(sb: SupabaseClient, engagementId: string, ...parts: FollowPart[]): Promise<void> {
  try {
    const { errors } = await followTestTickets(sb, { engagementId, parts, budgetMs: 8_000 });
    for (const e of errors) console.error("[test-tickets]", forPublicLog(e));
  } catch (err) {
    console.error("[test-tickets]", forPublicLog((err as Error).message));
  }
}

// ---- The customer's choice, and what they see ----

export type TestTicketState = "waiting" | "unsure" | "open" | "ready" | "fixed" | "elsewhere";
export type TestTicket = { id: string; title: string; host: string; severity: string; state: TestTicketState; key: string | null; url: string | null; failedAt: string | null };
export type TestTickets = { on: boolean; tracker: TicketIntegrationSummary | null; /** How many turning it on would make. */ toMake: number; tickets: TestTicket[] };

export async function loadTestTickets(sb: SupabaseClient, engagement: Engagement, now: Date = new Date()): Promise<TestTickets> {
  const [choice, integration, all, rows] = await Promise.all([
    sb.from("engagements").select("auto_tickets").eq("id", engagement.id).maybeSingle(),
    findTicketIntegration(sb, engagement.owner),
    loadTestFindings(sb, engagement.owner, now),
    loadRows(sb, engagement.id),
  ]);
  if (choice.error) throw new Error(choice.error.message);
  const on = (choice.data as { auto_tickets: boolean } | null)?.auto_tickets === true;
  // One whose credentials can't be read is as good as none.
  const usable = integration && buildProviderClient(integration) ? integration : null;
  const findings = all.filter((f) => f.engagementId === engagement.id);
  const stateOf = (f: TestFinding, row: TicketRow | undefined): TestTicketState | null => {
    if (row?.issue_url) {
      if (isConfirmedFixed(f)) return "fixed";
      if (!usable || !ticketBelongsTo(usable, row.issue_url)) return "elsewhere";
      return isReady(f, row) ? "ready" : "open";
    }
    if (!needsTicket(f)) return null;
    if (row?.ticket_claimed_at) return now.getTime() - time(row.ticket_claimed_at) > CLAIM_MS || row.ticket_failed_at ? "unsure" : "waiting";
    return on ? "waiting" : null;
  };
  return {
    on,
    tracker: usable && summariseTicketIntegration(usable),
    toMake: findings.filter((f) => wanting(f, rows.get(keyOf(f)))).length,
    tickets: findings.flatMap((f) => {
      const row = rows.get(keyOf(f));
      const state = stateOf(f, row);
      return state ? [{ id: f.id, title: f.title, host: f.host, severity: f.severity, state, key: row?.issue_key ?? null, url: row?.issue_url ?? null, failedAt: row?.ticket_failed_at ?? null }] : [];
    }),
  };
}

/** Turns it on or off. Tickets that already exist are followed from now: what happened before is not news. */
export async function setAutoTickets(sb: SupabaseClient, engagement: Engagement, on: boolean, now: Date = new Date()): Promise<{ ok: true } | { ok: false; error: Failure }> {
  try {
    if (on) {
      const [rows, findings] = await Promise.all([loadRows(sb, engagement.id), loadTestFindings(sb, engagement.owner, now)]);
      for (const f of findings.filter((x) => x.engagementId === engagement.id)) {
        const row = rows.get(keyOf(f));
        if (!row?.issue_url) continue;
        const { error } = await sb.from("engagement_finding_work").update({ ticket_result: resultOf(f), ticket_checked_at: now.toISOString() }).eq("id", row.id);
        if (error) return { ok: false, error };
      }
    }
    const { error } = await sb.from("engagements").update({ auto_tickets: on }).eq("id", engagement.id).eq("owner", engagement.owner);
    return error ? { ok: false, error } : { ok: true };
  } catch (err) {
    return { ok: false, error: { message: (err as Error).message } };
  }
}
