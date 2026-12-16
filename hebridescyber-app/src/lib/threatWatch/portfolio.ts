// Every account one person can see, on one page (docs/THREAT-WATCH.md §18
// phase 6): loadPortfolio() reads the counts, loadPortfolioMetrics() how long
// fixes took. Server-only (service-role client).
//
// Who is included comes only from teamAccess.ts (readViewableAccounts, the
// list callerCanView answers from), as RLS does from caller_can_view_owner().
// When client workspaces land (P2-6) those helpers change and this doesn't.
//
// Counts come from threat_owner_summaries, never counted on request. Each
// client's own plan decides what it shows, as on its own threat page: counts
// on every paid plan, deadlines and fix times on Pro and up. Reads are batched
// and fail on their own: a batch that can't be read marks its clients as
// Couldn't check and leaves the rest alone.
import type { SupabaseClient } from "@supabase/supabase-js";
import { planGates, type PlanGateResult, type PlanTier } from "../planAccess";
import { readViewableAccounts, roleCanAct } from "../teamAccess";
import { THREAT_SEVERITIES } from "./catalogue";
import { THREAT_BOARD_TIER, THREAT_EXPOSURES_TIER } from "./config";
import { byNeed, clientTotals, type ClientAccess, type ClientMetrics, type Portfolio, type PortfolioCell, type PortfolioClient, type PortfolioMetricsView, type PortfolioScope, type PortfolioThreat } from "./portfolioView";
import { loadPublishedSnapshots } from "./runner";
import { DEADLINE_STATUSES } from "./sweep";
import { poolMetrics } from "./timeline";
import { loadThreatReports, type ThreatReportItem } from "./tracker";

/** PostgREST answers at most 1,000 rows a request, so a batch never asks for more. */
const MAX_ROWS = 1000;
const MAX_OWNERS = 50;
/** More overdue rows than this in one batch and we say we couldn't count them. */
const MAX_OVERDUE_ROWS = 10_000;
const METRICS_OWNERS = 10;
export const METRICS_PERIOD_DAYS = 365;

const DAY_MS = 24 * 60 * 60 * 1000;
const chunks = <T>(items: readonly T[], size: number): T[][] => Array.from({ length: Math.ceil(items.length / size) }, (_, i) => items.slice(i * size, (i + 1) * size));

type Account = Pick<PortfolioClient, "ownerId" | "label" | "own" | "role" | "canAct">;

/** The caller's own account, then everyone whose team they're on, each once. */
async function accountsFor(supabase: SupabaseClient, callerId: string, scope: PortfolioScope): Promise<{ clientsRead: boolean; accounts: Account[] }> {
  const own: Account = { ownerId: callerId, label: "Your account", own: true, role: "owner", canAct: true };
  if (scope === "own") return { clientsRead: true, accounts: [own] };
  const read = await readViewableAccounts(supabase, callerId);
  if (!read.ok) {
    console.error(`[threatWatch] portfolio: could not read the teams: ${read.error}`);
    return { clientsRead: false, accounts: [own] };
  }
  const clients = new Map<string, Account>();
  for (const a of read.accounts) {
    // On two of one owner's teams: the role that can act wins, as it does when they act.
    if (clients.get(a.ownerId)?.canAct) continue;
    clients.set(a.ownerId, { ownerId: a.ownerId, label: a.email ?? `Account ${a.ownerId.slice(0, 8)}`, own: false, role: a.role, canAct: roleCanAct(a.role) });
  }
  return { clientsRead: true, accounts: [own, ...clients.values()] };
}

function accessOf(gate: (ownerId: string, tier: PlanTier) => PlanGateResult, ownerId: string): ClientAccess {
  const board = gate(ownerId, THREAT_BOARD_TIER);
  if (board !== "ok") return board === "error" ? "unread" : "none";
  return gate(ownerId, THREAT_EXPOSURES_TIER) === "ok" ? "full" : "counts";
}

type SummaryRow = { owner: string; threat_id: string; exposed: number; possibly: number; not_seen: number; error: number; fixed: number; check_failed: number; updated_at: string };

/** Each owner's summary rows. An owner missing from `read` couldn't be read. */
async function readSummaries(supabase: SupabaseClient, ownerIds: string[], threatIds: string[]): Promise<{ read: Set<string>; rows: SummaryRow[] }> {
  const read = new Set<string>();
  const rows: SummaryRow[] = [];
  if (threatIds.length === 0) return { read: new Set(ownerIds), rows };
  // One row per owner and threat, so a batch this size always fits in one answer.
  const size = Math.max(1, Math.min(MAX_OWNERS, Math.floor(MAX_ROWS / threatIds.length)));
  await Promise.all(
    chunks(ownerIds, size).map(async (batch) => {
      const { data, error } = await supabase
        .from("threat_owner_summaries")
        .select("owner, threat_id, exposed, possibly, not_seen, error, fixed, check_failed, updated_at")
        .in("owner", batch)
        .in("threat_id", threatIds);
      if (error) {
        console.error(`[threatWatch] portfolio: could not read summaries: ${error.message}`);
        return;
      }
      rows.push(...((data ?? []) as SummaryRow[]));
      for (const id of batch) read.add(id);
    })
  );
  return { read, rows };
}

/** How many exposures are past their deadline, by `owner|threat`. An owner missing from `read` couldn't be counted. */
async function readOverdue(supabase: SupabaseClient, ownerIds: string[], now: Date): Promise<{ read: Set<string>; counts: Map<string, number> }> {
  const read = new Set<string>();
  const counts = new Map<string, number>();
  await Promise.all(
    chunks(ownerIds, MAX_OWNERS).map(async (batch) => {
      const rows: Array<{ owner: string; threat_id: string }> = [];
      for (let from = 0; ; from += MAX_ROWS) {
        const { data, error } = await supabase
          .from("threat_exposures")
          .select("owner, threat_id")
          .in("owner", batch)
          .in("status", [...DEADLINE_STATUSES])
          .lt("due_at", now.toISOString())
          .order("id", { ascending: true })
          .range(from, from + MAX_ROWS - 1);
        if (error || rows.length >= MAX_OVERDUE_ROWS) {
          console.error(`[threatWatch] portfolio: could not count overdue fixes: ${error?.message ?? "too many"}`);
          return;
        }
        rows.push(...((data ?? []) as typeof rows));
        if ((data ?? []).length < MAX_ROWS) break;
      }
      for (const r of rows) counts.set(`${r.owner}|${r.threat_id}`, (counts.get(`${r.owner}|${r.threat_id}`) ?? 0) + 1);
      for (const id of batch) read.add(id);
    })
  );
  return { read, counts };
}

const severityRank = (t: PortfolioThreat) => THREAT_SEVERITIES.indexOf(t.severity);

/** Throws only when the published threats themselves can't be read: then there is no page to show. */
export async function loadPortfolio(supabase: SupabaseClient, callerId: string, opts: { now?: Date; scope?: PortfolioScope } = {}): Promise<Portfolio> {
  const now = opts.now ?? new Date();
  const [{ clientsRead, accounts }, published] = await Promise.all([accountsFor(supabase, callerId, opts.scope ?? "all"), loadPublishedSnapshots(supabase, { kevDates: false })]);
  const gate = await planGates(supabase, accounts.map((a) => a.ownerId));
  const access = new Map(accounts.map((a) => [a.ownerId, accessOf(gate, a.ownerId)]));
  const having = (...kinds: ClientAccess[]) => accounts.map((a) => a.ownerId).filter((id) => kinds.includes(access.get(id)!));

  const [summaries, overdue] = await Promise.all([readSummaries(supabase, having("full", "counts"), published.map((t) => t.id)), readOverdue(supabase, having("full"), now)]);

  const threats: PortfolioThreat[] = published.map((t) => ({ slug: t.slug, name: t.snapshot.name, severity: t.snapshot.severity, cves: t.snapshot.cves, checkable: t.snapshot.rules.length > 0 }));
  const slugOf = new Map(published.map((t) => [t.id, t.slug]));
  const cellsOf = new Map<string, Record<string, PortfolioCell>>();
  for (const r of summaries.rows) {
    const slug = slugOf.get(r.threat_id);
    if (!slug) continue;
    const cells = cellsOf.get(r.owner) ?? {};
    cells[slug] = {
      exposed: r.exposed,
      possibly: r.possibly,
      notSeen: r.not_seen,
      couldntCheck: r.error,
      checkFailed: r.check_failed,
      fixed: r.fixed,
      overdue: overdue.read.has(r.owner) ? (overdue.counts.get(`${r.owner}|${r.threat_id}`) ?? 0) : null,
      updatedAt: r.updated_at,
    };
    cellsOf.set(r.owner, cells);
  }

  const clients = accounts.map((a): PortfolioClient => {
    const level = access.get(a.ownerId)!;
    const countsRead = summaries.read.has(a.ownerId);
    const cells = cellsOf.get(a.ownerId) ?? {};
    return {
      ...a,
      access: level,
      countsRead,
      overdue: overdue.read.has(a.ownerId) ? "ok" : level === "counts" ? "plan" : "unread",
      cells,
      totals: countsRead ? clientTotals(cells, threats, overdue.read.has(a.ownerId)) : null,
    };
  });
  clients.sort(byNeed);
  const exposedOn = (t: PortfolioThreat) => clients.reduce((n, c) => n + Number((c.cells[t.slug]?.exposed ?? 0) > 0), 0);
  const reach = new Map(threats.map((t) => [t.slug, exposedOn(t)]));
  threats.sort((a, b) => reach.get(b.slug)! - reach.get(a.slug)! || severityRank(a) - severityRank(b) || a.name.localeCompare(b.name));
  return { generatedAt: now.toISOString(), clientsRead, threats, clients };
}

/** Measured fix times per client and over them all, for threats open in the last year. History, not a promise (OT-75). */
export async function loadPortfolioMetrics(supabase: SupabaseClient, callerId: string, opts: { now?: Date; scope?: PortfolioScope } = {}): Promise<PortfolioMetricsView> {
  const now = opts.now ?? new Date();
  const { clientsRead, accounts } = await accountsFor(supabase, callerId, opts.scope ?? "all");
  const gate = await planGates(supabase, accounts.map((a) => a.ownerId));
  const period = { start: new Date(now.getTime() - METRICS_PERIOD_DAYS * DAY_MS).toISOString().slice(0, 10), end: now.toISOString().slice(0, 10) };
  const measured = accounts.filter((a) => accessOf(gate, a.ownerId) === "full").map((a) => a.ownerId);

  const reports = new Map<string, ThreatReportItem[]>();
  const measure = async (batch: string[]): Promise<void> => {
    const r = await loadThreatReports(supabase, batch, { now, period });
    // One very large client mustn't cost the rest of its batch their numbers.
    if (r.ok && r.truncated && batch.length > 1) {
      for (const id of batch) await measure([id]);
      return;
    }
    // Incomplete numbers are worse than none here: an average would hide it.
    if (!r.ok || r.truncated) {
      console.error(`[threatWatch] portfolio metrics: ${r.ok ? "too many exposures to measure" : r.error}`);
      return;
    }
    for (const id of batch) reports.set(id, r.byOwner.get(id) ?? []);
  };
  await Promise.all(chunks(measured, METRICS_OWNERS).map(measure));

  const pool = (items: ThreatReportItem[]) => poolMetrics(items.map((t) => ({ metrics: t.metrics, timelines: t.assets.map((a) => a.timeline) })));
  const clients = accounts.flatMap((a): ClientMetrics[] => {
    const level = accessOf(gate, a.ownerId);
    if (level === "none") return [];
    const report = reports.get(a.ownerId);
    return [{ ownerId: a.ownerId, label: a.label, own: a.own, state: level === "counts" ? "plan" : report ? "ok" : "unread", metrics: report ? pool(report) : null }];
  });
  return { periodDays: METRICS_PERIOD_DAYS, clientsRead, clients, overall: reports.size > 0 ? pool([...reports.values()].flat()) : null };
}
