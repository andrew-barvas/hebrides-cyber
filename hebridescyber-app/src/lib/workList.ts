// The work list (docs/WORK-LIST.md): open scan findings, Threat Watch exposures,
// penetration-test findings, software parts with known flaws and lookalike
// domains (otherWork.ts) in one order, each with who is on it, when it is
// due, its ticket and one shared word for where it stands (fixState.ts).
//
// It reads what each product already stores. The one thing of its own is
// engagement_finding_work (migration 118), because an engagement's findings had
// nowhere to record a person, a date or a ticket.
//
//   - A part that couldn't be read is named in `couldNotCheck`, never left to
//     look like "nothing to do".
//   - When the scanner and a tester found the same thing on the same host it is
//     listed once, as the tester's: that one is proved, and only a retest closes it.
//   - The customer sees what they may already see on the engagement page: confirmed
//     findings only, from the report once it is published.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import type { RetestStatus } from "./engagementReportRules";
import { buildHostSignals, contextFactors, DEFAULT_TARGET_CONTEXT, explainFactors, flawFactors, loadTargetContexts, rankFindings, weighted, type TargetContextResult } from "./estatePriority";
import { exposureFixState, scanFixState, testFixState, UNFINISHED, type FixState, type TestWorkStatus } from "./fixState";
import { loadAssignees, type Assignee } from "./findingAssignments";
import { loadFindingsView, type FindingSeverity } from "./findingsView";
import { loadLookalikeWork, loadSoftwareWork, type OtherWorkKind } from "./otherWork";
import { chunk, readAllRows } from "./pagedRead";
import { planGate } from "./planAccess";
import { findingPenalty } from "./scanners/riskScore";
import { THREAT_EXPOSURES_TIER, threatWatchEnabled } from "./threatWatch/config";
import { LIST_PAGE_MAX, loadExposureList, type ListedExposure } from "./threatWatch/exposureList";
import { findReturned, type Returned } from "./testFindingWatch";
import { UNRESOLVED_WORK_STATUSES } from "./threatWatch/filters";

export type WorkProduct = "scan" | "threat" | "test" | OtherWorkKind;
export type WorkPart = WorkProduct | "people" | "tickets";

export type WorkItem = {
  key: string;
  product: WorkProduct;
  /** The exposure's or penetration-test finding's id, or an other-work subject. Null for a scan finding, which is addressed by host and check. */
  id: string | null;
  checkId: string | null;
  severity: FindingSeverity;
  title: string;
  host: string;
  /** Where the detail is. */
  href: string | null;
  score: number;
  reason: string;
  state: FixState;
  /** Someone said it was fixed, and a later scan or retest still found it. */
  fixFailed?: boolean;
  /** A retest showed it fixed, and a later scan saw it again. */
  returned?: boolean;
  assignee: { id: string; email: string | null } | null;
  /** Penetration-test findings only: whoever is fixing it may see how. */
  shared?: boolean;
  /** A date, or a date and time. Scan findings and threats take theirs from the fix deadline. */
  dueAt: string | null;
  overdue: boolean;
  ticket: { key: string; url: string } | null;
  /** Scan findings only: the scan that last saw it, which a ticket is raised from. The newest one may not have looked. */
  ticketScanId?: string | null;
};

export type WorkList = { items: WorkItem[]; people: Assignee[]; complete: boolean; couldNotCheck: WorkPart[] };

/** Threat pages read for one list. More than this and the list says it isn't complete. */
const MAX_THREAT_PAGES = 5;

const fail = (error: { message: string }): never => {
  throw new Error(error.message);
};

// ---- Penetration-test findings ----

export type TestWork = { engagement_id: string; host: string; check_id: string; assignee: string | null; due_on: string | null; status: TestWorkStatus; status_at: string; issue_key: string | null; issue_url: string | null; updated_at?: string; /** Who the owner agreed may see how to fix it (migration 220). It counts only while they are also the assignee. */ details_shared_with?: string | null };
export type TestFinding = {
  id: string;
  engagementId: string;
  reference: string;
  host: string;
  check_id: string;
  severity: FindingSeverity;
  title: string;
  remediation: string;
  business_impact: string;
  retest: RetestStatus;
  retestedAt: string | null;
  work: TestWork | null;
  /** A retest showed it fixed, and a scan has seen it since. */
  returned: Returned | null;
  /** The customer has decided not to fix it for now (migration 171), and that still stands. */
  accepted: { at: string; reviewOn: string } | null;
};

/** A retest showed it fixed and no scan has seen it since: nothing left to do. */
export const isConfirmedFixed = (f: Pick<TestFinding, "retest"> & { returned?: Returned | null }): boolean => f.retest === "fixed" && !f.returned;

/** Whether something recorded at `at` is about the time before the finding came back. */
const beforeReturn = (f: Pick<TestFinding, "returned">, at: string | undefined): boolean => Boolean(f.returned && at && Date.parse(at) <= Date.parse(f.returned.at));

/** Where a finding stands now, and the date someone is working to. */
export function currentTestState(f: TestFinding, assigned: boolean): { state: FixState; work: TestWork | null; dueOn: string | null } {
  // Back again: what was said before that is about the last time, and each scan that still sees it answers a claimed fix, as a retest would.
  const work = beforeReturn(f, f.work?.status_at) ? null : f.work;
  const state = testFixState({ ...(f.returned ? { retest: "still_present" as const, retestedAt: f.returned.seenAt } : { retest: f.retest, retestedAt: f.retestedAt }), work, assigned, accepted: f.accepted });
  return { state, work, dueOn: beforeReturn(f, f.work?.updated_at) ? null : (f.work?.due_on ?? null) };
}

type Detail = Pick<TestFinding, "id" | "host" | "check_id" | "severity" | "title" | "remediation" | "business_impact">;
const DETAIL = "id, host, check_id, severity, title, remediation, business_impact";
const WORK_COLUMNS = "engagement_id, host, check_id, assignee, due_on, status, status_at, issue_key, issue_url, updated_at, details_shared_with";
const workKey = (engagementId: string, host: string, checkId: string) => `${engagementId} ${host} ${checkId}`;

/** Every confirmed penetration-test finding on the account, fixed ones too. Throws when anything couldn't be read. */
export async function loadTestFindings(sb: SupabaseClient, ownerId: string, now: Date = new Date()): Promise<TestFinding[]> {
  const engagements = await readAllRows<{ id: string; reference: string }>(() => sb.from("engagements").select("id, reference").eq("owner", ownerId));
  if (!engagements.ok) return isMissingSchemaError(engagements.error) ? [] : fail(engagements.error);
  if (engagements.rows.length === 0) return [];
  const reference = new Map(engagements.rows.map((e) => [e.id, e.reference]));

  const published = new Map<string, string>(); // report id → engagement id
  for (const ids of chunk([...reference.keys()])) {
    const reports = await readAllRows<{ id: string; engagement_id: string; status: string }>(() => sb.from("engagement_reports").select("id, engagement_id, status").in("engagement_id", ids));
    if (!reports.ok) return fail(reports.error);
    for (const r of reports.rows) if (r.status !== "draft") published.set(r.id, r.engagement_id);
  }
  const reported = new Set(published.values());

  const [live, work, risks] = await Promise.all([
    readAllRows<Detail & { engagement_id: string }>(() => sb.from("engagement_findings").select(`${DETAIL}, engagement_id`).eq("owner", ownerId).eq("status", "confirmed")),
    readAllRows<TestWork & { id: string }>(() => sb.from("engagement_finding_work").select(`id, ${WORK_COLUMNS}`).eq("owner", ownerId)),
    readAllRows<{ id: string; engagement_id: string; host: string; check_id: string; review_on: string; created_at: string }>(() =>
      sb.from("engagement_risk_decisions").select("id, engagement_id, host, check_id, review_on, created_at").eq("owner", ownerId).is("ended_at", null)
    ),
  ]);
  if (!live.ok) return fail(live.error);
  if (!work.ok && !isMissingSchemaError(work.error)) return fail(work.error);
  const workOf = new Map((work.ok ? work.rows : []).map((w) => [workKey(w.engagement_id, w.host, w.check_id), w]));
  if (!risks.ok && !isMissingSchemaError(risks.error)) return fail(risks.error);
  const today = now.toISOString().slice(0, 10);
  const riskOf = new Map((risks.ok ? risks.rows : []).filter((r) => r.review_on >= today).map((r) => [workKey(r.engagement_id, r.host, r.check_id), { at: r.created_at, reviewOn: r.review_on }]));

  const found: TestFinding[] = [];
  const add = (f: Detail, engagementId: string, retest: RetestStatus, retestedAt: string | null) => {
    const { id, host, check_id, severity, title, remediation, business_impact } = f;
    found.push({ id, host, check_id, severity, title, remediation, business_impact, engagementId, reference: reference.get(engagementId) ?? "", retest, retestedAt, work: workOf.get(workKey(engagementId, host, check_id)) ?? null, returned: null, accepted: riskOf.get(workKey(engagementId, host, check_id)) ?? null });
  };
  for (const f of live.rows) if (reference.has(f.engagement_id) && !reported.has(f.engagement_id)) add(f, f.engagement_id, "not_retested", null);
  for (const ids of chunk([...published.keys()])) {
    const items = await readAllRows<Detail & { report_id: string; retest_status: RetestStatus; retested_at: string | null }>(() =>
      sb.from("engagement_report_items").select(`${DETAIL}, report_id, retest_status, retested_at`).in("report_id", ids).eq("included", true).eq("outcome", "confirmed")
    );
    if (!items.ok) return fail(items.error);
    for (const i of items.rows) add(i, published.get(i.report_id)!, i.retest_status, i.retested_at);
  }
  // Information-only findings are never on the list, so there is nothing to put back.
  const fixed = found.filter((f) => f.retest === "fixed" && f.severity !== "info");
  if (fixed.length > 0) {
    const returned = await findReturned(sb, ownerId, fixed);
    for (const f of fixed) {
      f.returned = returned.get(f.id) ?? null;
      // It came back after they decided, so that was about the last time.
      if (beforeReturn(f, f.accepted?.at)) f.accepted = null;
    }
  }
  return found;
}

export type TestWorkChange = Partial<Pick<TestWork, "assignee" | "due_on" | "status" | "issue_key" | "issue_url" | "details_shared_with">>;

/** Records who, when, how far or which ticket. Only the fields given change. */
export async function saveTestWork(
  sb: SupabaseClient,
  w: { owner: string; engagementId: string; host: string; checkId: string; by: string; change: TestWorkChange; now?: Date }
): Promise<{ ok: true } | { ok: false; error: { message: string; code?: string } }> {
  const now = (w.now ?? new Date()).toISOString();
  // Make sure there is a row, then change it, so two people editing different fields both keep their edit.
  const made = await sb
    .from("engagement_finding_work")
    .upsert({ owner: w.owner, engagement_id: w.engagementId, host: w.host, check_id: w.checkId, status: "open", status_at: now }, { onConflict: "engagement_id,host,check_id", ignoreDuplicates: true });
  if (made.error) return { ok: false, error: made.error };
  const { error } = await sb
    .from("engagement_finding_work")
    .update({ ...w.change, ...(w.change.status ? { status_at: now } : {}), updated_by: w.by, updated_at: now })
    .eq("owner", w.owner)
    .eq("engagement_id", w.engagementId)
    .eq("host", w.host)
    .eq("check_id", w.checkId);
  return error ? { ok: false, error } : { ok: true };
}

// ---- The list ----

async function loadThreats(sb: SupabaseClient, ownerId: string, now: Date): Promise<{ exposures: ListedExposure[]; complete: boolean }> {
  if (!threatWatchEnabled()) return { exposures: [], complete: true };
  const gate = await planGate(sb, ownerId, THREAT_EXPOSURES_TIER);
  if (gate === "error") return fail({ message: "plan lookup failed" });
  if (gate === "denied") return { exposures: [], complete: true };
  const exposures: ListedExposure[] = [];
  let cursor: string | null = null;
  for (let page = 0; page < MAX_THREAT_PAGES; page++) {
    const read = await loadExposureList(sb, { ownerId, viewerId: ownerId, now }, { filters: { verdict: ["exposed"], status: UNRESOLVED_WORK_STATUSES }, sort: "priority", cursor, limit: LIST_PAGE_MAX });
    if (!read.ok) return fail({ message: read.error });
    exposures.push(...read.exposures);
    cursor = read.nextCursor;
    if (!cursor) return { exposures, complete: true };
  }
  return { exposures, complete: false };
}

type TicketRow = { id: string; target_host: string; check_id: string; exposure_id: string | null; issue_key: string; issue_url: string };

export async function loadWorkList(sb: SupabaseClient, ownerId: string, now: Date = new Date()): Promise<WorkList> {
  const couldNotCheck: WorkPart[] = [];
  const attempt = async <T>(part: WorkPart, read: () => Promise<T>): Promise<T | null> => {
    try {
      return await read();
    } catch (err) {
      console.error(`[work-list] ${part} could not be read:`, (err as Error).message);
      couldNotCheck.push(part);
      return null;
    }
  };

  const [view, targets, threats, tests, software, lookalikes, people, tickets] = await Promise.all([
    attempt("scan", async () => {
      const loaded = await loadFindingsView(sb, ownerId, now);
      return loaded.ok ? loaded.data : fail({ message: loaded.error });
    }),
    loadTargetContexts(sb, ownerId).catch((): TargetContextResult => ({ available: true, complete: false, contexts: new Map() })),
    attempt("threat", () => loadThreats(sb, ownerId, now)),
    attempt("test", () => loadTestFindings(sb, ownerId, now)),
    attempt("software", () => loadSoftwareWork(sb, ownerId, now)),
    attempt("lookalike", () => loadLookalikeWork(sb, ownerId)),
    attempt("people", async () => {
      const loaded = await loadAssignees(sb, ownerId);
      return loaded.ok ? loaded.assignees : fail({ message: "could not load the account's people" });
    }),
    attempt("tickets", async () => {
      const read = await readAllRows<TicketRow>(() => sb.from("ticket_links").select("id, target_host, check_id, exposure_id, issue_key, issue_url").eq("owner", ownerId).is("closed_at", null));
      if (!read.ok) return isMissingSchemaError(read.error) ? [] : fail(read.error);
      return read.rows;
    }),
  ]);

  const person = new Map((people ?? []).map((p) => [p.id, { id: p.id, email: p.email }]));
  const ticketOf = new Map((tickets ?? []).map((t) => [t.exposure_id ? `threat ${t.exposure_id}` : `${t.target_host} ${t.check_id}`, { key: t.issue_key, url: t.issue_url }]));
  const items: WorkItem[] = [];

  const proved = new Set<string>();
  const today = now.toISOString().slice(0, 10);
  for (const f of tests ?? []) {
    const assignee = person.get(f.work?.assignee ?? "") ?? null;
    const { state, work, dueOn } = currentTestState(f, assignee !== null);
    // They decided about the problem, so the scanner's copy of it doesn't come back in its place.
    if (state === "risk_accepted") proved.add(`${f.host} ${f.check_id}`);
    if (!UNFINISHED.has(state)) continue;
    const base = findingPenalty({ severity: f.severity });
    if (base === 0) continue; // information only: nothing to fix
    proved.add(`${f.host} ${f.check_id}`);
    const factors = [...flawFactors({ severity: f.severity, cvssScore: null, knownExploited: false, ransomware: false, epss: null }), ...contextFactors(targets.contexts.get(f.host) ?? DEFAULT_TARGET_CONTEXT)];
    items.push({
      key: `test-${f.id}`,
      product: "test",
      id: f.id,
      checkId: null,
      severity: f.severity,
      title: f.title,
      host: f.host,
      href: `/dashboard/engagements/${f.engagementId}`,
      score: weighted(base, factors),
      reason: `Proved in a penetration test. ${explainFactors(factors)}`,
      state,
      fixFailed: work?.status === "fixed" && state === "in_progress",
      returned: f.returned !== null,
      assignee,
      shared: assignee !== null && f.work?.details_shared_with === assignee.id,
      dueAt: dueOn,
      overdue: Boolean(dueOn && dueOn < today),
      ticket: f.work?.issue_url ? { key: f.work.issue_key ?? "Ticket", url: f.work.issue_url } : null,
    });
  }

  for (const f of view ? rankFindings(view.rows, targets.contexts, buildHostSignals(view.detailByHost)) : []) {
    if (proved.has(`${f.host} ${f.checkId}`)) continue;
    const assignee = f.assignee ?? null;
    items.push({
      key: `scan-${f.host} ${f.checkId}`,
      product: "scan",
      id: null,
      checkId: f.checkId,
      severity: f.severity,
      title: f.title,
      host: f.host,
      href: f.scanId ? `/dashboard/scans/${f.scanId}` : null,
      score: f.priority.score,
      reason: f.priority.reason,
      state: scanFixState({ status: f.status ?? "open", assigned: assignee !== null, stillDetected: f.stillDetected }),
      fixFailed: f.status === "awaiting_validation" && Boolean(f.stillDetected),
      assignee,
      dueAt: f.slaDueAt,
      overdue: f.slaState === "breached",
      ticket: ticketOf.get(`${f.host} ${f.checkId}`) ?? null,
      ticketScanId: f.seenScanId ?? f.scanId,
    });
  }

  for (const e of threats?.exposures ?? []) {
    const assignee = person.get(e.assignee ?? "") ?? null;
    items.push({
      key: `threat-${e.id}`,
      product: "threat",
      id: e.id,
      checkId: null,
      severity: e.threat.severity,
      title: e.threat.name,
      host: e.asset.label,
      href: `/dashboard/threats/${e.threat.slug}`,
      score: e.priority.score,
      reason: e.priority.reason,
      state: exposureFixState(e.status ?? "open", assignee !== null),
      assignee,
      dueAt: e.dueAt,
      overdue: e.overdue,
      ticket: ticketOf.get(`threat ${e.id}`) ?? null,
    });
  }

  for (const o of [...(software ?? []), ...(lookalikes ?? [])]) {
    const assignee = person.get(o.work?.assignee ?? "") ?? null;
    const factors = flawFactors({ severity: o.severity, cvssScore: null, knownExploited: o.knownExploited, ransomware: false, epss: null });
    const dueOn = o.work?.due_on ?? null;
    items.push({
      key: `${o.kind}-${o.subject}`,
      product: o.kind,
      id: o.subject,
      checkId: null,
      severity: o.severity,
      title: o.title,
      host: o.host,
      href: o.href,
      score: weighted(findingPenalty({ severity: o.severity, threatIntel: { knownExploited: o.knownExploited } }), factors),
      reason: [explainFactors(factors), o.note].filter(Boolean).join(". "),
      // Someone who has left the account isn't on it.
      state: o.state === "open" || o.state === "assigned" ? (assignee ? "assigned" : "open") : o.state,
      fixFailed: o.fixFailed,
      returned: o.returned,
      assignee,
      dueAt: dueOn,
      overdue: Boolean(dueOn && dueOn < today),
      ticket: o.work?.issue_url ? { key: o.work.issue_key ?? "Ticket", url: o.work.issue_url } : null,
    });
  }

  items.sort((a, b) => b.score - a.score || a.key.localeCompare(b.key));
  const order: WorkPart[] = ["scan", "threat", "test", "software", "lookalike", "people", "tickets"];
  return {
    items,
    people: people ?? [],
    complete: couldNotCheck.length === 0 && targets.complete && threats?.complete === true && view !== null && view.detailComplete && !view.truncated,
    couldNotCheck: order.filter((p) => couldNotCheck.includes(p)),
  };
}

// ---- Counting and filtering ----

export type WorkView = "todo" | "waiting";
export type WorkFilter = { view: WorkView; product?: WorkProduct; assignee?: string };

const isWaiting = (i: WorkItem) => i.state === "fixed_unchecked";

export function workCounts(items: readonly WorkItem[]): { total: number; waiting: number; todo: number } & Record<WorkProduct, number> {
  const count = (test: (i: WorkItem) => boolean) => items.filter(test).length;
  const waiting = count(isWaiting);
  const of = (product: WorkProduct) => count((i) => i.product === product);
  return { total: items.length, scan: of("scan"), threat: of("threat"), test: of("test"), software: of("software"), lookalike: of("lookalike"), waiting, todo: items.length - waiting };
}

/** `assignee` is "me", "unassigned" or a person's id. */
export function filterWork(items: readonly WorkItem[], f: WorkFilter, me: string): WorkItem[] {
  const who = f.assignee === "me" ? me : f.assignee;
  return items.filter((i) => isWaiting(i) === (f.view === "waiting") && (!f.product || i.product === f.product) && (!who || (who === "unassigned" ? i.assignee === null : i.assignee?.id === who)));
}
