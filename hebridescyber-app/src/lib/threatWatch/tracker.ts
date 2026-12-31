// The fix tracker's read side (docs/THREAT-WATCH.md §3.4–§3.6):
//   loadTracker()      everything the panel under one asset shows: where the
//                      fix stands, who may do what, the timeline, history,
//                      risk acceptance, checklist and latest recheck
//   loadThreatReport() one account's threats and fixes with their metrics,
//                      for the threat page, the evidence pack, the Lookout
//                      report, Cyber Essentials lines and the weekly email.
//                      One loader, so they can't disagree.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { loadTestResults, type TestResult } from "../engagementThreats";
import { MAX_NOTES, NOTE_COLUMNS, toNote, type NoteRow, type NoteView } from "./notes";
import { loadAssignees, type Assignee } from "../findingAssignments";
import { readSnapshot, type ThreatSeverity, type ThreatSnapshot } from "./catalogue";
import { buildChecklist, everExposed, type ChecklistItem, type ChecklistTick } from "./checklist";
import { ASSET_KIND_LABELS, type AssetKind, type Verdict } from "./reasons";
import { OUTCOME_LABELS, RECHECK_COLUMNS, recheckKind, type RecheckKind, type RecheckOutcome, type RecheckRow } from "./recheck";
import { MITIGATION_COLUMNS, type MitigationRow } from "./mitigations";
import { ACCEPTANCE_COLUMNS, canApproveRisk, noOtherApprover, type AcceptanceRow } from "./riskAcceptance";
import { checksForAsset } from "./safeChecks";
import { EPISODE_KINDS, exposureTimeline, threatMetrics, type ExposureTimeline, type ThreatDates, type ThreatMetrics, type TimelineEvent } from "./timeline";
import { SETTLED_STATUSES, STATUS_LABELS, transitionExposure, type ApprovalKind, type ExposureStatus } from "./transitions";
import type { NotAffectedJustification } from "./vexJustifications";

const DAY_MS = 24 * 60 * 60 * 1000;

export type TrackerEvent = { at: string; kind: string; from: string | null; to: string | null; actor: string | null; detail: Record<string, unknown> };

export type TrackerView = {
  id: string;
  /** Whose account it's on: `?account=` in a link for a teammate. */
  ownerId: string;
  status: ExposureStatus | null;
  statusLabel: string | null;
  /** The statuses this person may set now. Empty when they can't change it. */
  nextStatuses: Array<"open" | "in_progress" | "patched_unverified">;
  assignee: string | null;
  patchedAt: string | null;
  dueAt: string | null;
  overdue: boolean;
  timeline: ExposureTimeline & Pick<ThreatDates, "disclosedAt" | "kevDateAdded">;
  history: TrackerEvent[];
  risk: {
    /** False before migration 097. */
    available: boolean;
    pending: {
      /** A risk acceptance, or a "not affected" statement (phase 7b). */
      kind: ApprovalKind;
      requester: string | null;
      reason: string;
      requestedAt: string;
      until: string;
      mine: boolean;
      justification: NotAffectedJustification | null;
    } | null;
    accepted: { approver: string | null; requester: string | null; reason: string; until: string; selfApproved: boolean } | null;
    /** The approved "not affected" statement. Never a fix. */
    statement: { justification: NotAffectedJustification; detail: string; requester: string | null; approver: string | null; approvedAt: string | null; selfApproved: boolean } | null;
    canRequest: boolean;
    /** The owner or a team admin can ask for a statement; someone else approves it. */
    canRequestNotAffected: boolean;
    canDecide: boolean;
    /** The caller asked, and nobody else is on the account: they confirm by typing. */
    selfApproval: boolean;
  };
  /** Null until the asset has been Exposed, or when the threat has no after-patch steps. */
  checklist: ChecklistItem[] | null;
  recheck: {
    kind: RecheckKind;
    available: boolean;
    description: string | null;
    /** When the device agent is next due to report. */
    nextReportAt: string | null;
    latest: { id: string; state: "queued" | "running" | "done"; requestedAt: string; settledAt: string | null; outcome: RecheckOutcome | null; outcomeLabel: string | null; note: string | null } | null;
  };
  /** The ticket made for this exposure in the account's tracker, if any (phase 7b). */
  ticket: {
    /** False before migration 103. */
    available: boolean;
    link: { provider: string; issueKey: string; issueUrl: string; closedAt: string | null; resolvedSeenAt: string | null } | null;
    canCreate: boolean;
  };
  /** Compensating controls. They lower the priority; none of them is a fix. */
  mitigations: {
    /** False before migration 101. */
    available: boolean;
    active: Array<{ id: string; description: string; by: string | null; at: string }>;
    canEdit: boolean;
  };
  /** What people wrote while looking into it, oldest first. False before migration 198. */
  notes: { available: boolean; items: NoteView[] };
  /**
   * What a security test found about this threat on this asset. For the account
   * owner only, like the test itself: empty for anyone else. Null: couldn't be read.
   */
  tests: TestResult[] | null;
  people: Assignee[];
  canAct: boolean;
};

type LoadFailure = { ok: false; status: 404 | 500 | 503; error: string };
const fail = (error: { message: string; code?: string | null }): LoadFailure => ({ ok: false, status: isMissingSchemaError(error) ? 503 : 500, error: error.message });

const EVENT_COLUMNS = "id, exposure_id, at, kind, from_value, to_value, actor, detail";
type EventDbRow = { id: number; exposure_id: string; at: string; kind: string; from_value: string | null; to_value: string | null; actor: string | null; detail: Record<string, unknown> | null };

const TRACKER_COLUMNS = "id, owner, threat_id, asset_id, verdict, status, assignee, first_seen_at, first_alerted_at, patched_at, verified_at, due_at, accepted_until, last_changed_at, last_checked_at, check_error";
export type TrackerDbRow = {
  id: string;
  owner: string;
  threat_id: string;
  asset_id: string;
  verdict: Verdict;
  status: ExposureStatus | null;
  assignee: string | null;
  first_seen_at: string;
  first_alerted_at: string | null;
  patched_at: string | null;
  verified_at: string | null;
  due_at: string | null;
  accepted_until: string | null;
  last_changed_at: string;
  last_checked_at: string;
  check_error: { at?: string } | null;
};

/** The published snapshot and dates of some threats, by id. Retired threats keep theirs: their fixes are still evidence. */
async function loadThreatFacts(supabase: SupabaseClient, threatIds: string[]): Promise<{ ok: true; byId: Map<string, { slug: string; snapshot: ThreatSnapshot; dates: ThreatDates }> } | LoadFailure> {
  const byId = new Map<string, { slug: string; snapshot: ThreatSnapshot; dates: ThreatDates }>();
  if (threatIds.length === 0) return { ok: true, byId };
  const [threats, versions, cves] = await Promise.all([
    supabase.from("threats").select("id, slug, published_at, current_version").in("id", threatIds),
    supabase.from("threat_versions").select("threat_id, version, snapshot").in("threat_id", threatIds),
    supabase.from("threat_cves").select("threat_id, kev_date_added").in("threat_id", threatIds),
  ]);
  const error = threats.error ?? versions.error ?? cves.error;
  if (error) return fail(error);
  const snapshots = new Map(((versions.data ?? []) as Array<{ threat_id: string; version: number; snapshot: unknown }>).map((v) => [`${v.threat_id}:${v.version}`, v.snapshot]));
  for (const t of (threats.data ?? []) as Array<{ id: string; slug: string; published_at: string | null; current_version: number }>) {
    const snapshot = readSnapshot(snapshots.get(`${t.id}:${t.current_version}`));
    if (!snapshot) continue;
    const kev = ((cves.data ?? []) as Array<{ threat_id: string; kev_date_added: string | null }>).filter((c) => c.threat_id === t.id && c.kev_date_added).map((c) => c.kev_date_added as string).sort();
    byId.set(t.id, { slug: t.slug, snapshot, dates: { disclosedAt: snapshot.disclosedAt ?? null, kevDateAdded: kev[0] ?? null, publishedAt: t.published_at ?? snapshot.publishedAt } });
  }
  return { ok: true, byId };
}

export async function loadTracker(supabase: SupabaseClient, args: { exposureId: string; ownerId: string; callerId: string; role: string; canAct: boolean; now?: Date }): Promise<{ ok: true; tracker: TrackerView; steps: ThreatSnapshot["guidance"]["afterPatch"] } | LoadFailure> {
  const now = args.now ?? new Date();
  const { data, error } = await supabase.from("threat_exposures").select(TRACKER_COLUMNS).eq("id", args.exposureId).eq("owner", args.ownerId).maybeSingle();
  if (error) return fail(error);
  if (!data) return { ok: false, status: 404, error: "Exposure not found" };
  const row = data as TrackerDbRow;

  const [facts, events, asset, risks, ticks, rechecks, people, controls, tickets, notes] = await Promise.all([
    loadThreatFacts(supabase, [row.threat_id]),
    supabase.from("threat_exposure_events").select(EVENT_COLUMNS).eq("exposure_id", row.id).order("id", { ascending: false }).limit(200),
    supabase.from("threat_assets").select("id, kind, asset_key").eq("id", row.asset_id).maybeSingle(),
    supabase.from("threat_risk_acceptances").select(ACCEPTANCE_COLUMNS).eq("exposure_id", row.id).order("requested_at", { ascending: false }).limit(20),
    supabase.from("threat_checklist_progress").select("item_position, item_text, completed_by, completed_at").eq("exposure_id", row.id),
    supabase.from("threat_rechecks").select(RECHECK_COLUMNS).eq("asset_id", row.asset_id).order("requested_at", { ascending: false }).limit(1),
    loadAssignees(supabase, args.ownerId),
    supabase.from("threat_exposure_mitigations").select(MITIGATION_COLUMNS).eq("exposure_id", row.id).is("removed_at", null).order("recorded_at", { ascending: true }).limit(20),
    supabase.from("ticket_links").select("provider, issue_key, issue_url, closed_at, resolved_seen_at, first_seen_at").eq("exposure_id", row.id).order("first_seen_at", { ascending: false }).limit(1),
    supabase.from("threat_exposure_notes").select(NOTE_COLUMNS).eq("exposure_id", row.id).order("created_at", { ascending: false }).limit(MAX_NOTES),
  ]);
  if (!facts.ok) return facts;
  if (events.error) return fail(events.error);
  if (asset.error) return fail(asset.error);
  // Migration 097's tables: missing means those parts aren't offered yet.
  const trackerError = risks.error ?? ticks.error ?? rechecks.error;
  if (trackerError && !isMissingSchemaError(trackerError)) return fail(trackerError);
  const available = !trackerError;
  if (controls.error && !isMissingSchemaError(controls.error)) return fail(controls.error);
  if (tickets.error && !isMissingSchemaError(tickets.error)) return fail(tickets.error);
  if (notes.error && !isMissingSchemaError(notes.error)) return fail(notes.error);
  if (!people.ok) return { ok: false, status: 500, error: "could not read the team" };

  const threat = facts.byId.get(row.threat_id);
  const eventRows = (events.data ?? []) as EventDbRow[];
  const a = asset.data as { id: string; kind: AssetKind; asset_key: string } | null;
  const acceptances = available ? ((risks.data ?? []) as AcceptanceRow[]) : [];
  const pending = row.status === "risk_requested" ? (acceptances.find((r) => r.decision === null) ?? null) : null;
  const accepted = row.status === "risk_accepted" ? (acceptances.find((r) => (r.kind ?? "accept_risk") === "accept_risk" && r.decision === "approved" && !r.expired_at) ?? null) : null;
  const statement = row.status === "not_affected" ? (acceptances.find((r) => r.kind === "not_affected" && r.decision === "approved" && !r.expired_at) ?? null) : null;
  const ticketRow = ((tickets.data ?? []) as Array<{ provider: string; issue_key: string; issue_url: string; closed_at: string | null; resolved_seen_at: string | null }>)[0] ?? null;
  const soleUser = people.assignees.length === 1;
  const steps = threat?.snapshot.guidance.afterPatch ?? [];
  const last = available ? (((rechecks.data ?? []) as RecheckRow[])[0] ?? null) : null;
  const kind = recheckKind(a?.kind ?? "web_host");

  let running = false;
  if (last?.status === "queued") {
    const { data: job } = await supabase.from("scan_jobs").select("status").eq("id", last.scan_job_id).maybeSingle();
    running = (job as { status: string } | null)?.status === "running";
  }
  let nextReportAt: string | null = null;
  if (a?.kind === "device") {
    const { data: device } = await supabase.from("agent_devices").select("last_seen_at").eq("id", a.asset_key.replace(/^device:/, "")).maybeSingle();
    const seen = Date.parse((device as { last_seen_at: string | null } | null)?.last_seen_at ?? "");
    // The agent reports once a day.
    if (!Number.isNaN(seen)) nextReportAt = new Date(seen + DAY_MS).toISOString();
  }

  const open = row.status !== null && !SETTLED_STATUSES.has(row.status);
  // An engagement's findings are the owner's. Their team sees Threat Watch, not those.
  const ownTests = args.callerId === args.ownerId && a && threat ? await loadTestResults(supabase, { owner: args.ownerId, assetKey: a.asset_key, cves: threat.snapshot.cves, status: row.status }) : null;
  if (ownTests && !ownTests.ok) console.error("[threat-watch] test results couldn't be read:", ownTests.error.message);
  const nextStatuses = args.canAct ? (["open", "in_progress", "patched_unverified"] as const).filter((to) => to !== row.status && transitionExposure(row.status, { type: "set_status", to, actor: args.callerId }).ok) : [];
  return {
    ok: true,
    steps,
    tracker: {
      id: row.id,
      ownerId: row.owner,
      status: row.status,
      statusLabel: row.status ? STATUS_LABELS[row.status] : null,
      nextStatuses: [...nextStatuses],
      assignee: row.assignee,
      patchedAt: row.patched_at,
      dueAt: open ? row.due_at : null,
      overdue: open && row.due_at !== null && Date.parse(row.due_at) < now.getTime(),
      timeline: { ...exposureTimeline(row, eventRows, now), disclosedAt: threat?.dates.disclosedAt ?? null, kevDateAdded: threat?.dates.kevDateAdded ?? null },
      history: eventRows.map((e) => ({ at: e.at, kind: e.kind, from: e.from_value, to: e.to_value, actor: e.actor, detail: e.detail ?? {} })),
      risk: {
        available,
        pending: pending && {
          kind: pending.kind ?? "accept_risk",
          requester: pending.requester,
          reason: pending.reason,
          requestedAt: pending.requested_at,
          until: pending.requested_until,
          mine: pending.requester === args.callerId,
          justification: pending.vex_justification ?? null,
        },
        accepted: accepted && { approver: accepted.approver, requester: accepted.requester, reason: accepted.reason, until: accepted.expires_at ?? accepted.requested_until, selfApproved: accepted.self_approved },
        statement:
          statement && statement.vex_justification
            ? { justification: statement.vex_justification, detail: statement.vex_detail ?? statement.reason, requester: statement.requester, approver: statement.approver, approvedAt: statement.decided_at, selfApproved: statement.self_approved === true }
            : null,
        canRequest: available && args.canAct && transitionExposure(row.status, { type: "request_risk", actor: args.callerId }).ok,
        canRequestNotAffected: available && canApproveRisk(args.role) && transitionExposure(row.status, { type: "request_risk", actor: args.callerId, kind: "not_affected" }).ok,
        // Whoever asked for a statement approves it only when nobody else on the account could.
        canDecide: available && row.status === "risk_requested" && canApproveRisk(args.role) && !(pending?.kind === "not_affected" && pending.requester === args.callerId && !noOtherApprover(people.assignees, args.callerId)),
        selfApproval: soleUser && pending?.requester === args.callerId && (pending?.kind ?? "accept_risk") === "accept_risk",
      },
      checklist: available && steps.length > 0 && everExposed(row.verdict, eventRows) ? buildChecklist(steps, (ticks.data ?? []) as ChecklistTick[]) : null,
      recheck: {
        kind,
        available: available && open && args.canAct,
        description: a ? (checksForAsset(a.kind)[0]?.description ?? null) : null,
        nextReportAt,
        latest: last && { id: last.id, state: last.status === "settled" ? "done" : running ? "running" : "queued", requestedAt: last.requested_at, settledAt: last.settled_at, outcome: last.outcome, outcomeLabel: last.outcome && OUTCOME_LABELS[last.outcome], note: last.note },
      },
      ticket: {
        available: !tickets.error,
        link: ticketRow && { provider: ticketRow.provider, issueKey: ticketRow.issue_key, issueUrl: ticketRow.issue_url, closedAt: ticketRow.closed_at, resolvedSeenAt: ticketRow.resolved_seen_at },
        canCreate: !tickets.error && open && args.canAct,
      },
      mitigations: {
        available: !controls.error,
        active: ((controls.data ?? []) as MitigationRow[]).map((m) => ({ id: m.id, description: m.description, by: m.recorded_by, at: m.recorded_at })),
        canEdit: !controls.error && open && args.canAct,
      },
      notes: { available: !notes.error, items: ((notes.data ?? []) as NoteRow[]).map((n) => toNote(n, args.callerId)).reverse() },
      tests: ownTests === null ? [] : ownTests.ok ? ownTests.data : null,
      people: people.assignees,
      canAct: args.canAct,
    },
  };
}

// ---- The account's threats, for reports -----------------------------------------------------

export type ReportAsset = {
  exposureId: string;
  label: string;
  kindLabel: string;
  verdict: Verdict;
  status: ExposureStatus;
  statusLabel: string;
  timeline: ExposureTimeline;
  dueAt: string | null;
  acceptedUntil: string | null;
  /** When checks started failing, while we show the last result we could confirm. */
  checkFailingSince: string | null;
  lastCheckedAt: string;
};

export type ThreatReportItem = {
  threatId: string;
  slug: string;
  name: string;
  severity: ThreatSeverity;
  cves: string[];
  dates: ThreatDates;
  metrics: ThreatMetrics;
  assets: ReportAsset[];
};

export type ThreatReport = { ok: true; threats: ThreatReportItem[] } | { ok: false; error: string };

const MAX_REPORT_ROWS = 5000;
/** PostgREST answers at most 1,000 rows a request. */
const PAGE = 1000;
const SEVERITY_RANK: Record<ThreatSeverity, number> = { critical: 0, high: 1, medium: 2 };
const TIMELINE_KINDS = [...EPISODE_KINDS, "verified"];

/**
 * Every threat that has ever affected this account, with each affected asset.
 * `period` narrows it to exposures open at some point in it. `threatId` to one
 * threat. Before migration 092 there are none. A read that failed is an error
 * the caller must show as such, never as "no threats".
 */
export async function loadThreatReport(supabase: SupabaseClient, ownerId: string, opts: ThreatReportOptions = {}): Promise<ThreatReport> {
  const report = await loadThreatReports(supabase, [ownerId], opts);
  return report.ok ? { ok: true, threats: report.byOwner.get(ownerId) ?? [] } : report;
}

export type ThreatReportOptions = { now?: Date; threatId?: string; period?: { start: string; end: string } };

/**
 * loadThreatReport() for several accounts at once, read together. `truncated`
 * says the accounts had more exposures than one report reads, so their numbers
 * are incomplete. The caller has already checked who may see each account.
 */
export async function loadThreatReports(
  supabase: SupabaseClient,
  ownerIds: readonly string[],
  opts: ThreatReportOptions = {}
): Promise<{ ok: true; byOwner: Map<string, ThreatReportItem[]>; truncated: boolean } | { ok: false; error: string }> {
  const now = opts.now ?? new Date();
  const byOwner = new Map<string, ThreatReportItem[]>();
  if (ownerIds.length === 0) return { ok: true, byOwner, truncated: false };
  const rows: TrackerDbRow[] = [];
  let truncated = false;
  for (let from = 0; ; from += PAGE) {
    let query = supabase.from("threat_exposures").select(TRACKER_COLUMNS).in("owner", [...ownerIds]).in("status", Object.keys(STATUS_LABELS));
    if (opts.threatId) query = query.eq("threat_id", opts.threatId);
    const { data, error } = await query.order("first_seen_at", { ascending: true }).order("id", { ascending: true }).range(from, from + PAGE - 1);
    if (error) return isMissingSchemaError(error) ? { ok: true, byOwner, truncated: false } : { ok: false, error: error.message };
    const page = (data ?? []) as TrackerDbRow[];
    rows.push(...page);
    if (page.length < PAGE) break;
    if (rows.length >= MAX_REPORT_ROWS) {
      truncated = true;
      break;
    }
  }
  if (rows.length === 0) return { ok: true, byOwner, truncated };

  const facts = await loadThreatFacts(supabase, [...new Set(rows.map((r) => r.threat_id))]);
  if (!facts.ok) return { ok: false, error: facts.error };
  const assets = new Map<string, { kind: AssetKind; label: string }>();
  const events = new Map<string, TimelineEvent[]>();
  for (let i = 0; i < rows.length; i += 200) {
    const batch = rows.slice(i, i + 200);
    const ids = batch.map((r) => r.id);
    const eventPage = (from: number) =>
      supabase.from("threat_exposure_events").select("exposure_id, at, kind, from_value, to_value").in("exposure_id", ids).in("kind", TIMELINE_KINDS).order("id", { ascending: false }).range(from, from + PAGE - 1);
    const [a, first] = await Promise.all([supabase.from("threat_assets").select("id, kind, label").in("id", [...new Set(batch.map((r) => r.asset_id))]), eventPage(0)]);
    if (a.error ?? first.error) return { ok: false, error: (a.error ?? first.error)!.message };
    for (const x of (a.data ?? []) as Array<{ id: string; kind: AssetKind; label: string }>) assets.set(x.id, x);
    let from = 0;
    for (let page: Awaited<ReturnType<typeof eventPage>> = first; ; page = await eventPage(from)) {
      if (page.error) return { ok: false, error: page.error.message };
      const found = (page.data ?? []) as Array<TimelineEvent & { exposure_id: string }>;
      for (const x of found) events.set(x.exposure_id, [...(events.get(x.exposure_id) ?? []), x]);
      if (found.length < PAGE) break;
      from += PAGE;
    }
  }

  const start = opts.period ? Date.parse(`${opts.period.start}T00:00:00Z`) : null;
  const end = opts.period ? Date.parse(`${opts.period.end}T23:59:59Z`) : null;
  const grouped = new Map<string, Map<string, ReportAsset[]>>();
  for (const r of rows) {
    if (!facts.byId.has(r.threat_id) || !r.status) continue;
    const timeline = exposureTimeline(r, events.get(r.id) ?? [], now);
    const closed = SETTLED_STATUSES.has(r.status);
    if (end !== null && Date.parse(timeline.openedAt) > end) continue;
    if (start !== null && closed && Date.parse(timeline.verifiedAt ?? r.last_changed_at) < start) continue;
    const asset = assets.get(r.asset_id);
    const item: ReportAsset = {
      exposureId: r.id,
      label: asset?.label ?? "Unknown asset",
      kindLabel: ASSET_KIND_LABELS[asset?.kind ?? "web_host"],
      verdict: r.verdict,
      status: r.status,
      statusLabel: STATUS_LABELS[r.status],
      timeline,
      dueAt: closed ? null : r.due_at,
      acceptedUntil: r.status === "risk_accepted" ? r.accepted_until : null,
      checkFailingSince: closed ? null : (r.check_error?.at ?? (r.verdict === "error" ? r.last_changed_at : null)),
      lastCheckedAt: r.last_checked_at,
    };
    const mine = grouped.get(r.owner) ?? new Map<string, ReportAsset[]>();
    mine.set(r.threat_id, [...(mine.get(r.threat_id) ?? []), item]);
    grouped.set(r.owner, mine);
  }
  for (const [owner, byThreat] of grouped) byOwner.set(owner, toReportItems(byThreat, facts.byId));
  return { ok: true, byOwner, truncated };
}

/** One account's threats, what still needs fixing first. */
function toReportItems(byThreat: ReadonlyMap<string, ReportAsset[]>, factsById: ReadonlyMap<string, { slug: string; snapshot: ThreatSnapshot; dates: ThreatDates }>): ThreatReportItem[] {
  const threats = [...byThreat].map(([threatId, list]): ThreatReportItem => {
    const f = factsById.get(threatId)!;
    return {
      threatId,
      slug: f.slug,
      name: f.snapshot.name,
      severity: f.snapshot.severity,
      cves: f.snapshot.cves,
      dates: f.dates,
      metrics: threatMetrics(f.dates, list.map((x) => x.timeline)),
      assets: list,
    };
  });
  // What still needs fixing first, then the worst, then the name.
  const unfixed = (t: ThreatReportItem) => Number(t.metrics.open + t.metrics.accepted + t.metrics.patchedUnconfirmed > 0);
  threats.sort((x, y) => unfixed(y) - unfixed(x) || SEVERITY_RANK[x.severity] - SEVERITY_RANK[y.severity] || x.name.localeCompare(y.name));
  return threats;
}
