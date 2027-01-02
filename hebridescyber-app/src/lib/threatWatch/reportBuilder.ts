// Threat Watch reports (docs/THREAT-WATCH.md §3.8, E-80 phase 7b): a saved
// view's rows, with a choice of sections, as PDF, CSV or JSON. Run now from
// GET /api/threats/report, or on a schedule by send-scheduled-reports.ts
// (threatReportSchedule.ts). One account at a time: a report never mixes
// clients.
//
// The rules every section keeps:
//   - only the view's rows, read as the person the report is for, so a
//     report never shows what its reader couldn't open;
//   - "fixed" is only ever said of a fix a check confirmed; an accepted risk,
//     a "not affected" statement and a mitigation each say what they are;
//   - a part that couldn't be read says "Couldn't check", never zero or none.
//
// The PDF goes through renderHtmlPdf (htmlPdf.ts): no browser, so it renders
// in the site's API routes and in the scheduled job alike.
import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import { csvCell } from "../csv";
import { escapeHtml } from "../email";
import { loadAssignees } from "../findingAssignments";
import { loadCoverage, type Coverage } from "./coverage";
import { countExposures, loadExposureList, type ListedExposure } from "./exposureList";
import type { ExposureFilterSet, ExposureSort } from "./filters";
import { describeFilters } from "./filters";
import { MITIGATION_COLUMNS, type MitigationRow } from "./mitigations";
import { ACCEPTANCE_COLUMNS, type AcceptanceRow } from "./riskAcceptance";
import { loadThreatFacts, METHOD, METHOD_SHORT, METHOD_TITLE, type ThreatFacts } from "./reportFacts";
import { gatherSoftwareSection, softwareSectionHtml, type SoftwareSection } from "./softwareSection";
import { fixTimeText, loadTrendEvents, monthlyTrends, type TrendMonth } from "./trends";
import { getView } from "./views";
import { JUSTIFICATION_LABELS, isJustification } from "./vexJustifications";

import { DEFAULT_SECTIONS, REPORT_FORMATS, REPORT_SECTIONS, SECTION_LABELS, type ReportFormat, type ReportSection } from "./reportSections";
export { DEFAULT_SECTIONS, REPORT_FORMATS, REPORT_SECTIONS, SECTION_LABELS, type ReportFormat, type ReportSection };
/** The most rows a report reads. More are counted, and the report says so. */
export const REPORT_ROW_MAX = 1000;
/** The most rows a list in the PDF prints; the CSV has them all. */
const PDF_LIST_MAX = 150;
const BOARD_TOP = 5;

export const sectionsSchema = z
  .array(z.enum(REPORT_SECTIONS))
  .min(1, "choose at least one section")
  .max(REPORT_SECTIONS.length)
  .transform((v) => REPORT_SECTIONS.filter((s) => v.includes(s)));

/** "headline,trends" from a query string. */
export function parseSections(raw: unknown): ReportSection[] | null {
  if (raw === undefined || raw === "") return DEFAULT_SECTIONS;
  if (typeof raw !== "string") return null;
  const r = sectionsSchema.safeParse(raw.split(",").map((s) => s.trim()).filter(Boolean));
  return r.success ? r.data : null;
}

export type ApprovalLine = {
  exposureId: string;
  threat: string;
  asset: string;
  kind: "accept_risk" | "not_affected";
  /** The reason, or the statement's explanation. */
  reason: string;
  justification: string | null;
  requester: string;
  approver: string;
  decidedAt: string | null;
  until: string | null;
  selfApproved: boolean;
};
export type MitigationLine = { exposureId: string; threat: string; asset: string; description: string; by: string; at: string };

export type ThreatReportData = {
  generatedAt: string;
  view: { id: string; name: string; filters: string[] } | null;
  sections: ReportSection[];
  rows: ListedExposure[];
  /** How many match in all. Null when it couldn't be counted. */
  total: number | null;
  truncated: boolean;
  people: Record<string, string>;
  /** Each threat's CVEs and sources, by slug. Null: couldn't be read. */
  facts: Record<string, ThreatFacts> | null;
  /** Null: couldn't check. Undefined: not asked for. */
  approvals?: ApprovalLine[] | null;
  mitigations?: MitigationLine[] | null;
  coverage?: Coverage | null;
  trends?: TrendMonth[] | null;
  software?: SoftwareSection | null;
};

export type ReportFailure = { ok: false; status: 404 | 409 | 500 | 503; error: string; code?: string };

const chunk = <T>(items: readonly T[], size: number): T[][] => Array.from({ length: Math.ceil(items.length / size) }, (_, i) => items.slice(i * size, i * size + size));

/**
 * Everything a report prints. `viewerId` is the person it is for: "me" in a
 * view's filters is them, and a view must be theirs or shared. A null view
 * is every exposure on the account (run now only: a schedule always has one).
 */
export async function gatherThreatReport(
  supabase: SupabaseClient,
  args: { ownerId: string; viewerId: string; role: string; viewId: string | null; sections: ReportSection[]; now?: Date; rowMax?: number }
): Promise<{ ok: true; data: ThreatReportData } | ReportFailure> {
  const now = args.now ?? new Date();
  const sections = new Set(args.sections);
  let filters: ExposureFilterSet = {};
  let sort: ExposureSort = "priority";
  let view: ThreatReportData["view"] = null;
  if (args.viewId) {
    const v = await getView(supabase, { ownerId: args.ownerId, callerId: args.viewerId, role: args.role }, args.viewId);
    if (!v.ok) {
      if (v.status === 404) return { ok: false, status: 404, error: "That saved view no longer exists, or isn't shared with you. Choose another.", code: "view_missing" };
      return { ok: false, status: v.status === 503 ? 503 : 500, error: v.error };
    }
    if (v.view.broken) return { ok: false, status: 409, error: `That saved view can't be used: ${v.view.broken}`, code: "view_broken" };
    filters = v.view.filters;
    sort = v.view.sort;
    view = { id: v.view.id, name: v.view.name, filters: [] };
  }

  const scope = { ownerId: args.ownerId, viewerId: args.viewerId, now };
  const rows: ListedExposure[] = [];
  const max = args.rowMax ?? REPORT_ROW_MAX;
  let cursor: string | null = null;
  let more = false;
  do {
    const page = await loadExposureList(supabase, scope, { filters, sort, cursor, limit: 100 });
    if (!page.ok) return { ok: false, status: page.status === 503 ? 503 : 500, error: page.error };
    rows.push(...page.exposures);
    cursor = page.nextCursor;
    more = cursor !== null;
  } while (more && rows.length < max);
  const truncated = more || rows.length > max;
  if (rows.length > max) rows.length = max;
  // The full count, even when the rows stop: null when it couldn't be counted, never a guess.
  const total = truncated ? await countExposures(supabase, scope, filters) : rows.length;

  const team = await loadAssignees(supabase, args.ownerId);
  const people: Record<string, string> = {};
  if (team.ok) for (const p of team.assignees) if (p.email) people[p.id] = p.email;
  const ids = rows.map((r) => r.id);
  if (view) {
    // Names for the view's filters, from what the report read: an id it can't name reads as "unknown".
    const tags = await supabase.from("account_tags").select("id, name").eq("owner", args.ownerId);
    view.filters = describeFilters(filters, {
      threats: new Map(rows.map((r) => [r.threat.slug, r.threat.name])),
      tags: new Map(((tags.data ?? []) as Array<{ id: string; name: string }>).map((t) => [t.id, t.name])),
      people: new Map([...Object.entries(people), [args.viewerId, "me"]]),
      assets: new Map(rows.map((r) => [r.assetId, r.asset.label])),
    }).map((f) => f.text);
  }
  const byId = new Map(rows.map((r) => [r.id, r]));

  const facts = await loadThreatFacts(supabase, rows.map((r) => r.threat.slug));
  const data: ThreatReportData = { generatedAt: now.toISOString(), view, sections: args.sections, rows, total, truncated, people, facts };
  const name = (id: string | null) => (id ? (people[id] ?? "someone no longer on the account") : "Hebrides Cyber");
  if (sections.has("approvals")) {
    const wanted = rows.filter((r) => r.status === "risk_accepted" || r.status === "not_affected").map((r) => r.id);
    data.approvals = await readApprovals(supabase, args.ownerId, wanted, (a) => {
      const r = byId.get(a.exposure_id)!;
      return {
        exposureId: a.exposure_id,
        threat: r.threat.name,
        asset: r.asset.label,
        kind: a.kind ?? "accept_risk",
        reason: a.vex_detail ?? a.reason,
        justification: isJustification(a.vex_justification) ? JUSTIFICATION_LABELS[a.vex_justification] : null,
        requester: name(a.requester),
        approver: name(a.approver),
        decidedAt: a.decided_at,
        until: (a.kind ?? "accept_risk") === "accept_risk" ? (a.expires_at ?? a.requested_until) : null,
        selfApproved: a.self_approved,
      };
    });
  }
  if (sections.has("mitigations")) {
    const wanted = rows.filter((r) => r.mitigated).map((r) => r.id);
    data.mitigations = await readMitigations(supabase, args.ownerId, wanted, (m, exposureId) => {
      const r = byId.get(exposureId)!;
      return { exposureId, threat: r.threat.name, asset: r.asset.label, description: m.description, by: name(m.recorded_by), at: m.recorded_at };
    });
  }
  if (sections.has("coverage")) data.coverage = await loadCoverage(supabase, args.ownerId, now).catch(() => null);
  if (sections.has("software")) data.software = await gatherSoftwareSection(supabase, args.ownerId, args.role, now);
  if (sections.has("trends") || sections.has("board_summary")) {
    // A capped list can't give a view's whole history: then there are no trends rather than wrong ones.
    const events = truncated && view ? null : await loadTrendEvents(supabase, args.ownerId, view ? ids : null);
    data.trends = events ? monthlyTrends(events, now) : null;
  }
  return { ok: true, data };
}

async function readApprovals(supabase: SupabaseClient, ownerId: string, exposureIds: string[], to: (a: AcceptanceRow & { exposure_id: string }) => ApprovalLine): Promise<ApprovalLine[] | null> {
  const out: ApprovalLine[] = [];
  for (const ids of chunk(exposureIds, 200)) {
    const { data, error } = await supabase.from("threat_risk_acceptances").select(ACCEPTANCE_COLUMNS).eq("owner", ownerId).in("exposure_id", ids).eq("decision", "approved").is("expired_at", null);
    if (error) return null;
    for (const a of (data ?? []) as Array<AcceptanceRow & { exposure_id: string }>) out.push(to(a));
  }
  return out.sort((a, b) => a.threat.localeCompare(b.threat) || a.asset.localeCompare(b.asset));
}

async function readMitigations(supabase: SupabaseClient, ownerId: string, exposureIds: string[], to: (m: MitigationRow, exposureId: string) => MitigationLine): Promise<MitigationLine[] | null> {
  const out: MitigationLine[] = [];
  for (const ids of chunk(exposureIds, 200)) {
    const { data, error } = await supabase.from("threat_exposure_mitigations").select(`${MITIGATION_COLUMNS}, exposure_id`).eq("owner", ownerId).in("exposure_id", ids).is("removed_at", null);
    if (error) return null;
    for (const m of (data ?? []) as Array<MitigationRow & { exposure_id: string }>) out.push(to(m, m.exposure_id));
  }
  return out.sort((a, b) => a.threat.localeCompare(b.threat) || a.asset.localeCompare(b.asset) || a.at.localeCompare(b.at));
}

// ---- Figures ------------------------------------------------------------------------------------

export type Headline = {
  total: number | null;
  listed: number;
  exposed: number;
  /** Exposed with work still to do: not fixed, accepted, gone or not affected. */
  openExposed: number;
  possibly: number;
  couldntCheck: number;
  overdue: number;
  open: number;
  awaitingValidation: number;
  acceptedRisk: number;
  notAffected: number;
  mitigated: number;
  resolved: number;
};

/** Counted from the rows the report read. Pure. */
export function headline(data: Pick<ThreatReportData, "rows" | "total">): Headline {
  const h: Headline = { total: data.total, listed: data.rows.length, exposed: 0, openExposed: 0, possibly: 0, couldntCheck: 0, overdue: 0, open: 0, awaitingValidation: 0, acceptedRisk: 0, notAffected: 0, mitigated: 0, resolved: 0 };
  for (const r of data.rows) {
    if (r.verdict === "exposed") h.exposed++;
    if (r.verdict === "possibly_exposed") h.possibly++;
    if (r.verdict === "error") h.couldntCheck++;
    if (r.overdue) h.overdue++;
    if (r.mitigated) h.mitigated++;
    if (r.verdict === "exposed" && (r.workStatus === "open" || r.workStatus === "in_progress" || r.workStatus === "mitigated" || r.workStatus === "awaiting_validation")) h.openExposed++;
    switch (r.workStatus) {
      case "open":
      case "in_progress":
      case "mitigated":
        h.open++;
        break;
      case "awaiting_validation":
        h.awaitingValidation++;
        break;
      case "accepted_risk":
        h.acceptedRisk++;
        break;
      case "not_applicable":
        h.notAffected++;
        break;
      case "resolved":
        h.resolved++;
        break;
    }
  }
  return h;
}

type Group = { label: string; detail: string; total: number; exposed: number; overdue: number; topPriority: number };
export function byThreat(rows: readonly ListedExposure[]): Array<Group & { slug: string }> {
  const m = new Map<string, Group & { slug: string }>();
  for (const r of rows) {
    const g = m.get(r.threat.slug) ?? { slug: r.threat.slug, label: r.threat.name, detail: `${r.threat.severity}${r.threat.kev ? ", exploited (KEV)" : ""}`, total: 0, exposed: 0, overdue: 0, topPriority: 0 };
    g.total++;
    if (r.verdict === "exposed") g.exposed++;
    if (r.overdue) g.overdue++;
    g.topPriority = Math.max(g.topPriority, r.priority.score);
    m.set(r.threat.slug, g);
  }
  return [...m.values()].sort((a, b) => b.topPriority - a.topPriority || a.label.localeCompare(b.label));
}
export function byAsset(rows: readonly ListedExposure[]): Group[] {
  const m = new Map<string, Group>();
  for (const r of rows) {
    const g = m.get(r.assetId) ?? { label: r.asset.label, detail: r.asset.kindLabel, total: 0, exposed: 0, overdue: 0, topPriority: 0 };
    g.total++;
    if (r.verdict === "exposed") g.exposed++;
    if (r.overdue) g.overdue++;
    g.topPriority = Math.max(g.topPriority, r.priority.score);
    m.set(r.assetId, g);
  }
  return [...m.values()].sort((a, b) => b.topPriority - a.topPriority || a.label.localeCompare(b.label));
}

/** The last whole month with a fix, for the board: never this month's partial figure alone. */
function lastFullMonth(trends: TrendMonth[] | null | undefined): TrendMonth | null {
  if (!trends) return null;
  return [...trends].reverse().find((t) => !t.partial) ?? null;
}

// ---- CSV and JSON -------------------------------------------------------------------------------

export const CSV_COLUMNS = ["Threat", "Severity", "Exploited (KEV)", "Asset", "Asset type", "Verdict", "Status", "Priority", "Due", "Overdue", "Assigned to", "Mitigated", "First seen", "Last checked", "CVEs", "Confidence", "Why", "Likelihood (EPSS)", "Priority reason", "Sources"] as const;
const UNREAD = "Couldn't check";

export function threatReportCsv(data: ThreatReportData): string {
  const day = (iso: string | null) => (iso ? iso.slice(0, 10) : "");
  const lines = [CSV_COLUMNS.join(",")];
  for (const r of data.rows) {
    lines.push(
      [
        r.threat.name,
        r.threat.severity,
        r.threat.kev ? "yes" : "no",
        r.asset.label,
        r.asset.kindLabel,
        r.verdictLabel,
        r.statusLabel ?? "",
        String(r.priority.score),
        day(r.dueAt),
        r.overdue ? "yes" : "no",
        r.assignee ? (data.people[r.assignee] ?? "someone no longer on the account") : "",
        r.mitigated ? "yes" : "no",
        day(r.firstSeenAt),
        day(r.lastCheckedAt),
        data.facts ? (data.facts[r.threat.slug]?.cves ?? []).join(" ; ") : UNREAD,
        r.confidenceLabel,
        r.reasonText,
        r.threat.epss === null ? "" : String(r.threat.epss),
        r.priority.reason,
        data.facts ? (data.facts[r.threat.slug]?.sources ?? []).map((x) => x.url).join(" ; ") : UNREAD,
      ]
        .map((v) => csvCell(v))
        .join(",")
    );
  }
  if (data.truncated) lines.push(csvCell(`Only the first ${data.rows.length} of ${data.total ?? "more"} rows. Narrow the view to see the rest.`));
  return `${lines.join("\r\n")}\r\n`;
}

/** The JSON form: the sections asked for, each null where it couldn't be read. */
export function threatReportJson(data: ThreatReportData) {
  const s = new Set(data.sections);
  const row = (r: ListedExposure) => jsonRow(r, data.facts);
  const h = headline(data);
  return {
    generated_at: data.generatedAt,
    view: data.view && { id: data.view.id, name: data.view.name, filters: data.view.filters },
    total: data.total,
    listed: data.rows.length,
    truncated: data.truncated,
    ...(s.has("headline") || s.has("board_summary") ? { headline: h } : {}),
    ...(s.has("by_threat") ? { by_threat: byThreat(data.rows) } : {}),
    ...(s.has("by_asset") ? { by_asset: byAsset(data.rows) } : {}),
    ...(s.has("overdue") ? { overdue: data.rows.filter((r) => r.overdue).map(row) } : {}),
    ...(s.has("approvals") ? { approvals: data.approvals ?? null } : {}),
    ...(s.has("mitigations") ? { mitigations: data.mitigations ?? null } : {}),
    ...(s.has("coverage") ? { coverage: data.coverage ?? null } : {}),
    ...(s.has("trends") || s.has("board_summary") ? { trends: data.trends ?? null } : {}),
    ...(s.has("software") ? { software: data.software ?? null } : {}),
    exposures: data.rows.map(row),
    // By slug, once each. Null: couldn't be read.
    sources: data.facts && Object.fromEntries(Object.entries(data.facts).map(([slug, f]) => [slug, f.sources.map((x) => ({ title: x.title, url: x.url, retrieved_at: x.retrievedAt }))])),
    limitations: METHOD,
  };
}
const jsonRow = (r: ListedExposure, facts: ThreatReportData["facts"]) => ({
  id: r.id,
  threat: { slug: r.threat.slug, name: r.threat.name, severity: r.threat.severity, kev: r.threat.kev, epss: r.threat.epss, cves: facts && (facts[r.threat.slug]?.cves ?? []) },
  asset: { kind: r.asset.kind, label: r.asset.label },
  verdict: r.verdict,
  confidence: r.confidence,
  reason: r.reasonText,
  status: r.status,
  status_label: r.statusLabel,
  work_status: r.workStatus,
  priority: r.priority.score,
  priority_reason: r.priority.reason,
  due_at: r.dueAt,
  overdue: r.overdue,
  mitigated: r.mitigated,
  first_seen_at: r.firstSeenAt,
  last_checked_at: r.lastCheckedAt,
});

// ---- HTML for the PDF ---------------------------------------------------------------------------

export const COULDNT_CHECK = "Couldn't check: we couldn't read this part of your record when the report was made. That doesn't mean there is nothing here.";
const e = escapeHtml;
const day = (iso: string | null) => (iso ? iso.slice(0, 10) : "-");
const num = (n: number | null) => (n === null ? "Couldn't count" : String(n));

const STYLE = `
@page { margin: 18mm 16mm }
body { font-family: Helvetica, Arial, sans-serif; color: #111827; font-size: 11px; line-height: 1.4 }
h1 { font-size: 20px; margin: 0 0 4px 0 }
h3 { font-size: 12px; margin: 12px 0 4px 0 }
h2 { font-size: 14px; margin: 18px 0 6px 0; border-bottom: 1px solid #d1d5db; padding-bottom: 3px }
.muted { color: #6b7280; font-size: 10px }
.note { background: #fef3c7; padding: 6px 8px; margin: 6px 0 }
table { width: 100%; border-collapse: collapse; margin: 4px 0 }
th { text-align: left; background: #f3f4f6; padding: 4px 6px; font-size: 10px }
td { padding: 4px 6px; border-bottom: 1px solid #e5e7eb; font-size: 10px }
.figures { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 8px 0 }
.figure { border: 1px solid #d1d5db; padding: 6px 8px }
.figure b { display: block; font-size: 18px }
`;

function table(headers: string[], rows: string[][], more = 0): string {
  if (rows.length === 0) return `<p class="muted">None.</p>`;
  return `<table><thead><tr>${headers.map((h) => `<th>${e(h)}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${e(c)}</td>`).join("")}</tr>`).join("")}</tbody></table>${more > 0 ? `<p class="muted">And ${more} more, in the CSV.</p>` : ""}`;
}
const figure = (label: string, value: string) => `<div class="figure"><b>${e(value)}</b>${e(label)}</div>`;
const capped = <T>(items: readonly T[]) => ({ items: items.slice(0, PDF_LIST_MAX), more: Math.max(0, items.length - PDF_LIST_MAX) });
const rowCells = (r: ListedExposure, people: Record<string, string>) => [
  r.threat.name,
  r.asset.label,
  r.verdictLabel,
  r.statusLabel ?? "-",
  day(r.dueAt),
  r.assignee ? (people[r.assignee] ?? "someone no longer on the account") : "nobody yet",
];

/** A few, then how many more: a threat can have dozens. */
function cvesText(facts: ThreatReportData["facts"], slug: string): string {
  if (!facts) return UNREAD;
  const cves = facts[slug]?.cves ?? [];
  return cves.length === 0 ? "-" : cves.length > 4 ? `${cves.slice(0, 4).join(", ")} and ${cves.length - 4} more` : cves.join(", ");
}

/** Where each threat's facts came from. Only for the threats in this report. */
function sourcesHtml(data: ThreatReportData): string {
  const title = `<h2>Sources</h2>`;
  if (!data.facts) return `${title}<p class="note">${e(COULDNT_CHECK)}</p>`;
  const g = capped(byThreat(data.rows).flatMap((t) => (data.facts![t.slug]?.sources ?? []).map((x) => [t.label, x.title, x.url, day(x.retrievedAt)])));
  return g.items.length === 0 ? "" : `${title}${table(["Threat", "Source", "Address", "Read on"], g.items, g.more)}`;
}

function boardSummary(data: ThreatReportData): string {
  const h = headline(data);
  const month = lastFullMonth(data.trends);
  const top = data.rows.filter((r) => r.priority.score > 0).slice(0, BOARD_TOP);
  const trendLine =
    data.trends === null || data.trends === undefined
      ? "Trends: couldn't check."
      : month && month.fixed > 0
        ? `In ${month.month}, ${month.percentInTime}% of confirmed fixes were within their deadline (${month.fixedInTime} of ${month.fixed}), typically ${fixTimeText(month.medianTimeToFixMs)} from finding to confirmed fix.`
        : `No fixes were confirmed in ${month?.month ?? "the last month"}.`;
  return [
    `<h2>Board summary</h2>`,
    `<div class="figures">`,
    figure("open and exposed", String(h.openExposed)),
    figure("past their deadline", String(h.overdue)),
    figure("risks accepted, not fixed", String(h.acceptedRisk)),
    figure("couldn't check", String(h.couldntCheck)),
    `</div>`,
    `<p>${e(trendLine)}</p>`,
    `<p><b>Most urgent</b></p>`,
    table(["Threat", "Asset", "Verdict", "Status", "Due", "With"], top.map((r) => rowCells(r, data.people))),
    data.truncated ? `<p class="muted">${e(`Figures from the first ${data.rows.length} of ${num(data.total)} rows.`)}</p>` : "",
    `<p class="muted">${e(METHOD_SHORT)}</p>`,
  ].join("");
}

export function threatReportHtml(data: ThreatReportData, opts: { accountLabel: string }): string {
  const s = new Set(data.sections);
  const h = headline(data);
  const title = `Threat Watch report${data.view ? `: ${data.view.name}` : ""}`;
  const parts: string[] = [
    `<!doctype html><html><head><meta charset="utf-8"><title>${e(title)}</title><style>${STYLE}</style></head><body>`,
    `<h1>${e(title)}</h1>`,
    `<p class="muted">${e(opts.accountLabel)}. Made ${e(day(data.generatedAt))}. ${e(data.view ? `View: ${data.view.filters.length ? data.view.filters.join("; ") : "everything"}.` : "Every exposure on the account.")} Fixed means a check confirmed it; accepted risks, "not affected" statements and mitigations are never counted as fixed.</p>`,
  ];
  if (data.truncated) parts.push(`<p class="note">${e(`This report lists the first ${data.rows.length} of ${num(data.total)} matching rows. Narrow the view to cover the rest.`)}</p>`);
  if (s.has("board_summary")) parts.push(boardSummary(data));
  if (s.has("headline")) {
    parts.push(
      `<h2>${e(SECTION_LABELS.headline)}</h2>`,
      `<div class="figures">`,
      figure("matching", num(h.total)),
      figure("exposed", String(h.exposed)),
      figure("possibly exposed", String(h.possibly)),
      figure("couldn't check", String(h.couldntCheck)),
      figure("open", String(h.open)),
      figure("patched, awaiting a check", String(h.awaitingValidation)),
      figure("past their deadline", String(h.overdue)),
      figure("confirmed fixed or gone", String(h.resolved)),
      figure("risk accepted (not fixed)", String(h.acceptedRisk)),
      figure("not affected (statement)", String(h.notAffected)),
      figure("with a mitigation (not fixed)", String(h.mitigated)),
      `</div>`
    );
  }
  if (s.has("by_threat")) {
    const g = capped(byThreat(data.rows));
    parts.push(`<h2>${e(SECTION_LABELS.by_threat)}</h2>`, table(["Threat", "CVEs", "Severity", "Assets", "Exposed", "Overdue", "Top priority"], g.items.map((x) => [x.label, cvesText(data.facts, x.slug), x.detail, String(x.total), String(x.exposed), String(x.overdue), String(x.topPriority)]), g.more));
  }
  if (s.has("by_asset")) {
    const g = capped(byAsset(data.rows));
    parts.push(`<h2>${e(SECTION_LABELS.by_asset)}</h2>`, table(["Asset", "Type", "Threats", "Exposed", "Overdue", "Top priority"], g.items.map((x) => [x.label, x.detail, String(x.total), String(x.exposed), String(x.overdue), String(x.topPriority)]), g.more));
  }
  if (s.has("overdue")) {
    const g = capped(data.rows.filter((r) => r.overdue));
    parts.push(`<h2>${e(SECTION_LABELS.overdue)}</h2>`, table(["Threat", "Asset", "Verdict", "Status", "Was due", "With"], g.items.map((r) => rowCells(r, data.people)), g.more));
  }
  if (s.has("approvals")) {
    parts.push(`<h2>${e(SECTION_LABELS.approvals)}</h2>`);
    if (!data.approvals) parts.push(`<p class="note">${e(COULDNT_CHECK)}</p>`);
    else {
      const g = capped(data.approvals);
      parts.push(
        `<p class="muted">Neither is a fix. An accepted risk opens again on its end date; a statement opens again if a check finds the problem with new evidence.</p>`,
        table(
          ["Threat", "Asset", "What", "Why", "Asked by", "Approved by", "Until"],
          g.items.map((a) => [
            a.threat,
            a.asset,
            a.kind === "not_affected" ? `Not affected: ${a.justification ?? "reason not recorded"}` : "Risk accepted",
            a.reason,
            a.requester,
            a.selfApproved ? `${a.approver} (self-approved, alone on the account)` : a.approver,
            a.until ? day(a.until) : "-",
          ]),
          g.more
        )
      );
    }
  }
  if (s.has("mitigations")) {
    parts.push(`<h2>${e(SECTION_LABELS.mitigations)}</h2>`);
    if (!data.mitigations) parts.push(`<p class="note">${e(COULDNT_CHECK)}</p>`);
    else {
      const g = capped(data.mitigations);
      parts.push(`<p class="muted">Controls that reduce the risk until it's fixed. None of them is a fix.</p>`, table(["Threat", "Asset", "Mitigation", "Recorded by", "On"], g.items.map((m) => [m.threat, m.asset, m.description, m.by, day(m.at)]), g.more));
    }
  }
  if (s.has("coverage")) {
    parts.push(`<h2>${e(SECTION_LABELS.coverage)}</h2>`, `<p class="muted">For the whole account, not only this view: what we couldn't see recently, where "Not seen" means less.</p>`);
    if (!data.coverage) parts.push(`<p class="note">${e(COULDNT_CHECK)}</p>`);
    else {
      const words: Record<string, string> = { sites: "Websites with no completed scan in 14 days", devices: "Devices whose agent hasn't reported in 7 days", kit: "Office kit with no version recorded", errors: "Checks that failed" };
      parts.push(
        table(
          ["Gap", "How many", "Examples"],
          data.coverage.gaps.map((g) => [words[g.kind] ?? g.kind, g.total === null ? "Couldn't check" : String(g.total), g.items.slice(0, 5).map((i) => i.label).join(", ") || "-"])
        )
      );
    }
  }
  if (s.has("trends")) {
    parts.push(`<h2>${e(SECTION_LABELS.trends)}</h2>`);
    if (!data.trends) parts.push(`<p class="note">${e(data.truncated ? "Trends need the view's whole history: narrow the view to see them." : COULDNT_CHECK)}</p>`);
    else
      parts.push(
        `<p class="muted">From each exposure's history. A fix counts when a check confirmed it. Settled another way: no longer seen, or not affected. An accepted risk stays open.</p>`,
        table(
          ["Month", "Opened", "Confirmed fixes", "Settled another way", "Within deadline", "Typical time to fix", "Open and exposed at month end"],
          data.trends.map((t) => [`${t.month}${t.partial ? " (so far)" : ""}`, String(t.opened), String(t.fixed), String(t.settledOther), t.percentInTime === null ? "-" : `${t.percentInTime}%`, fixTimeText(t.medianTimeToFixMs), String(t.openExposedAtEnd)])
        )
      );
  }
  if (s.has("software")) parts.push(`<h2>${e(SECTION_LABELS.software)}</h2>`, ...softwareSectionHtml(data.software, { e, table, day, couldntCheck: COULDNT_CHECK, max: PDF_LIST_MAX }));
  // A board summary on its own stays one page, and says this in a line.
  if (data.sections.some((x) => x !== "board_summary")) parts.push(sourcesHtml(data), `<h2>${e(METHOD_TITLE)}</h2>`, `<ul>${METHOD.map((m) => `<li>${e(m)}</li>`).join("")}</ul>`);
  parts.push(`</body></html>`);
  return parts.join("\n");
}
