// The engagement report as a PDF (migration 106, docs/superpowers/specs/
// 2026-12-18-engagement-report-design.md). The HTML is self-contained and uses
// only the subset htmlPdf.ts lays out, so the site's API routes print it
// without a browser. An Agency customer's logo and name replace ours, as in
// the executive report (generate-report.ts): with branding, "Hebrides Cyber"
// appears nowhere.
//
// The report prints only what the analyst kept: what was found, the evidence,
// why it matters and how to fix it. It never carries a payload or the steps to
// exploit anything.
import { checkName } from "./checkGaps";
import { speedText } from "./speedLimit";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { EngagementRow } from "./engagements";
import { escapeHtml, REPORT_MUTED, REPORT_TEXT, safeLogoUrl, type ReportBranding } from "./executiveReport";
import { subscriptionGrants } from "./planAccess";
import type { ReportStatus } from "./lookoutReports";
import { ATTACK_ATTRIBUTION } from "./scanners/attackMap";
import { scoreCvss } from "./cvss";
import { COVERAGE_LABEL, areaName, byList, testsLine, type CoverageEntry } from "./engagementCoverage";
import { RESPONSE_LABEL, describeMinutes, summariseDefence } from "./engagementDefence";
import { loadActivity, loadCoverageWithTests, type ActivityEntry } from "./engagementProgress";
import { loadRetests } from "./engagementRetests";
import { withControls, type ControlRef } from "./engagementControls";
import { withCves } from "./engagementThreats";
import { BAND_LABEL, OUTCOME_LABEL, RELATED_CONTROLS_NOTE, RETEST_LABEL, TEST_METHOD, TEST_METHOD_TITLE, controlsByFramework } from "./engagementReportRules";
import { leftBehindText, type LeftBehind } from "./engagementLeftovers";
import { scannerResultsText, type ScannerResults } from "./ruleOut";
import { SCOPE_CHANGE_LABEL, loadScopeChanges, type ScopeChange } from "./engagementScopeChanges";
import { openScreenshot, reportScreenshots, type Screenshot } from "./engagementScreenshots";

export { BAND_LABEL, OUTCOME_LABEL, RETEST_LABEL };

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const OUTCOMES = ["confirmed", "not_confirmed", "not_tested", "false_positive"] as const;
const SEVERITY_COLOUR: Record<string, string> = { critical: "#7f1d1d", high: "#b91c1c", medium: "#b45309", low: "#1d4ed8", info: "#475569" };

export type EngagementPdfItem = {
  host: string;
  check_id: string;
  severity: string;
  title: string;
  priority: number;
  outcome: string;
  exploitability_band: string | null;
  evidence: string;
  business_impact: string;
  remediation: string;
  analyst_note: string;
  attack_refs: Array<{ id: string; name: string }>;
  retest_status: string;
  retested_at: string | null;
  /** What the engineer saw when it was last tested again (migration 112). */
  retest_note?: string;
  cvss_vector?: string | null;
  /** Related controls (engagementControls.ts). Empty unless confirmed. */
  control_refs?: ControlRef[];
  cve_ids?: string[];
  /** `src` is filled in only for the PDF (withPictures); null there means it couldn't be loaded. */
  screenshots?: Array<Screenshot & { src?: string | null }>;
};

/** Which kept copy a download is (engagementReportVersions.ts). `matches`: null when that copy's file has been deleted, so it can't be compared. */
export type KeptVersion = { version: number; sha256: string; matches: boolean | null };

export type EngagementPdfInput = {
  engagement: Pick<EngagementRow, "reference" | "customer_name" | "window_start" | "window_end" | "roe_document_ref" | "roe_signed_at"> & {
    evidence_deleted_at?: string | null;
    max_requests_per_second?: number | null;
    /** Checks left out of automated runs because they can't keep to that speed (migration 194). */
    speed_checks_not_run?: string[] | null;
  };
  report: { status: ReportStatus; summary: string; published_at: string | null; acknowledged_at: string | null };
  /** What became of everything a scanner reported, as saved on publishing (migration 213). */
  scannerResults?: ScannerResults | null;
  /** What we added to their systems, as it stood when it was published. Null: nothing was recorded, or nobody was recording yet. */
  leftBehind?: LeftBehind[] | null;
  items: EngagementPdfItem[];
  inScope: string[];
  outOfScope: string[];
  /** In scope until this date, then taken out while testing was under way. */
  takenOut?: Array<{ host: string; at: string }>;
  /** Every change to the scope since the test was authorised, oldest first. */
  scopeChanges?: ScopeChange[];
  /** What was tested, by area. Left out of the report when empty. */
  coverage?: CoverageEntry[];
  /** The test log shared with the customer, with their answers. Left out until they've answered one. */
  activity?: ActivityEntry[];
  branding?: ReportBranding;
  /** The newest kept copy, or null when there is none. Left out of a draft, and of the copy itself. */
  keptVersion?: KeptVersion | null;
  now?: Date;
};

/** Shared by the full report and the board's. */
const STYLE = `<style>
  @page { size: A4; margin: 18mm 16mm; }
  body { font-family: Arial, Helvetica, sans-serif; color: ${REPORT_TEXT}; font-size: 12px; line-height: 1.45; }
  h1 { font-size: 22px; margin: 0; color: #0b3d5b; } h2 { font-size: 15px; margin: 22px 0 8px; color: #0b3d5b; border-bottom: 1px solid #d5dde5; padding-bottom: 4px; }
  h3 { font-size: 13px; margin: 0 0 2px; }
  .head { border-bottom: 3px solid #0b3d5b; padding-bottom: 12px; }
  .brand { font-size: 12px; font-weight: bold; color: ${REPORT_MUTED}; margin-bottom: 6px; }
  .logo { max-width: 160px; height: 40px; margin-bottom: 6px; }
  .muted { color: ${REPORT_MUTED}; }
  .draft { margin-top: 8px; color: #b45309; font-weight: bold; letter-spacing: 0.04em; }
  .sev { display: inline-block; color: #fff; text-transform: uppercase; font-size: 9px; font-weight: bold; padding: 2px 6px; vertical-align: middle; }
  table { width: 100%; border-collapse: collapse; } th, td { text-align: left; padding: 5px 6px; border-bottom: 1px solid #e4e9ee; vertical-align: top; }
  th { font-size: 10px; text-transform: uppercase; color: ${REPORT_MUTED}; }
  .item { page-break-inside: avoid; border-bottom: 1px solid #e4e9ee; padding: 10px 0; } .item p { margin: 4px 0 0; }
  .foot { margin-top: 26px; border-top: 1px solid #d5dde5; padding-top: 8px; font-size: 10px; color: ${REPORT_MUTED}; }
</style>`;

const day = (iso: string | null | undefined) => (iso ? iso.slice(0, 10) : "not set");
/** Escaped, with the analyst's line breaks kept (numbered fix steps, one path per line). */
const lines = (text: string) => escapeHtml(text.trim()).replace(/\r?\n/g, "<br>");

function paragraphs(text: string): string {
  return text
    .split(/\r?\n\s*\r?\n/)
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => `<p>${escapeHtml(p).replace(/\r?\n/g, "<br>")}</p>`)
    .join("");
}

/** "What was tested": every area with its status, and why any of them doesn't apply. */
function coverageSection(entries: readonly CoverageEntry[]): string {
  if (entries.length === 0) return "";
  const e = escapeHtml;
  const rows = (list: readonly CoverageEntry[]) =>
    list.map((c) => `<tr><td><b>${e(c.name)}</b></td><td>${e(c.status === "not_started" ? "Not tested" : COVERAGE_LABEL[c.status])}</td><td>${e(c.status === "not_applicable" ? c.note : c.plain)}${c.tests ? `<br>${e(testsLine(c.tests))}` : ""}</td></tr>`)
    .join("");
  const lists = byList(entries);
  return `<h2>What was tested</h2>${lists
    .map(
      (l) => `${lists.length > 1 ? `<h3>${e(l.name)}</h3>` : ""}
  <p class="muted">By area, following ${e(l.guide)}.</p>
  <table><thead><tr><th>Area</th><th>Status</th><th>What it covers</th></tr></thead><tbody>${rows(l.entries)}</tbody></table>`,
    )
    .join("")}`;
}

/** The agreed speed limit, and what was left out to keep to it. Nothing when there was no limit. */
function speedSection(engagement: EngagementPdfInput["engagement"]): string {
  const limit = engagement.max_requests_per_second;
  if (limit == null) return "";
  const e = escapeHtml;
  const left = notRunNames(engagement.speed_checks_not_run);
  return `<p><b>Speed limit:</b> ${e(speedText(limit))}. Automated tests are held to it. What a tester sends by hand is not measured.</p>
  ${left.length ? `<p><b>${e("Not run, because they can't be held to that speed")}</b> ${e("(this doesn't mean they found nothing)")}</p><ul>${left.map((n) => `<li>${e(n)}</li>`).join("")}</ul>` : ""}`;
}

/** What was left out of automated runs to keep to the speed limit, by name. */
export const notRunNames = (checks: readonly string[] | null | undefined): string[] => [...new Set((checks ?? []).map(checkName))].sort();

/** "Did your defences notice?": the customer's own answers, and what to record and alert on next. */
function defenceSection(activity: readonly ActivityEntry[]): string {
  const s = summariseDefence(activity);
  if (s.answered === 0) return "";
  const e = escapeHtml;
  const time = (iso: string) => `${iso.slice(0, 10)} ${iso.slice(11, 16)}`;
  const rows = activity
    .filter((a) => a.response !== null)
    .map((a) => `<tr><td>${e(time(new Date(a.started_at).toISOString()))}</td><td>${e(a.host)}</td><td>${e(a.description)}${areaName(a.area) ? ` (${e(areaName(a.area)!)})` : ""}</td><td>${e(RESPONSE_LABEL[a.response!])}</td></tr>`)
    .join("");
  const headline = s.noticedPercent === null ? "None of the answers could be scored." : `Your defences noticed ${s.noticed} of the ${s.scored} test${s.scored === 1 ? "" : "s"} you could check (${s.noticedPercent}%).`;
  const speed = s.medianMinutesToNotice === null ? "" : ` Half were noticed within ${describeMinutes(s.medianMinutesToNotice)}.`;
  const gaps = s.gaps.length ? `<p><b>Where to improve first</b></p><ul>${s.gaps.map((g) => `<li><b>${e(g.name)}</b> (${g.count} went by unseen or unreported): ${e(g.advice)}</li>`).join("")}</ul>` : "";
  return `<h2>Did your defences notice?</h2>
  <p>${e(headline + speed)} ${s.shared - s.answered > 0 ? e(`${s.shared - s.answered} still to be checked.`) : ""}</p>
  <table><thead><tr><th>When (UTC)</th><th>System</th><th>What was run</th><th>What happened</th></tr></thead><tbody>${rows}</tbody></table>
  ${gaps}
  <p class="muted">These results are your own answers, checked against your own logs and alerts.</p>`;
}

function cvssText(vector: string | null | undefined): string {
  const scored = vector ? scoreCvss(vector) : null;
  return scored ? ` · CVSS ${scored.version} ${scored.score.toFixed(1)} (${escapeHtml(scored.vector)})` : "";
}

function brandOf(branding: ReportBranding | undefined) {
  return { brandName: branding?.name?.trim() || (branding ? "Security testing" : "Hebrides Cyber"), logo: safeLogoUrl(branding?.logoUrl) };
}

function keptText({ version, matches }: KeptVersion): string {
  if (matches === null) return `The file kept as version ${version} has been deleted, so this can't be compared with it.`;
  return matches ? `The report as kept in version ${version}.` : `The record has changed since version ${version}, the last copy kept.`;
}

function head({ engagement, report, branding, keptVersion, now }: EngagementPdfInput, title: string): string {
  const e = escapeHtml;
  const { brandName, logo } = brandOf(branding);
  const generated = (now ?? new Date()).toISOString().slice(0, 10);
  const state =
    report.status === "draft"
      ? '<div class="draft">DRAFT — not yet published to the customer</div>'
      : report.acknowledged_at
        ? `<div class="muted">Read and acknowledged ${e(day(report.acknowledged_at))}</div>`
        : "";
  return `<div class="head">
    ${logo ? `<img class="logo" src="${e(logo)}" alt="" />` : ""}
    <div class="brand">${e(brandName)}</div>
    <h1>${e(title)}</h1>
    <div class="muted">Engagement ${e(engagement.reference)}${engagement.customer_name ? ` · ${e(engagement.customer_name)}` : ""}</div>
    <div class="muted">Testing window ${e(day(engagement.window_start))} to ${e(day(engagement.window_end))}${report.published_at ? ` · published ${e(day(report.published_at))}` : ""} · generated ${e(generated)}</div>
    ${keptVersion ? `<div class="muted">${e(keptText(keptVersion))}</div>` : ""}
    ${state}
  </div>`;
}

const BOARD_FINDINGS = 10;

/**
 * Pure. The same approved report for people who decide rather than fix: the
 * summary, the counts, what is still open and why it matters. No hosts, evidence
 * or steps; the full report has those. It says what it leaves out.
 */
export function renderEngagementBoardReportHtml(input: EngagementPdfInput): string {
  const e = escapeHtml;
  const { engagement, report } = input;
  const { brandName } = brandOf(input.branding);
  // A false positive isn't a risk; the full report keeps it on record.
  const real = input.items.filter((i) => i.outcome !== "false_positive").sort((a, b) => a.priority - b.priority);
  const falsePositives = input.items.length - real.length;
  const open = real.filter((i) => i.retest_status !== "fixed");
  const n = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;
  const counts = SEVERITIES.map((sev) => [sev, real.filter((i) => i.severity === sev)] as const).filter(([, list]) => list.length > 0);
  const table = counts.length
    ? `<table><thead><tr><th>Severity</th><th>Recorded</th><th>Fixed on retest</th><th>Still open</th></tr></thead><tbody>${counts
        .map(([sev, list]) => {
          const fixed = list.filter((i) => i.retest_status === "fixed").length;
          return `<tr><td><b>${e(sev)}</b></td><td>${list.length}</td><td>${fixed}</td><td><b>${list.length - fixed}</b></td></tr>`;
        })
        .join("")}</tbody></table>
       <p class="muted">"Still open" means not yet confirmed fixed by a retest. Some may have been fixed since.</p>`
    : `<p class="muted">${falsePositives ? "No findings need attention." : "No findings were recorded in this engagement."}</p>`;
  const setAside = falsePositives ? `<p class="muted">${n(falsePositives, "finding")} turned out to be ${falsePositives === 1 ? "a false positive and isn't" : "false positives and aren't"} counted here.</p>` : "";
  const first = open
    .slice(0, BOARD_FINDINGS)
    .map(
      (it, k) => `<div class="item">
      <h3>${k + 1}. <span class="sev" style="background:${SEVERITY_COLOUR[it.severity] ?? SEVERITY_COLOUR.info}">${e(it.severity)}</span> ${e(it.title)}</h3>
      ${it.outcome === "confirmed" ? "" : `<div class="muted">${e(OUTCOME_LABEL[it.outcome] ?? it.outcome)}</div>`}
      ${it.business_impact.trim() ? `<p>${lines(it.business_impact)}</p>` : '<p class="muted">The full report describes this finding.</p>'}
    </div>`,
    )
    .join("");
  const applies = (input.coverage ?? []).filter((c) => c.status !== "not_applicable");
  const done = applies.filter((c) => c.status === "done").length;
  const defence = summariseDefence(input.activity ?? []);

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>${e(brandName)} security testing board summary ${e(engagement.reference)}</title>
${STYLE}</head>
<body>
  ${head(input, "Security testing: board summary")}

  <h2>Summary</h2>
  ${paragraphs(report.summary) || '<p class="muted">No summary has been written yet.</p>'}

  <h2>Where things stand</h2>
  ${table}
  ${setAside}

  <h2>What still needs a decision</h2>
  ${first || '<p class="muted">Nothing is open.</p>'}
  ${open.length > BOARD_FINDINGS ? `<p class="muted">And ${open.length - BOARD_FINDINGS} more, in the full report.</p>` : ""}

  <h2>What was tested</h2>
  <p>${e(n(input.inScope.length, "system was", "systems were"))} in scope${input.outOfScope.length ? `, and ${e(n(input.outOfScope.length, "was", "were"))} agreed to be left out` : ""}${input.takenOut?.length ? `, and ${e(n(input.takenOut.length, "was", "were"))} taken out part-way` : ""}. ${applies.length ? e(`Testing finished in ${done} of the ${n(applies.length, "area")} that applied. `) : ""}${defence.noticedPercent === null ? "" : e(`Your defences noticed ${defence.noticed} of the ${n(defence.scored, "test")} you could check (${defence.noticedPercent}%), by your own answers.`)}</p>

  <div class="foot">Prepared by ${e(brandName)}. This is a shorter version of the full report, which has the systems tested, the evidence and how to fix each finding. It gives the results of authorised testing during the agreed window: a point-in-time view, not a certification or an audit.</div>
</body></html>`;
}

/** Wide enough to read, and never taller than about half a page. */
const PICTURE = { width: 620, height: 480 };

function screenshotSection(shots: EngagementPdfItem["screenshots"]): string {
  return (shots ?? [])
    .map((s) => {
      if (s.deleted_at) return `<p class="muted">A screenshot was deleted on ${escapeHtml(day(s.deleted_at))}.</p>`;
      const width = Math.round(Math.min(PICTURE.width, s.width, (PICTURE.height * s.width) / s.height));
      return `<p><b>Screenshot:</b> ${escapeHtml(s.caption)}</p>${s.src ? `<img style="width: ${width}px" src="${escapeHtml(s.src)}" alt="${escapeHtml(s.caption)}" />` : '<p class="muted">This screenshot could not be loaded. It is on the engagement\'s page.</p>'}`;
    })
    .join("");
}

/** Pure. */
export function renderEngagementReportHtml(input: EngagementPdfInput): string {
  const e = escapeHtml;
  const { engagement, report, branding } = input;
  const { brandName, logo } = brandOf(branding);
  const generated = (input.now ?? new Date()).toISOString().slice(0, 10);
  const items = [...input.items].sort((a, b) => a.priority - b.priority);
  const withRefs = items.some((i) => i.attack_refs.length > 0);

  const glanceRows = SEVERITIES.map((sev) => {
    const ofSev = items.filter((i) => i.severity === sev);
    if (ofSev.length === 0) return "";
    const cells = OUTCOMES.map((o) => `<td>${ofSev.filter((i) => i.outcome === o).length}</td>`).join("");
    return `<tr><td><b>${e(sev)}</b></td>${cells}<td><b>${ofSev.length}</b></td></tr>`;
  }).join("");
  const fixed = items.filter((i) => i.retest_status === "fixed").length;
  const glance = items.length
    ? `<table><thead><tr><th>Severity</th>${OUTCOMES.map((o) => `<th>${e(OUTCOME_LABEL[o])}</th>`).join("")}<th>Total</th></tr></thead><tbody>${glanceRows}</tbody></table>
       <p class="muted">${fixed} of ${items.length} finding${items.length === 1 ? "" : "s"} confirmed fixed on retest.</p>`
    : '<p class="muted">No findings were recorded in this engagement.</p>';

  const findings = items
    .map(
      (it, n) => `<div class="item">
      <h3>${n + 1}. <span class="sev" style="background:${SEVERITY_COLOUR[it.severity] ?? SEVERITY_COLOUR.info}">${e(it.severity)}</span> ${e(it.title)}</h3>
      <div class="muted">${e(it.host)} · Outcome: ${e(OUTCOME_LABEL[it.outcome] ?? it.outcome)}${it.exploitability_band ? ` · ${e(BAND_LABEL[it.exploitability_band] ?? it.exploitability_band)}` : ""} · Retest: ${e(RETEST_LABEL[it.retest_status] ?? it.retest_status)}${it.retested_at ? ` (${e(day(it.retested_at))})` : ""}${cvssText(it.cvss_vector)}</div>
      ${it.cve_ids?.length ? `<p><b>Known as:</b> ${it.cve_ids.map(e).join(", ")}</p>` : ""}
      ${it.evidence.trim() ? `<p><b>Evidence:</b> ${lines(it.evidence)}</p>` : ""}
      ${screenshotSection(it.screenshots)}
      ${it.retest_note?.trim() ? `<p><b>When tested again:</b> ${lines(it.retest_note)}</p>` : ""}
      ${it.business_impact.trim() ? `<p><b>Why it matters:</b> ${lines(it.business_impact)}</p>` : ""}
      ${it.remediation.trim() ? `<p><b>How to fix it:</b> ${lines(it.remediation)}</p>` : ""}
      ${it.attack_refs.length ? `<p><b>ATT&amp;CK references:</b> ${it.attack_refs.map((r) => `${e(r.id)} ${e(r.name)}`).join("; ")}</p>` : ""}
      ${it.control_refs?.length ? `<p><b>Related controls:</b> ${controlsByFramework(it.control_refs).map((g) => `${e(g.name)}: ${g.controls.map(e).join(", ")}`).join("; ")}</p><p class="muted">${e(RELATED_CONTROLS_NOTE)}</p>` : ""}
      ${it.analyst_note.trim() ? `<p><b>Engineer's note:</b> ${lines(it.analyst_note)}</p>` : ""}
    </div>`,
    )
    .join("");

  const hostList = (hosts: string[], empty: string) => (hosts.length ? `<ul>${hosts.map((h) => `<li>${e(h)}</li>`).join("")}</ul>` : `<p class="muted">${empty}</p>`);
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>${e(brandName)} security testing report ${e(engagement.reference)}</title>
${STYLE}</head>
<body>
  ${head(input, "Security testing report")}

  <h2>Executive summary</h2>
  ${paragraphs(report.summary) || '<p class="muted">No summary has been written yet.</p>'}

  <h2>At a glance</h2>
  ${glance}
  ${scannerResultsText(input.scannerResults).map((line) => `<p>${e(line)}</p>`).join("")}

  <h2>Scope and rules</h2>
  <p><b>In scope</b></p>
  ${hostList(input.inScope, "No systems were in scope.")}
  ${input.outOfScope.length ? `<p><b>Out of scope</b> (not tested)</p>${hostList(input.outOfScope, "")}` : ""}
  ${input.takenOut?.length ? `<p><b>Taken out part-way</b> (tested only until the date shown)</p>${hostList(input.takenOut.map((t) => `${t.host}, ${day(t.at)}`), "")}` : ""}
  ${input.scopeChanges?.some((c) => c.change !== "taken_out") ? `<p><b>Changed part-way</b> (each system was tested only while it was in scope)</p>${hostList(input.scopeChanges.map((c) => `${c.host}, ${SCOPE_CHANGE_LABEL[c.change]} ${day(c.at)}`), "")}` : ""}
  <p>${engagement.roe_document_ref ? `Testing followed the signed rules of engagement (${e(engagement.roe_document_ref)}, signed ${e(day(engagement.roe_signed_at))}). ` : ""}Testing was limited to the systems in scope and the agreed testing window.</p>
  ${speedSection(engagement)}
  ${input.leftBehind?.length ? `<p><b>Added to your systems during testing</b>, and what became of it when this report was published</p>${hostList(leftBehindText(input.leftBehind), "")}` : ""}

  ${coverageSection(input.coverage ?? [])}

  <h2>${e(TEST_METHOD_TITLE)}</h2>
  <ul>${TEST_METHOD.filter((_, k) => k !== 1 || input.coverage?.length).map((m) => `<li>${e(m)}</li>`).join("")}</ul>

  <h2>Findings</h2>
  ${engagement.evidence_deleted_at ? `<p class="muted">The evidence for these findings was deleted on ${e(day(engagement.evidence_deleted_at))}, after the time agreed for this engagement.</p>` : ""}
  ${findings || '<p class="muted">No findings were recorded in this engagement.</p>'}

  ${defenceSection(input.activity ?? [])}

  <div class="foot">Prepared by ${e(brandName)}. This report gives the results of authorised testing of the systems in scope during the agreed window: a point-in-time view, not a certification or an audit. Acknowledging it records that you've read it; it isn't acceptance of any risk.${withRefs ? ` ${e(ATTACK_ATTRIBUTION)}` : ""}</div>
</body></html>`;
}

/** The owner's Agency branding, when their plan grants it and they've set a logo or name. */
export async function loadReportBranding(admin: SupabaseClient, owner: string): Promise<ReportBranding | undefined> {
  const { data, error } = await admin.from("subscriptions").select("plan, status, brand_logo_url, brand_name").eq("owner", owner).maybeSingle();
  // An agency's client must never be handed a report that has lost its branding.
  if (error) throw new Error(`could not read the report branding: ${error.message}`);
  const sub = data as { plan: string | null; status: string | null; brand_logo_url: string | null; brand_name: string | null } | null;
  if (!sub || !subscriptionGrants(sub, "agency") || !(sub.brand_logo_url || sub.brand_name)) return undefined;
  return { logoUrl: sub.brand_logo_url ?? undefined, name: sub.brand_name ?? undefined };
}

export type ReportVersionFor = "full" | "board";

/** `?version=`: left out means the full report. Null when it isn't one we have. */
export function readReportVersionFor(value: unknown): ReportVersionFor | null {
  return value === undefined || value === "full" ? "full" : value === "board" ? "board" : null;
}

export const renderReportFor = (version: ReportVersionFor, input: EngagementPdfInput) => (version === "board" ? renderEngagementBoardReportHtml(input) : renderEngagementReportHtml(input));

export type EngagementReportForPdf = EngagementPdfInput & { owner: string; engagementId: string };

const ITEM_COLUMNS = "id, host, check_id, severity, title, priority, outcome, exploitability_band, evidence, business_impact, remediation, analyst_note, attack_refs, cvss_vector, retest_status, retested_at";

/** The report, its engagement, scope and included items; null when there's no such report. Throws on a read error. */
export async function loadEngagementReportForPdf(admin: SupabaseClient, reportId: string): Promise<EngagementReportForPdf | null> {
  const { data: report, error } = await admin.from("engagement_reports").select("engagement_id, owner, status, summary, published_at, acknowledged_at, scanner_results, left_behind").eq("id", reportId).maybeSingle();
  if (error) throw new Error(error.message);
  if (!report) return null;
  const r = report as { engagement_id: string; owner: string; status: ReportStatus; summary: string; published_at: string | null; acknowledged_at: string | null; scanner_results?: ScannerResults | null; left_behind?: LeftBehind[] | null };
  const [engagement, scope, items, coverage, activity, retests, shots, scopeChanges] = await Promise.all([
    admin.from("engagements").select("reference, customer_name, window_start, window_end, roe_document_ref, roe_signed_at, evidence_deleted_at, max_requests_per_second, speed_checks_not_run").eq("id", r.engagement_id).maybeSingle(),
    admin.from("engagement_scope_hosts").select("host, included, taken_out_at").eq("engagement_id", r.engagement_id).is("removed_at", null),
    admin.from("engagement_report_items").select(ITEM_COLUMNS).eq("report_id", reportId).eq("included", true).order("priority", { ascending: true }),
    loadCoverageWithTests(admin, r.engagement_id),
    loadActivity(admin, r.engagement_id, "customer"),
    loadRetests(admin, r.engagement_id),
    reportScreenshots(admin, r.engagement_id),
    loadScopeChanges(admin, r.engagement_id),
  ]);
  for (const res of [engagement, scope, items]) if (res.error) throw new Error(res.error.message);
  if (!coverage.ok) throw new Error(coverage.error.message);
  if (!activity.ok) throw new Error(activity.error.message);
  if (!retests.ok) throw new Error(retests.error.message);
  if (!shots.ok) throw new Error(shots.error.message);
  if (!scopeChanges.ok) throw new Error(scopeChanges.error.message);
  // Oldest first, so the newest retest of a finding is the one that stands.
  // One that couldn't look never replaces what an earlier one saw, as in the result itself (200).
  const notes = new Map<string, { note: string; looked: boolean }>();
  for (const t of [...retests.data].reverse()) {
    if (t.status !== "done") continue;
    for (const i of t.items) if (i.result !== "could_not_retest" || !notes.has(i.item_id)) notes.set(i.item_id, { note: i.note, looked: i.result !== "could_not_retest" });
  }
  // A result set by hand on the report stands too, and "the site was down" doesn't explain it.
  const noteFor = (id: string, status: string) => {
    const said = notes.get(id);
    return said && (said.looked || status === "could_not_retest") ? said.note : "";
  };
  if (!engagement.data) return null;
  const controlled = await withControls(admin, r.engagement_id, (items.data ?? []) as Array<EngagementPdfItem & { id: string }>);
  if (!controlled.ok) throw new Error(controlled.error.message);
  const listed = await withCves(admin, r.engagement_id, controlled.data);
  if (!listed.ok) throw new Error(listed.error.message);
  const hosts = (scope.data ?? []) as Array<{ host: string; included: boolean; taken_out_at?: string | null }>;
  return {
    owner: r.owner,
    engagementId: r.engagement_id,
    engagement: engagement.data as EngagementPdfInput["engagement"],
    report: { status: r.status, summary: r.summary, published_at: r.published_at, acknowledged_at: r.acknowledged_at },
    scannerResults: r.scanner_results ?? null,
    leftBehind: r.left_behind ?? null,
    items: listed.data.map(({ id, ...i }) => ({ ...i, retest_note: noteFor(id, i.retest_status), screenshots: shots.data(i.host, i.check_id), attack_refs: Array.isArray(i.attack_refs) ? i.attack_refs : [] })),
    inScope: hosts.filter((h) => h.included).map((h) => h.host).sort(),
    outOfScope: hosts.filter((h) => !h.included && !h.taken_out_at).map((h) => h.host).sort(),
    takenOut: hosts.flatMap((h) => (h.taken_out_at ? [{ host: h.host, at: h.taken_out_at }] : [])).sort((a, b) => a.host.localeCompare(b.host)),
    scopeChanges: scopeChanges.data,
    coverage: coverage.data,
    activity: activity.data,
  };
}

const AT_ONCE = 6;

/** The report with its pictures loaded, for the full PDF. One that can't be loaded is logged, and the report says so in its place. */
export async function withPictures(admin: SupabaseClient, loaded: EngagementReportForPdf): Promise<EngagementReportForPdf> {
  const src = new Map<string, string | null>();
  const wanted = loaded.items.flatMap((i) => i.screenshots ?? []).filter((s) => !s.deleted_at);
  for (let at = 0; at < wanted.length; at += AT_ONCE) {
    await Promise.all(
      wanted.slice(at, at + AT_ONCE).map(async (s) => {
        const got = await openScreenshot(admin, loaded.engagementId, s.id, "customer");
        if (!got.ok) console.error(`[engagement-report] screenshot ${s.id}:`, got.error.message);
        src.set(s.id, got.ok && got.data ? `data:image/jpeg;base64,${got.data.toString("base64")}` : null);
      }),
    );
  }
  return { ...loaded, items: loaded.items.map((i) => ({ ...i, screenshots: (i.screenshots ?? []).map((s) => ({ ...s, src: src.get(s.id) ?? null })) })) };
}

/** "security-testing-report-ref-2026-01.pdf": the reference, filename-safe. */
export function engagementPdfFileName(reference: string, version: ReportVersionFor = "full"): string {
  const slug = reference.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60);
  return `security-testing-${version === "board" ? "board-summary" : "report"}${slug ? `-${slug}` : ""}.pdf`;
}
