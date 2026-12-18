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
import type { SupabaseClient } from "@supabase/supabase-js";
import type { EngagementRow } from "./engagements";
import { escapeHtml, REPORT_MUTED, REPORT_TEXT, safeLogoUrl, type ReportBranding } from "./executiveReport";
import { subscriptionGrants } from "./planAccess";
import type { ReportStatus } from "./lookoutReports";
import { ATTACK_ATTRIBUTION } from "./scanners/attackMap";

export const OUTCOME_LABEL: Readonly<Record<string, string>> = {
  confirmed: "Confirmed",
  not_confirmed: "Not confirmed",
  not_tested: "Not tested",
  false_positive: "False positive",
};
export const RETEST_LABEL: Readonly<Record<string, string>> = {
  not_retested: "Not retested yet",
  fixed: "Fixed (verified)",
  still_present: "Still present",
};
export const BAND_LABEL: Readonly<Record<string, string>> = {
  reproduced: "Shown to be exploitable",
  likely: "Likely exploitable",
  plausible: "Plausibly exploitable",
  theoretical: "Theoretical",
  not_exploitable_as_observed: "Not exploitable as observed",
};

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
};

export type EngagementPdfInput = {
  engagement: Pick<EngagementRow, "reference" | "customer_name" | "window_start" | "window_end" | "roe_document_ref" | "roe_signed_at">;
  report: { status: ReportStatus; summary: string; published_at: string | null; acknowledged_at: string | null };
  items: EngagementPdfItem[];
  inScope: string[];
  outOfScope: string[];
  branding?: ReportBranding;
  now?: Date;
};

const day = (iso: string | null | undefined) => (iso ? iso.slice(0, 10) : "not set");

function paragraphs(text: string): string {
  return text
    .split(/\r?\n\s*\r?\n/)
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => `<p>${escapeHtml(p).replace(/\r?\n/g, "<br>")}</p>`)
    .join("");
}

/** Pure. */
export function renderEngagementReportHtml(input: EngagementPdfInput): string {
  const e = escapeHtml;
  const { engagement, report, branding } = input;
  const brandName = branding?.name?.trim() || (branding ? "Security testing" : "Hebrides Cyber");
  const logo = safeLogoUrl(branding?.logoUrl);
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
      <div class="muted">${e(it.host)} · Outcome: ${e(OUTCOME_LABEL[it.outcome] ?? it.outcome)}${it.exploitability_band ? ` · ${e(BAND_LABEL[it.exploitability_band] ?? it.exploitability_band)}` : ""} · Retest: ${e(RETEST_LABEL[it.retest_status] ?? it.retest_status)}${it.retested_at ? ` (${e(day(it.retested_at))})` : ""}</div>
      ${it.evidence.trim() ? `<p><b>Evidence:</b> ${e(it.evidence.trim())}</p>` : ""}
      ${it.business_impact.trim() ? `<p><b>Why it matters:</b> ${e(it.business_impact.trim())}</p>` : ""}
      ${it.remediation.trim() ? `<p><b>How to fix it:</b> ${e(it.remediation.trim())}</p>` : ""}
      ${it.attack_refs.length ? `<p><b>ATT&amp;CK references:</b> ${it.attack_refs.map((r) => `${e(r.id)} ${e(r.name)}`).join("; ")}</p>` : ""}
      ${it.analyst_note.trim() ? `<p><b>Engineer's note:</b> ${e(it.analyst_note.trim())}</p>` : ""}
    </div>`,
    )
    .join("");

  const hostList = (hosts: string[], empty: string) => (hosts.length ? `<ul>${hosts.map((h) => `<li>${e(h)}</li>`).join("")}</ul>` : `<p class="muted">${empty}</p>`);
  const state =
    report.status === "draft"
      ? '<div class="draft">DRAFT — not yet published to the customer</div>'
      : report.acknowledged_at
        ? `<div class="muted">Read and acknowledged ${e(day(report.acknowledged_at))}</div>`
        : "";

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>${e(brandName)} security testing report ${e(engagement.reference)}</title>
<style>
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
</style></head>
<body>
  <div class="head">
    ${logo ? `<img class="logo" src="${e(logo)}" alt="" />` : ""}
    <div class="brand">${e(brandName)}</div>
    <h1>Security testing report</h1>
    <div class="muted">Engagement ${e(engagement.reference)}${engagement.customer_name ? ` · ${e(engagement.customer_name)}` : ""}</div>
    <div class="muted">Testing window ${e(day(engagement.window_start))} to ${e(day(engagement.window_end))}${report.published_at ? ` · published ${e(day(report.published_at))}` : ""} · generated ${e(generated)}</div>
    ${state}
  </div>

  <h2>Executive summary</h2>
  ${paragraphs(report.summary) || '<p class="muted">No summary has been written yet.</p>'}

  <h2>At a glance</h2>
  ${glance}

  <h2>Scope and rules</h2>
  <p><b>In scope</b></p>
  ${hostList(input.inScope, "No systems were in scope.")}
  ${input.outOfScope.length ? `<p><b>Out of scope</b> (not tested)</p>${hostList(input.outOfScope, "")}` : ""}
  <p>${engagement.roe_document_ref ? `Testing followed the signed rules of engagement (${e(engagement.roe_document_ref)}, signed ${e(day(engagement.roe_signed_at))}). ` : ""}Testing was limited to the systems in scope and the agreed testing window.</p>

  <h2>Findings</h2>
  ${findings || '<p class="muted">No findings were recorded in this engagement.</p>'}

  <div class="foot">Prepared by ${e(brandName)}. This report gives the results of authorised testing of the systems in scope during the agreed window: a point-in-time view, not a certification or an audit. Acknowledging it records that you've read it; it isn't acceptance of any risk.${withRefs ? ` ${e(ATTACK_ATTRIBUTION)}` : ""}</div>
</body></html>`;
}

/** The owner's Agency branding, when their plan grants it and they've set a logo or name. */
export async function loadReportBranding(admin: SupabaseClient, owner: string): Promise<ReportBranding | undefined> {
  const { data } = await admin.from("subscriptions").select("plan, status, brand_logo_url, brand_name").eq("owner", owner).maybeSingle();
  const sub = data as { plan: string | null; status: string | null; brand_logo_url: string | null; brand_name: string | null } | null;
  if (!sub || !subscriptionGrants(sub, "agency") || !(sub.brand_logo_url || sub.brand_name)) return undefined;
  return { logoUrl: sub.brand_logo_url ?? undefined, name: sub.brand_name ?? undefined };
}

export type EngagementReportForPdf = EngagementPdfInput & { owner: string; engagementId: string };

const ITEM_COLUMNS = "host, check_id, severity, title, priority, outcome, exploitability_band, evidence, business_impact, remediation, analyst_note, attack_refs, retest_status, retested_at";

/** The report, its engagement, scope and included items; null when there's no such report. Throws on a read error. */
export async function loadEngagementReportForPdf(admin: SupabaseClient, reportId: string): Promise<EngagementReportForPdf | null> {
  const { data: report, error } = await admin.from("engagement_reports").select("engagement_id, owner, status, summary, published_at, acknowledged_at").eq("id", reportId).maybeSingle();
  if (error) throw new Error(error.message);
  if (!report) return null;
  const r = report as { engagement_id: string; owner: string; status: ReportStatus; summary: string; published_at: string | null; acknowledged_at: string | null };
  const [engagement, scope, items] = await Promise.all([
    admin.from("engagements").select("reference, customer_name, window_start, window_end, roe_document_ref, roe_signed_at").eq("id", r.engagement_id).maybeSingle(),
    admin.from("engagement_scope_hosts").select("host, included").eq("engagement_id", r.engagement_id).is("removed_at", null),
    admin.from("engagement_report_items").select(ITEM_COLUMNS).eq("report_id", reportId).eq("included", true).order("priority", { ascending: true }),
  ]);
  for (const res of [engagement, scope, items]) if (res.error) throw new Error(res.error.message);
  if (!engagement.data) return null;
  const hosts = (scope.data ?? []) as Array<{ host: string; included: boolean }>;
  return {
    owner: r.owner,
    engagementId: r.engagement_id,
    engagement: engagement.data as EngagementPdfInput["engagement"],
    report: { status: r.status, summary: r.summary, published_at: r.published_at, acknowledged_at: r.acknowledged_at },
    items: ((items.data ?? []) as EngagementPdfItem[]).map((i) => ({ ...i, attack_refs: Array.isArray(i.attack_refs) ? i.attack_refs : [] })),
    inScope: hosts.filter((h) => h.included).map((h) => h.host).sort(),
    outOfScope: hosts.filter((h) => !h.included).map((h) => h.host).sort(),
  };
}

/** "security-testing-report-ref-2026-01.pdf": the reference, filename-safe. */
export function engagementPdfFileName(reference: string): string {
  const slug = reference.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60);
  return `security-testing-report${slug ? `-${slug}` : ""}.pdf`;
}
