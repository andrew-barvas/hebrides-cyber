// The engagement report as data, for a customer's own tracker or GRC tool: the
// same published content as the PDF (engagementReportPdf.ts), field by field.
// Written out by hand so a column added to a table never reaches the file by
// itself. No internal ids, and no payload or steps to exploit anything. It
// names no supplier, as an Agency customer may pass it on under their brand.
import { speedRecordNames } from "./checkGaps";
import { scoreCvss } from "./cvss";
import { listOf } from "./engagementCoverage";
import { summariseDefence } from "./engagementDefence";
import { RELATED_CONTROLS_NOTE } from "./engagementReportRules";
import { engagementPdfFileName, type EngagementPdfInput } from "./engagementReportPdf";

/** Goes up when a field is removed or changes meaning, not when one is added. */
export const REPORT_JSON_VERSION = 1;

/** The limit, with what it left out, and what ran or was cut short when there was any. */
function speedLimit(perSecond: number, checks: readonly string[] | null | undefined) {
  const { notRun, unfinished, ran } = speedRecordNames(checks);
  return { requests_per_second: perSecond, checks_not_run: notRun, ...(ran.length ? { checks_run: ran } : {}), ...(unfinished.length ? { checks_not_finished: unfinished } : {}) };
}

export function engagementReportJson(input: EngagementPdfInput) {
  const { engagement: e, report } = input;
  const answered = (input.activity ?? []).filter((a) => a.response !== null);
  const defence = summariseDefence(input.activity ?? []);
  return {
    format: "security-testing-report",
    version: REPORT_JSON_VERSION,
    generated_at: (input.now ?? new Date()).toISOString(),
    note: "The results of authorised testing of the systems in scope during the agreed window: a point-in-time view, not a certification or an audit.",
    // Only in a download: a kept copy can't name itself.
    ...(input.keptVersion !== undefined ? { kept_version: input.keptVersion && { version: input.keptVersion.version, sha256: input.keptVersion.sha256, same_content: input.keptVersion.matches } } : {}),
    engagement: {
      reference: e.reference,
      customer_name: e.customer_name,
      window_start: e.window_start,
      window_end: e.window_end,
      rules_of_engagement: e.roe_document_ref,
      rules_signed_at: e.roe_signed_at,
      evidence_deleted_at: e.evidence_deleted_at ?? null,
    },
    report: { status: report.status, published_at: report.published_at, acknowledged_at: report.acknowledged_at, summary: report.summary },
    scope: {
      in_scope: input.inScope,
      out_of_scope: input.outOfScope,
      taken_out: (input.takenOut ?? []).map((t) => ({ host: t.host, at: t.at })),
      // Left out when there are none, so a copy kept before this field existed still matches.
      ...(input.scopeChanges?.length ? { changes: input.scopeChanges.map((c) => ({ host: c.host, change: c.change, at: c.at })) } : {}),
      ...(e.max_requests_per_second != null ? { speed_limit: speedLimit(e.max_requests_per_second, e.speed_checks_not_run) } : {}),
    },
    coverage: (input.coverage ?? []).map((c) => ({
      list: listOf(c.area),
      area: c.area,
      name: c.name,
      status: c.status,
      // Our own working notes stay with us; why an area does not apply is for the customer.
      note: c.status === "not_applicable" ? c.note : "",
      tests: c.tests ? { total: c.tests.total, done: c.tests.done, not_tested: c.tests.notTested, not_tested_reasons: c.tests.reasons } : null,
    })),
    // Left out of a report published before these were counted, so its kept copy still matches.
    ...(input.scannerResults ? { scanner_results: input.scannerResults } : {}),
    control_references_note: RELATED_CONTROLS_NOTE,
    findings: [...input.items]
      .sort((a, b) => a.priority - b.priority)
      .map((i) => {
        const cvss = i.cvss_vector ? scoreCvss(i.cvss_vector) : null;
        return {
          priority: i.priority,
          host: i.host,
          check_id: i.check_id,
          severity: i.severity,
          cvss: cvss ? { version: cvss.version, score: cvss.score, vector: cvss.vector } : null,
          title: i.title,
          // Left out when there are none, so a copy kept before this field existed still matches.
          ...(i.cve_ids?.length ? { cves: i.cve_ids } : {}),
          outcome: i.outcome,
          exploitability: i.exploitability_band,
          evidence: i.evidence,
          screenshots: (i.screenshots ?? []).map((s) => ({ caption: s.caption, sha256: s.sha256, added_at: s.created_at, deleted_at: s.deleted_at })),
          business_impact: i.business_impact,
          remediation: i.remediation,
          engineer_note: i.analyst_note,
          attack_references: i.attack_refs.map((r) => ({ id: r.id, name: r.name })),
          control_references: (i.control_refs ?? []).map((r) => ({ framework: r.framework, framework_name: r.framework_name, control: r.control })),
          retest: { status: i.retest_status, tested_at: i.retested_at, note: i.retest_note ?? "" },
        };
      }),
    defences:
      answered.length === 0
        ? null
        : {
            noticed: defence.noticed,
            scored: defence.scored,
            tests: answered.map((a) => ({ started_at: a.started_at, host: a.host, area: a.area, description: a.description, response: a.response, noticed_at: a.noticed_at })),
          },
  };
}

export const engagementJsonFileName = (reference: string) => engagementPdfFileName(reference).replace(/\.pdf$/, ".json");
