import { describe, expect, it } from "vitest";
import type { ActivityEntry } from "./engagementProgress";
import { fullCoverage } from "./engagementCoverage";
import { engagementReportJson } from "./engagementReportJson";
import type { EngagementPdfInput, EngagementPdfItem } from "./engagementReportPdf";

const item = (over: Partial<EngagementPdfItem> = {}): EngagementPdfItem => ({
  host: "a.example", check_id: "headers.hsts", severity: "medium", title: "Missing HSTS", priority: 1, outcome: "confirmed", exploitability_band: "likely",
  evidence: "No header on /", business_impact: "Downgrade", remediation: "Send it", analyst_note: "", attack_refs: [], retest_status: "fixed", retested_at: "2026-12-20", retest_note: "Header present", ...over,
});
const activity = { id: "act-1", host: "a.example", area: null, kind: "manual", description: "Tried the login form", source_ip: "203.0.113.9", started_at: "2026-12-02T10:00:00Z", ended_at: null, shared_at: "2026-12-03", response: "alerted", noticed_at: "2026-12-02T10:05:00Z", response_note: "private words", responded_at: "2026-12-04" } as ActivityEntry;
const input = (over: Partial<EngagementPdfInput> = {}): EngagementPdfInput => ({
  engagement: { reference: "ENG-1", customer_name: "Acme", window_start: "2026-12-01", window_end: "2026-12-05", roe_document_ref: "RoE v2", roe_signed_at: "2026-11-28" },
  report: { status: "published", summary: "S", published_at: "2026-12-10", acknowledged_at: null },
  items: [], inScope: ["a.example"], outOfScope: ["old.example"], now: new Date("2026-12-24T00:00:00Z"), ...over,
});

describe("engagementReportJson", () => {
  it("lists findings in priority order, with score and retest", () => {
    const out = engagementReportJson(input({ items: [item({ priority: 2, title: "Second", cvss_vector: "nonsense" }), item({ cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" })], coverage: fullCoverage([]) }));
    expect(out.findings.map((f) => f.title)).toEqual(["Missing HSTS", "Second"]);
    expect(out.findings[0].cvss).toMatchObject({ version: "3.1", score: 9.8 });
    expect(out.findings[1].cvss).toBeNull();
    expect(out.findings[0].retest).toEqual({ status: "fixed", tested_at: "2026-12-20", note: "Header present" });
    expect(out.coverage).toHaveLength(12);
    expect(out.coverage![0]).toMatchObject({ list: "web", area: "INFO" });
    expect(out.defences).toBeNull();
    expect(out.scope).toEqual({ in_scope: ["a.example"], out_of_scope: ["old.example"] });
  });

  it("lists a screenshot's caption and fingerprint, never the picture", () => {
    const shot = { ...{ id: "s1", caption: "The order page", sha256: "a".repeat(64), width: 800, height: 600, created_at: "2026-12-04T00:00:00Z", deleted_at: null }, src: "data:image/jpeg;base64,AAAA" };
    const out = engagementReportJson(input({ items: [item({ screenshots: [shot] }), item({ priority: 2 })] }));
    expect(out.findings.map((f) => f.screenshots)).toEqual([[{ caption: "The order page", sha256: "a".repeat(64), added_at: shot.created_at, deleted_at: null }], []]);
  });

  it("carries only fields it names, so nothing internal slips in", () => {
    const text = JSON.stringify(engagementReportJson(input({ items: [{ ...item(), scan_id: "scan-secret" } as EngagementPdfItem], activity: [activity, { ...activity, response: null, description: "unanswered" }], branding: { name: "Island IT" } })));
    for (const hidden of ["scan-secret", "act-1", "203.0.113.9", "private words", "unanswered"]) expect(text).not.toContain(hidden);
    expect(text).not.toMatch(/hebrides/i);
    expect(text).toContain("Tried the login form");
  });
});
