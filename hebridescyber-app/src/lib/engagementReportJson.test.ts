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
    const four = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
    expect(engagementReportJson(input({ items: [item({ cvss_vector: four })] })).findings[0].cvss).toEqual({ version: "4.0", score: 9.3, vector: four });
    expect(out.findings[0].retest).toEqual({ status: "fixed", tested_at: "2026-12-20", note: "Header present" });
    expect(out.coverage).toHaveLength(12);
    expect(out.coverage![0]).toMatchObject({ list: "web", area: "INFO", tests: null });
    const counted = engagementReportJson(input({ coverage: fullCoverage([]).map((c) => ({ ...c, tests: { total: 4, done: 3, notTested: 1, reasons: ["No account"] } })) }));
    const noted = engagementReportJson(input({ coverage: fullCoverage([{ area: "ATHN", status: "done", note: "for us only" }, { area: "APIT", status: "not_applicable", note: "There is no API" }]) }));
    expect(JSON.stringify(noted)).not.toContain("for us only");
    expect(noted.coverage.find((c) => c.area === "APIT")?.note).toBe("There is no API");
    expect(counted.coverage[0].tests).toEqual({ total: 4, done: 3, not_tested: 1, not_tested_reasons: ["No account"] });
    expect(out.defences).toBeNull();
    expect(out.scope).toEqual({ in_scope: ["a.example"], out_of_scope: ["old.example"], taken_out: [] });
    const slow = input();
    expect(engagementReportJson({ ...slow, engagement: { ...slow.engagement, max_requests_per_second: 5, speed_checks_not_run: ["nmap"] } }).scope.speed_limit).toEqual({ requests_per_second: 5, checks_not_run: ["Network services"] });
    const at = "2026-12-03T10:00:00Z";
    expect(engagementReportJson(input({ takenOut: [{ host: "out.example", at }] })).scope.taken_out).toEqual([{ host: "out.example", at }]);
    expect(engagementReportJson(input({ scopeChanges: [{ host: "new.example", change: "added", at }] })).scope.changes).toEqual([{ host: "new.example", change: "added", at }]);
  });

  it("gives each finding's related controls, and says what they aren't, in the same version of the format", () => {
    const control_refs = [{ framework: "owasp-top-10" as const, framework_name: "OWASP Top 10", control: "A01:2021 – Broken Access Control" }];
    const out = engagementReportJson(input({ items: [item({ control_refs }), item({ priority: 2 })] }));
    expect(out.version).toBe(1);
    expect(out.findings.map((f) => f.control_references)).toEqual([control_refs, []]);
    expect(out.control_references_note).toBe("Related controls, not an assessment against them.");
  });

  it("says which kept copy a download is, and nothing about it in the copy itself", () => {
    expect(engagementReportJson(input({ keptVersion: { version: 2, sha256: "abc", matches: false } }))).toMatchObject({ kept_version: { version: 2, sha256: "abc", same_content: false } });
    expect(engagementReportJson(input({ keptVersion: null }))).toMatchObject({ kept_version: null });
    expect(engagementReportJson(input())).not.toHaveProperty("kept_version");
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

const COUNTS = { total: 3, confirmed: 1, ruled_out: { false_alarm: 2, duplicate: 0, not_a_problem: 0, not_reproduced: 0 }, withdrawn: 0, information: 0, open: 0 };
it("gives what became of the scanner results, and has no such field on a report published before they were counted", () => {
  expect(engagementReportJson(input({ scannerResults: COUNTS })).scanner_results).toEqual(COUNTS);
  expect(engagementReportJson(input())).not.toHaveProperty("scanner_results");
  expect(engagementReportJson(input({ scannerResults: null }))).not.toHaveProperty("scanner_results");
});

it("says which checks ran under the speed limit and which it cut short, only when there are some", () => {
  const at = (speed_checks_not_run: string[]) => engagementReportJson(input({ engagement: { ...input().engagement, max_requests_per_second: 5, speed_checks_not_run } })).scope.speed_limit;
  expect(at(["nmap"])).toEqual({ requests_per_second: 5, checks_not_run: ["Network services"] });
  expect(at(["nmap", "ran:dalfox", "unfinished:sqlmap"])).toEqual({ requests_per_second: 5, checks_not_run: ["Network services"], checks_run: ["Cross-site scripting check"], checks_not_finished: ["Database injection check"] });
});
