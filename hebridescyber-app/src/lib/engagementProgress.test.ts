// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { describe, expect, it } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { canRecordProgress, importScanActivity, importScanFindings, loadActivity, loadCustomerProgress, loadLiveFindings, loadReportStatus, mergeLiveFindings, saveCoverage, type LiveFinding } from "./engagementProgress";
import type { DraftEngagementItem } from "./engagementReports";

const ENG = { id: "e1", owner: "o1", window_start: "2026-12-01T00:00:00Z", window_end: "2026-12-14T00:00:00Z" };
const client = (db: ReturnType<typeof fakeDb>) => db as unknown as SupabaseClient;

const live = (over: Partial<LiveFinding>): LiveFinding => ({
  id: "f1",
  source: "scan",
  host: "a.example",
  check_id: "headers.hsts",
  area: "CONF",
  severity: "medium",
  cvss_vector: null,
  title: "T",
  evidence: "E",
  business_impact: "B",
  remediation: "R",
  attack_refs: [],
  cve_ids: [],
  status: "confirmed",
  withdrawn_reason: null,
  scan_id: "s1",
  found_at: "2026-12-02T00:00:00Z",
  confirmed_at: "2026-12-03T00:00:00Z",
  updated_at: "2026-12-03T00:00:00Z", evidence_sha256: null, evidence_shown_sha256: null, evidence_changed_at: null,
  ...over,
});
const row = (over: Partial<LiveFinding>) => ({ engagement_id: "e1", owner: "o1", created_by: "admin-1", ...live(over) });

const scans = () =>
  fakeDb(
    {
      engagement_scope_hosts: [
        { engagement_id: "e1", host: "a.example", included: true, removed_at: null },
        { engagement_id: "e1", host: "b.example", included: false, removed_at: null },
      ],
      scans: [
        { id: "s1", owner: "o1", status: "completed", target_url: "https://a.example/", created_at: "2026-12-02T09:00:00Z", started_at: "2026-12-02T09:01:00Z", completed_at: "2026-12-02T09:20:00Z" },
        { id: "s2", owner: "o1", status: "completed", target_url: "https://b.example/", created_at: "2026-12-02T09:00:00Z" },
        { id: "s3", owner: "o1", status: "completed", target_url: "https://a.example/", created_at: "2026-12-20T09:00:00Z" },
        { id: "s4", owner: "o1", status: "completed", target_url: "https://a.example/", created_at: "2026-12-03T09:00:00Z", started_at: null, completed_at: null },
      ],
      scan_results: [{ scan_id: "s1", findings: [{ checkId: "headers.hsts", severity: "medium", title: "Missing HSTS", detail: "No header", remediation: "Add it" }] }],
    },
    { engagement_findings: { status: "draft", evidence: "", business_impact: "", remediation: "", attack_refs: [] }, engagement_activity: { shared_at: null, response: null } },
  );

describe("importScanFindings", () => {
  it("brings in the window's scan findings for in-scope systems as drafts", async () => {
    const db = scans();
    expect(await importScanFindings(client(db), ENG, "admin-1")).toEqual({ ok: true, data: { added: 1, leftOut: 0 } });
    expect(db.tables.engagement_findings).toMatchObject([{ host: "a.example", check_id: "headers.hsts", status: "draft", source: "scan", owner: "o1", evidence: "No header" }]);
  });

  it("never undoes an edit when run again", async () => {
    const db = scans();
    await importScanFindings(client(db), ENG, "admin-1");
    Object.assign(db.tables.engagement_findings[0], { title: "Edited", status: "confirmed" });
    expect(await importScanFindings(client(db), ENG, "admin-1")).toEqual({ ok: true, data: { added: 0, leftOut: 0 } });
    expect(db.tables.engagement_findings).toMatchObject([{ title: "Edited", status: "confirmed" }]);
  });

  it("reports a failed read or write, never an empty import", async () => {
    const read = scans();
    read.failing.scans = { message: "down" };
    expect(await importScanFindings(client(read), ENG, "a")).toMatchObject({ ok: false, error: { message: "down" } });
    const write = scans();
    write.failing.engagement_findings = { message: "full" };
    expect(await importScanFindings(client(write), ENG, "a")).toMatchObject({ ok: false, error: { message: "full" } });
  });
});

describe("importScanActivity", () => {
  it("logs each in-scope scan in the window once, unshared, with its real times", async () => {
    const db = scans();
    expect(await importScanActivity(client(db), ENG, "admin-1")).toEqual({ ok: true, data: { added: 2, leftOut: 0 } });
    expect(await importScanActivity(client(db), ENG, "admin-1")).toEqual({ ok: true, data: { added: 0, leftOut: 0 } });
    expect(db.tables.engagement_activity).toMatchObject([
      { scan_id: "s1", host: "a.example", started_at: "2026-12-02T09:01:00Z", ended_at: "2026-12-02T09:20:00Z", shared_at: null },
      { scan_id: "s4", started_at: "2026-12-03T09:00:00Z", ended_at: null },
    ]);
  });

  it("does nothing without scans, and reports failures", async () => {
    const empty = scans();
    empty.tables.scans = [];
    expect(await importScanActivity(client(empty), ENG, "a")).toEqual({ ok: true, data: { added: 0, leftOut: 0 } });
    expect(await importScanFindings(client(empty), ENG, "a")).toEqual({ ok: true, data: { added: 0, leftOut: 0 } });
    const down = scans();
    down.failing.engagement_scope_hosts = { message: "down" };
    expect(await importScanActivity(client(down), ENG, "a")).toMatchObject({ ok: false });
    const full = scans();
    full.failing.engagement_activity = { message: "full" };
    expect(await importScanActivity(client(full), ENG, "a")).toMatchObject({ ok: false });
  });
});

describe("loadCustomerProgress", () => {
  const seeded = () =>
    fakeDb({
      engagement_coverage: [
        { engagement_id: "e1", area: "ATHN", status: "in_progress", note: "our own note" },
        { engagement_id: "e1", area: "APIT", status: "not_applicable", note: "There is no API" },
      ],
      engagement_findings: [
        row({ id: "draft", status: "draft", title: "Secret draft" }),
        row({ id: "ok", check_id: "x", severity: "low" }),
        row({ id: "worse", check_id: "y", severity: "critical" }),
        row({ id: "gone", check_id: "z", status: "withdrawn", withdrawn_reason: "Not real", evidence: "stale" }),
        { ...row({ id: "other" }), engagement_id: "e2" },
      ],
      engagement_activity: [
        { id: "a1", engagement_id: "e1", started_at: "2026-12-02T09:00:00Z", shared_at: "2026-12-05T00:00:00Z", response: "alerted", noticed_at: "2026-12-02T09:30:00Z", created_by: "admin-1", scan_id: "s1" },
        { id: "a2", engagement_id: "e1", started_at: "2026-12-02T10:00:00Z", shared_at: null, response: null },
      ],
    });

  it("never includes a draft, an unshared log entry, another engagement, or who did what", async () => {
    const got = await loadCustomerProgress(client(seeded()), ENG);
    if (!got.ok) throw new Error("expected data");
    expect(got.data.findings.map((f) => f.id)).toEqual(["worse", "gone", "ok"]);
    expect(got.data.activity.map((a) => a.id)).toEqual(["a1"]);
    const text = JSON.stringify(got.data);
    for (const hidden of ["Secret draft", "admin-1", "our own note", "scan_id", "check_id"]) expect(text).not.toContain(hidden);
  });

  it("shows why an area doesn't apply, and only the reason for a withdrawn finding", async () => {
    const got = await loadCustomerProgress(client(seeded()), ENG);
    if (!got.ok) throw new Error("expected data");
    expect(got.data.coverage.find((c) => c.area === "APIT")?.note).toBe("There is no API");
    expect(got.data.findings.find((f) => f.id === "gone")).toMatchObject({ withdrawn_reason: "Not real", evidence: "" });
    expect(got.data.defence).toMatchObject({ shared: 1, noticedPercent: 100, medianMinutesToNotice: 30 });
  });

  it.each(["engagement_coverage", "engagement_findings", "engagement_activity"])("fails when %s can't be read", async (table) => {
    const db = seeded();
    db.failing[table] = { message: "down" };
    expect(await loadCustomerProgress(client(db), ENG)).toMatchObject({ ok: false });
  });

  it("gives the analyst everything", async () => {
    const db = client(seeded());
    const findings = await loadLiveFindings(db, "e1", "analyst");
    const activity = await loadActivity(db, "e1", "analyst");
    expect(findings.ok && findings.data).toHaveLength(4);
    expect(activity.ok && activity.data).toHaveLength(2);
  });
});

describe("saveCoverage and loadReportStatus", () => {
  it("updates an area in place", async () => {
    const db = fakeDb();
    await saveCoverage(client(db), "e1", "admin-1", [{ area: "ATHN", status: "in_progress", note: "" }]);
    await saveCoverage(client(db), "e1", "admin-1", [{ area: "ATHN", status: "done", note: "" }]);
    expect(db.tables.engagement_coverage).toHaveLength(1);
    expect(db.tables.engagement_coverage[0]).toMatchObject({ status: "done", updated_by: "admin-1" });
    db.failing.engagement_coverage = { message: "down" };
    expect(await saveCoverage(client(db), "e1", "a", [])).toMatchObject({ ok: false });
  });

  it("knows whether there is a report", async () => {
    const db = fakeDb({ engagement_reports: [{ engagement_id: "e1", status: "published" }] });
    expect(await loadReportStatus(client(db), "e1")).toEqual({ ok: true, data: "published" });
    expect(await loadReportStatus(client(db), "e2")).toEqual({ ok: true, data: null });
    db.failing.engagement_reports = { message: "down" };
    expect(await loadReportStatus(client(db), "e1")).toMatchObject({ ok: false });
  });
});

describe("mergeLiveFindings", () => {
  const item = (check_id: string, over: Partial<DraftEngagementItem> = {}): DraftEngagementItem => ({
    host: "a.example",
    check_id,
    severity: "high",
    title: check_id,
    included: true,
    priority: 1,
    outcome: "not_tested",
    exploitability_band: "likely",
    evidence: "",
    business_impact: "",
    remediation: "",
    analyst_note: "",
    attack_refs: [],
    retest_status: "not_retested",
    scan_id: "s1",
    found_at: "2026-12-02T00:00:00Z",
    ...over,
  });

  it("puts confirmed findings first with the analyst's wording, once each", () => {
    const { items } = mergeLiveFindings({ items: [item("other"), item("headers.hsts")], dropped: 0 }, [live({ title: "Analyst's title" }), live({ id: "m", source: "manual", check_id: "manual:1", scan_id: null, cvss_vector: "V" })]);
    expect(items.map((i) => [i.priority, i.title, i.outcome])).toEqual([
      [1, "Analyst's title", "confirmed"],
      [2, "T", "confirmed"],
      [3, "other", "not_tested"],
    ]);
    expect(items[0].exploitability_band).toBe("likely");
    expect(items[1]).toMatchObject({ scan_id: null, cvss_vector: "V", exploitability_band: null });
  });

  it("leaves out a ruled-out finding, and calls it a false positive only when it was one", () => {
    const ruled = (check_id: string, rule_out_reason: LiveFinding["rule_out_reason"]) => live({ check_id, status: "ruled_out", rule_out_reason });
    const { items } = mergeLiveFindings({ items: [item("a"), item("b")], dropped: 0 }, [ruled("a", "false_alarm"), ruled("b", "duplicate")]);
    expect(items.map((i) => [i.check_id, i.included, i.outcome])).toEqual([["a", false, "false_positive"], ["b", false, "not_confirmed"]]);
  });

  it("leaves a withdrawn finding out as a false positive, and ignores drafts", () => {
    const { items } = mergeLiveFindings({ items: [item("headers.hsts"), item("d")], dropped: 0 }, [live({ status: "withdrawn" }), live({ check_id: "d", status: "draft", title: "Draft title" })]);
    expect(items).toMatchObject([{ check_id: "headers.hsts", included: false, outcome: "false_positive" }, { check_id: "d", title: "d", included: true }]);
  });

  it("keeps to the limit and says what it dropped", () => {
    const many = Array.from({ length: 200 }, (_, i) => item(`c${i}`));
    const merged = mergeLiveFindings({ items: many, dropped: 3 }, [live({})]);
    expect(merged.items).toHaveLength(200);
    expect(merged.items[0].check_id).toBe("headers.hsts");
    expect(merged.dropped).toBe(4);
  });
});

it("records only between testing starting and the engagement closing", () => {
  expect((["booked", "scoped", "authorised", "in_window", "reported", "closed", "aborted"] as const).filter(canRecordProgress)).toEqual(["in_window", "reported", "aborted"]);
});
