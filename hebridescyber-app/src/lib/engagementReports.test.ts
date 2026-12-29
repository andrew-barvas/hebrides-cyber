import { describe, expect, it } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import {
  EVIDENCE_DRAFT_CHARS,
  MAX_REPORT_ITEMS,
  canDraftReport,
  collectEngagementFindings,
  draftReportItems,
  draftReportSummary,
  loadEngagementFindings,
  publishProblem,
  rankCollected,
  type CollectedFinding,
  type ReportScan,
} from "./engagementReports";

const IN = new Set(["a.example", "b.example"]);

function scan(id: string, host: string, createdAt: string, findings: ReportScan["findings"]): ReportScan {
  return { id, host, createdAt, findings };
}

function collected(over: Partial<CollectedFinding> = {}): CollectedFinding {
  return {
    host: "a.example",
    checkId: "headers.hsts",
    severity: "medium",
    title: "Missing HSTS",
    detail: "No Strict-Transport-Security header",
    remediation: "Add the header",
    scanId: "s1",
    foundAt: "2026-12-01T10:00:00Z",
    band: null,
    hostLastScanAt: "2026-12-01T10:00:00Z",
    inHostLastScan: true,
    ...over,
  };
}

describe("collectEngagementFindings", () => {
  it("keeps the latest scan's copy of a finding", () => {
    const out = collectEngagementFindings(
      [
        scan("s1", "a.example", "2026-12-01T10:00:00Z", [{ checkId: "headers.hsts", severity: "medium", title: "Old title" }]),
        scan("s2", "a.example", "2026-12-02T10:00:00Z", [{ checkId: "headers.hsts", severity: "high", title: "New title" }]),
      ],
      IN,
    );
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ scanId: "s2", title: "New title", severity: "high", foundAt: "2026-12-02T10:00:00Z" });
  });

  it("drops hosts that aren't included and findings without a checkId", () => {
    const out = collectEngagementFindings(
      [
        scan("s1", "out.example", "2026-12-01T10:00:00Z", [{ checkId: "headers.hsts", severity: "high", title: "x" }]),
        scan("s2", "a.example", "2026-12-01T10:00:00Z", [{ severity: "high", title: "no id" }, { checkId: "dns.spf", severity: "low", title: "SPF" }]),
      ],
      IN,
    );
    expect(out.map((f) => `${f.host} ${f.checkId}`)).toEqual(["a.example dns.spf"]);
  });

  it("marks a finding the host's last scan in the window no longer reports", () => {
    const out = collectEngagementFindings(
      [
        scan("s1", "a.example", "2026-12-01T10:00:00Z", [{ checkId: "headers.hsts", severity: "medium", title: "HSTS" }]),
        scan("s2", "a.example", "2026-12-03T10:00:00Z", [{ checkId: "dns.spf", severity: "low", title: "SPF" }]),
      ],
      IN,
    );
    const hsts = out.find((f) => f.checkId === "headers.hsts")!;
    expect(hsts).toMatchObject({ inHostLastScan: false, hostLastScanAt: "2026-12-03T10:00:00Z", scanId: "s1" });
    expect(out.find((f) => f.checkId === "dns.spf")!.inHostLastScan).toBe(true);
  });

  it("reads the band and fix, and treats an unknown severity as info", () => {
    const [f] = collectEngagementFindings(
      [scan("s1", "a.example", "2026-12-01T10:00:00Z", [{ checkId: "x.y", severity: "weird", title: "t", remediation: "fix it", exploitabilityAssessment: { band: "likely" } }])],
      IN,
    );
    expect(f).toMatchObject({ severity: "info", remediation: "fix it", band: "likely" });
  });
});

describe("rankCollected", () => {
  it("ranks by exploitability band before severity", () => {
    const ranked = rankCollected([
      collected({ checkId: "c.critical", severity: "critical", band: null }),
      collected({ checkId: "r.low", severity: "low", band: "reproduced" }),
      collected({ checkId: "l.high", severity: "high", band: "likely" }),
      collected({ checkId: "l.critical", severity: "critical", band: "likely" }),
    ]);
    expect(ranked.map((f) => f.checkId)).toEqual(["r.low", "l.critical", "l.high", "c.critical"]);
  });
});

describe("draftReportItems", () => {
  it("leaves info findings out by default and numbers priorities from 1", () => {
    const { items } = draftReportItems([collected({ checkId: "a" }), collected({ checkId: "b", severity: "info" })]);
    expect(items.map((i) => [i.check_id, i.included, i.priority])).toEqual([
      ["a", true, 1],
      ["b", false, 2],
    ]);
  });

  it("pre-fills the outcome from the band", () => {
    const { items } = draftReportItems([
      collected({ checkId: "a", band: "reproduced" }),
      collected({ checkId: "b", band: "not_exploitable_as_observed" }),
      collected({ checkId: "c", band: "likely" }),
      collected({ checkId: "d", band: null }),
    ]);
    expect(items.map((i) => i.outcome)).toEqual(["confirmed", "not_confirmed", "not_tested", "not_tested"]);
  });

  it("cuts evidence to the draft limit, copies the fix, and starts retest at not_retested", () => {
    const { items } = draftReportItems([collected({ detail: "x".repeat(EVIDENCE_DRAFT_CHARS + 50) })]);
    expect(items[0].evidence).toHaveLength(EVIDENCE_DRAFT_CHARS);
    expect(items[0]).toMatchObject({ remediation: "Add the header", retest_status: "not_retested", business_impact: "", scan_id: "s1", found_at: "2026-12-01T10:00:00Z" });
  });

  it("hides a secret in the title and the fix as well as the evidence", () => {
    const { items } = draftReportItems([collected({ title: "Login accepts password=Winter2026", detail: "token=abc12345", remediation: `${"x".repeat(5970)} Change secret=Winter2026! now` })]);
    expect(JSON.stringify(items)).not.toMatch(/Winter|abc12345/);
    expect(items[0].title).toContain("[hidden: looks like a secret]");
    expect(items[0].remediation).toHaveLength(6000);
  });

  it("attaches ATT&CK references as id and name only", () => {
    const { items } = draftReportItems([collected({ checkId: "tls.cert-expired" })]);
    expect(items[0].attack_refs.length).toBeGreaterThan(0);
    expect(items[0].attack_refs[0].id).toBe("T1557");
    for (const ref of items[0].attack_refs) expect(Object.keys(ref).sort()).toEqual(["id", "name"]);
  });

  it("keeps at most the limit and reports how many were dropped", () => {
    const many = Array.from({ length: MAX_REPORT_ITEMS + 1 }, (_, n) => collected({ checkId: `c.${n}` }));
    const { items, dropped } = draftReportItems(many);
    expect(items).toHaveLength(MAX_REPORT_ITEMS);
    expect(dropped).toBe(1);
  });

  it("notes a finding not seen in the host's last scan, without marking it fixed", () => {
    const { items } = draftReportItems([collected({ inHostLastScan: false, hostLastScanAt: "2026-12-03T10:00:00Z" })]);
    expect(items[0].analyst_note).toBe("Not seen in the last scan of this host on 2026-12-03.");
    expect(items[0].retest_status).toBe("not_retested");
  });
});

describe("draftReportSummary", () => {
  it("says nothing was found when there are no items", () => {
    expect(draftReportSummary([], 2)).toBe("No findings were recorded on the 2 systems in scope during the testing window.");
  });

  it("counts the included findings by severity", () => {
    const { items } = draftReportItems([
      collected({ checkId: "a", severity: "high" }),
      collected({ checkId: "b", severity: "high" }),
      collected({ checkId: "c", severity: "low" }),
      collected({ checkId: "d", severity: "info" }),
    ]);
    expect(draftReportSummary(items, 1)).toBe("Testing of the 1 system in scope found 3 issues: 2 high and 1 low.");
  });
});

describe("canDraftReport and publishProblem", () => {
  it("allows a draft once testing has started", () => {
    for (const s of ["in_window", "reported", "closed", "aborted"] as const) expect(canDraftReport(s)).toBe(true);
    for (const s of ["booked", "scoped", "authorised"] as const) expect(canDraftReport(s)).toBe(false);
  });

  it("needs a finished engagement and a summary to publish", () => {
    expect(publishProblem("in_window", "Summary")).toMatch(/testing/i);
    expect(publishProblem("reported", "   ")).toMatch(/summary/i);
    expect(publishProblem("reported", "Summary")).toBeNull();
    expect(publishProblem("aborted", "Summary")).toBeNull();
  });
});

type Filter = [string, string, unknown];
function fakeDb(rows: Record<string, unknown[]>) {
  const calls: Array<{ table: string; filters: Filter[] }> = [];
  return {
    calls,
    db: {
      from(table: string) {
        const call = { table, filters: [] as Filter[] };
        calls.push(call);
        let window: [number, number] | null = null;
        const b: Record<string, unknown> = {};
        for (const op of ["select", "order"]) b[op] = () => b;
        b.limit = (n: number) => ((window = [0, n - 1]), b);
        b.range = (from: number, to: number) => ((window = [from, to]), b);
        for (const op of ["eq", "is", "gte", "lte", "in"]) b[op] = (col: string, val: unknown) => (call.filters.push([op, col, val]), b);
        b.then = (r: (v: unknown) => void) => {
          const all = rows[table] ?? [];
          return r({ data: window ? all.slice(window[0], window[1] + 1) : all, error: null });
        };
        return b;
      },
    } as unknown as SupabaseClient,
  };
}

describe("loadEngagementFindings", () => {
  const engagement = { id: "e1", owner: "o1", window_start: "2026-12-01T00:00:00Z", window_end: "2026-12-05T00:00:00Z" };

  it("reads completed scans of the owner inside the window, for included hosts still in scope", async () => {
    const { db, calls } = fakeDb({
      engagement_scope_hosts: [{ host: "a.example", included: true }],
      scans: [{ id: "s1", target_url: "https://a.example/", created_at: "2026-12-02T00:00:00Z" }, { id: "s2", target_url: "https://gone.example/", created_at: "2026-12-02T00:00:00Z" }],
      scan_results: [
        { scan_id: "s1", findings: [{ checkId: "headers.hsts", severity: "medium", title: "HSTS" }] },
        { scan_id: "s2", findings: [{ checkId: "headers.hsts", severity: "medium", title: "HSTS" }] },
      ],
    });
    const out = await loadEngagementFindings(db, engagement);
    expect(out).toMatchObject({ ok: true, includedHosts: ["a.example"] });
    if (out.ok) expect(out.findings.map((f) => f.host)).toEqual(["a.example"]);
    const scope = calls.find((c) => c.table === "engagement_scope_hosts")!.filters;
    expect(scope).toEqual(expect.arrayContaining([["eq", "engagement_id", "e1"], ["is", "removed_at", null]]));
    const scans = calls.find((c) => c.table === "scans")!.filters;
    expect(scans).toEqual(
      expect.arrayContaining([["eq", "owner", "o1"], ["eq", "status", "completed"], ["gte", "created_at", engagement.window_start], ["lte", "created_at", engagement.window_end]]),
    );
  });

  it("keeps what was found on a system before it was taken out, and nothing from one that was left out", async () => {
    const scan = (id: string, host: string, day: number) => ({ id, target_url: `https://${host}/`, created_at: `2026-12-0${day}T00:00:00Z` });
    const found = (scan_id: string, checkId: string) => ({ scan_id, findings: [{ checkId, severity: "medium", title: checkId }] });
    const { db } = fakeDb({
      engagement_scope_hosts: [{ host: "a.example", included: false, taken_out_at: "2026-12-03T00:00:00Z" }, { host: "never.example", included: false, taken_out_at: null }],
      scans: [scan("s1", "a.example", 2), scan("s2", "a.example", 4), scan("s3", "never.example", 2)],
      scan_results: [found("s1", "before"), found("s2", "after"), found("s3", "never")],
    });
    const out = await loadEngagementFindings(db, engagement);
    expect(out).toMatchObject({ ok: true, includedHosts: ["a.example"] });
    expect(out.ok && out.findings.map((f) => f.checkId)).toEqual(["before"]);
  });

  it("counts only the time a system was in the test, when it joined part-way or was put back", async () => {
    const scan = (id: string, host: string, day: number) => ({ id, target_url: `https://${host}/`, created_at: `2026-12-0${day}T00:00:00Z` });
    const found = (scan_id: string, checkId: string) => ({ scan_id, findings: [{ checkId, severity: "medium", title: checkId }] });
    const { db } = fakeDb({
      engagement_scope_hosts: [
        { host: "new.example", included: true, joined_at: "2026-12-04T12:00:00Z", removed_at: null },
        { host: "brief.example", included: true, joined_at: "2026-12-02T12:00:00Z", removed_at: "2026-12-04T12:00:00Z" },
        { host: "brief.example", included: false, joined_at: "2026-12-02T12:00:00Z", taken_out_at: "2026-12-04T12:00:00Z", removed_at: null },
        { host: "back.example", included: true, joined_at: null, removed_at: "2026-12-02T12:00:00Z" },
        { host: "back.example", included: false, taken_out_at: "2026-12-02T12:00:00Z", removed_at: "2026-12-04T12:00:00Z" },
        { host: "back.example", included: true, joined_at: "2026-12-04T12:00:00Z", removed_at: null },
      ],
      scans: [scan("f1", "brief.example", 2), scan("f2", "brief.example", 3), scan("f3", "brief.example", 5), scan("n1", "new.example", 3), scan("n2", "new.example", 5), scan("b1", "back.example", 2), scan("b2", "back.example", 3), scan("b3", "back.example", 5)],
      scan_results: [found("f1", "f.early"), found("f2", "f.in"), found("f3", "f.late"), found("n1", "n.early"), found("n2", "n.after"), found("b1", "b.first"), found("b2", "b.while-out"), found("b3", "b.again")],
    });
    const out = await loadEngagementFindings(db, engagement);
    expect(out.ok && out.findings.map((f) => f.checkId).sort()).toEqual(["b.again", "b.first", "f.in", "n.after"]);
  });

  it("reads every scan in the window, not just the first thousand", async () => {
    const start = Date.parse(engagement.window_start);
    const scans = Array.from({ length: 1001 }, (_, n) => ({ id: `s${n}`, target_url: "https://a.example/", created_at: new Date(start + n * 60_000).toISOString() }));
    const { db } = fakeDb({
      engagement_scope_hosts: [{ host: "a.example", included: true }],
      scans,
      scan_results: [{ scan_id: "s1000", findings: [{ checkId: "late.finding", severity: "high", title: "Found on the last day" }] }],
    });
    const out = await loadEngagementFindings(db, engagement);
    expect(out.ok && out.findings.map((f) => f.checkId)).toEqual(["late.finding"]);
  });

  it("refuses an engagement with no window", async () => {
    const { db } = fakeDb({});
    expect(await loadEngagementFindings(db, { ...engagement, window_end: null })).toEqual({ ok: false, error: "This engagement has no testing window set." });
  });
});
