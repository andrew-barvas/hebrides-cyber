import { PDFDocument } from "pdf-lib";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ListedExposure } from "./exposureList";
import { memoryDb, type MemoryDb } from "./testDb";

const list = vi.hoisted(() => ({ loadExposureList: vi.fn(), countExposures: vi.fn() }));
vi.mock("./exposureList", async (orig) => ({ ...(await orig<typeof import("./exposureList")>()), ...list }));
const cover = vi.hoisted(() => ({ loadCoverage: vi.fn() }));
vi.mock("./coverage", async (orig) => ({ ...(await orig<typeof import("./coverage")>()), ...cover }));

import { renderHtmlPdf } from "../htmlPdf";
import { JUSTIFICATION_LABELS } from "./vexJustifications";
import { COULDNT_CHECK, CSV_COLUMNS, DEFAULT_SECTIONS, gatherThreatReport, headline, parseSections, REPORT_SECTIONS, threatReportCsv, threatReportHtml, threatReportJson, type ThreatReportData } from "./reportBuilder";

const NOW = new Date("2026-12-17T12:00:00.000Z");
const OWNER = "o1", DEV = "u-dev", OTHER = "u-other";

function listed(n: number, over: Partial<ListedExposure> = {}): ListedExposure {
  return {
    id: `e${n}`,
    asset: { kind: "web_host", kindLabel: "Website", label: `s${n}.example.test` },
    verdict: "exposed",
    verdictLabel: "Exposed",
    confidence: "high",
    confidenceLabel: "High",
    confidenceText: "",
    reason: "version_in_range",
    reasonText: "",
    caveat: null,
    evidence: {} as ListedExposure["evidence"],
    status: "open",
    statusLabel: "Open",
    firstSeenAt: "2026-12-01T00:00:00.000Z",
    lastCheckedAt: "2026-12-16T00:00:00.000Z",
    lastChangedAt: "2026-12-01T00:00:00.000Z",
    checkError: null,
    threat: { slug: "big-bug", name: "Big bug", severity: "critical", kev: true, epss: 0.5 },
    assetId: `a${n}`,
    priority: { score: 90 - (n % 50), reason: "" },
    workStatus: "open",
    workStatusLabel: "Open",
    mitigated: false,
    awaitingApproval: false,
    assignee: null,
    dueAt: "2026-12-29T00:00:00.000Z",
    overdue: false,
    context: { criticality: "normal", environment: null, tags: [] },
    ...over,
  } as ListedExposure;
}

const SNAPSHOT = {
  schema: 1, publishedAt: "2026-12-01T00:00:00Z", changeNote: null, slug: "big-bug", name: "Big bug", severity: "critical", summary: "", affectedText: "", fixText: "", mitigationText: null, blogSlug: null, disclosedAt: null, rules: [], safeChecks: [], guidance: { fix: [], afterPatch: [] },
  sources: [{ kind: "vendor", url: "https://vendor.example/advisory", title: "Vendor <advisory>", retrievedAt: "2026-12-01" }],
};
let db: MemoryDb;
let rows: ListedExposure[];
beforeEach(() => {
  rows = [
    listed(1, { overdue: true, assignee: DEV }),
    listed(2, { status: "risk_accepted", statusLabel: "Risk accepted", workStatus: "accepted_risk" }),
    listed(3, { status: "not_affected", statusLabel: "Not affected (approved statement)", workStatus: "not_applicable" }),
    listed(4, { mitigated: true, workStatus: "mitigated" }),
    listed(5, { verdict: "error", verdictLabel: "Couldn't check" }),
    listed(6, { status: "verified_fixed", statusLabel: "Verified fixed", workStatus: "resolved", verdict: "not_seen", verdictLabel: "Not seen", threat: { slug: "old-bug", name: "=cmd|' /C calc'!A0", severity: "high", kev: false, epss: null } }),
  ];
  list.loadExposureList.mockReset().mockImplementation(async (_s, _scope, input: { cursor?: string | null; limit?: number }) => {
    const start = input.cursor ? Number(input.cursor) : 0;
    const page = rows.slice(start, start + (input.limit ?? 100));
    const next = start + page.length < rows.length ? String(start + page.length) : null;
    return { ok: true, exposures: page, nextCursor: next };
  });
  list.countExposures.mockReset().mockImplementation(async () => rows.length);
  cover.loadCoverage.mockReset().mockResolvedValue({ complete: true, gaps: [{ kind: "sites", total: 1, items: [{ label: "old.example.test", lastSeenAt: null }] }, { kind: "devices", total: null, items: [] }] });
  db = memoryDb({
    users: [{ id: OWNER, email: "owner@example.test" }, { id: DEV, email: "dev@example.test" }, { id: OTHER, email: "other@example.test" }],
    teams: [{ id: "team", owner_id: OWNER }],
    team_members: [{ team_id: "team", user_id: DEV, role: "developer" }],
    saved_views: [
      { id: "v-shared", owner: OWNER, created_by: OTHER, scope: "threat_exposures", name: "Production", shared: true, is_default: false, filters: { environment: ["production"], assignee: "me" }, sort: "due", group_by: null, columns: [], updated_at: "x" },
      { id: "v-private", owner: OWNER, created_by: OTHER, scope: "threat_exposures", name: "Mine", shared: false, is_default: false, filters: {}, sort: "priority", group_by: null, columns: [], updated_at: "x" },
      { id: "v-broken", owner: OWNER, created_by: DEV, scope: "threat_exposures", name: "Old", shared: false, is_default: false, filters: { verdict: ["nonsense"] }, sort: "priority", group_by: null, columns: [], updated_at: "x" },
    ],
    account_tags: [],
    threats: [{ id: "t1", slug: "big-bug", current_version: 2 }],
    threat_versions: [1, 2].map((version) => ({ threat_id: "t1", version, snapshot: { ...SNAPSHOT, version, cves: version === 2 ? ["CVE-2026-1111", "CVE-2026-2222"] : ["CVE-2026-0001"] } })),
    threat_risk_acceptances: [
      { id: "r1", owner: OWNER, exposure_id: "e2", kind: "accept_risk", vex_justification: null, vex_detail: null, requester: DEV, reason: "Vendor fix due in January.", requested_at: "x", requested_until: "2027-01-10T00:00:00Z", decision: "approved", approver: OWNER, decided_at: "2026-12-10T00:00:00Z", decision_note: null, self_approved: false, expires_at: "2027-01-10T00:00:00Z", expired_at: null },
      { id: "r2", owner: OWNER, exposure_id: "e3", kind: "not_affected", vex_justification: "component_not_present", vex_detail: "Not installed on this host.", requester: OWNER, reason: "Not installed on this host.", requested_at: "x", requested_until: "x", decision: "approved", approver: DEV, decided_at: "2026-12-11T00:00:00Z", decision_note: null, self_approved: false, expires_at: null, expired_at: null },
    ],
    threat_exposure_mitigations: [{ id: "m1", owner: OWNER, exposure_id: "e4", description: "Blocked at the firewall.", recorded_by: DEV, recorded_at: "2026-12-12T00:00:00Z", removed_at: null, removed_by: null }],
    threat_exposure_events: [
      { id: 1, exposure_id: "e6", owner: OWNER, at: "2026-11-01T00:00:00Z", kind: "opened", to_value: "open" },
      { id: 2, exposure_id: "e6", owner: OWNER, at: "2026-11-05T00:00:00Z", kind: "verified", to_value: "verified_fixed" },
    ],
  });
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
});

const gather = (over: Partial<Parameters<typeof gatherThreatReport>[1]> = {}) =>
  gatherThreatReport(db.client, { ownerId: OWNER, viewerId: DEV, role: "developer", viewId: "v-shared", sections: [...REPORT_SECTIONS], now: NOW, ...over });
const data = async (over: Partial<Parameters<typeof gatherThreatReport>[1]> = {}): Promise<ThreatReportData> => {
  const r = await gather(over);
  if (!r.ok) throw new Error(r.error);
  return r.data;
};

describe("gatherThreatReport", () => {
  it("reads the view's rows as the person it's for", async () => {
    const d = await data();
    expect(list.loadExposureList.mock.calls[0][1]).toMatchObject({ ownerId: OWNER, viewerId: DEV });
    expect(list.loadExposureList.mock.calls[0][2]).toMatchObject({ filters: { environment: ["production"], assignee: "me" }, sort: "due" });
    expect(d.view).toMatchObject({ id: "v-shared", name: "Production" });
    expect(d.view!.filters.join(" ")).toContain("Production");
    expect(d.rows.map((r) => r.id)).toEqual(["e1", "e2", "e3", "e4", "e5", "e6"]);
    expect(d).toMatchObject({ total: 6, truncated: false });
  });

  it("never reads a view the person couldn't open, or one that no longer makes sense", async () => {
    expect(await gather({ viewId: "v-private" })).toMatchObject({ ok: false, status: 404, code: "view_missing" });
    expect(await gather({ viewId: "v-gone" })).toMatchObject({ ok: false, status: 404, code: "view_missing" });
    expect(await gather({ viewId: "v-broken" })).toMatchObject({ ok: false, status: 409, code: "view_broken" });
    expect(list.loadExposureList).not.toHaveBeenCalled();
  });

  it("with no view, reads every exposure on the account", async () => {
    const d = await data({ viewId: null });
    expect(d.view).toBeNull();
    expect(list.loadExposureList.mock.calls[0][2]).toMatchObject({ filters: {}, sort: "priority" });
  });

  it("stops at its row limit, says so, and counts the rest", async () => {
    rows = Array.from({ length: 250 }, (_, i) => listed(i + 10));
    const d = await data({ rowMax: 120 });
    expect(d).toMatchObject({ truncated: true, total: 250 });
    expect(d.rows).toHaveLength(120);
    // A capped view has no trends rather than wrong ones.
    expect(d.trends).toBeNull();
    list.countExposures.mockResolvedValueOnce(null);
    expect((await data({ rowMax: 120 })).total).toBeNull();
  });

  it("a list that can't be read fails the report rather than printing nothing", async () => {
    list.loadExposureList.mockResolvedValueOnce({ ok: false, status: 500, error: "boom" });
    expect(await gather()).toMatchObject({ ok: false, status: 500 });
    list.loadExposureList.mockResolvedValueOnce({ ok: false, status: 503, error: "not yet" });
    expect(await gather()).toMatchObject({ ok: false, status: 503 });
  });

  it("names who asked and who approved each accepted risk and statement", async () => {
    const d = await data();
    expect(d.approvals).toEqual([
      expect.objectContaining({ exposureId: "e2", kind: "accept_risk", requester: "dev@example.test", approver: "owner@example.test", until: "2027-01-10T00:00:00Z" }),
      expect.objectContaining({ exposureId: "e3", kind: "not_affected", justification: JUSTIFICATION_LABELS.component_not_present, requester: "owner@example.test", approver: "dev@example.test", until: null }),
    ]);
    expect(d.mitigations).toEqual([expect.objectContaining({ exposureId: "e4", description: "Blocked at the firewall.", by: "dev@example.test" })]);
  });

  it("a part that can't be read is null, never empty", async () => {
    db.fail({ table: "threat_risk_acceptances", op: "select", message: "boom", once: true });
    db.fail({ table: "threat_exposure_mitigations", op: "select", message: "boom", once: true });
    db.fail({ table: "threat_exposure_events", op: "select", message: "boom", once: true });
    cover.loadCoverage.mockRejectedValueOnce(new Error("boom"));
    const d = await data();
    expect([d.approvals, d.mitigations, d.trends, d.coverage]).toEqual([null, null, null, null]);
    const html = threatReportHtml(d, { accountLabel: "owner@example.test" });
    expect(html.split(COULDNT_CHECK.slice(0, 40)).length - 1).toBe(4);
  });

  it("reads only the parts asked for", async () => {
    const d = await data({ sections: ["headline"] });
    expect(d.approvals).toBeUndefined();
    expect(d.mitigations).toBeUndefined();
    expect(d.trends).toBeUndefined();
    expect(cover.loadCoverage).not.toHaveBeenCalled();
  });
});

describe("what it says", () => {
  it("counts each row once, and never an accepted risk, statement or mitigation as fixed", async () => {
    const h = headline(await data());
    expect(h).toMatchObject({ total: 6, exposed: 4, openExposed: 2, overdue: 1, acceptedRisk: 1, notAffected: 1, mitigated: 1, resolved: 1, couldntCheck: 1 });
  });

  it("the CSV has every row, a fixed header, and no formulas", async () => {
    const csv = threatReportCsv(await data());
    const lines = csv.trim().split("\r\n");
    expect(lines[0]).toBe(CSV_COLUMNS.join(","));
    expect(lines).toHaveLength(7);
    expect(lines[6].startsWith("'=cmd|")).toBe(true);
    expect(lines[1]).toContain("dev@example.test");
  });

  it("every format gives the CVEs in use now, the reason, the sources and the limits", async () => {
    rows[0] = listed(1, { reasonText: "Exposed: we saw Widget 1.2.", confidenceLabel: "High", priority: { score: 90, reason: "Exploited" } });
    const d = await data();
    const line = threatReportCsv(d).split("\r\n")[1];
    for (const has of ["CVE-2026-1111 ; CVE-2026-2222", "High", "Exposed: we saw Widget 1.2.", "0.5", "Exploited", "https://vendor.example/advisory"]) expect(line).toContain(has);
    expect(line).not.toContain("CVE-2026-0001");
    const j = threatReportJson(d);
    expect(j.exposures[0]).toMatchObject({ confidence: "high", reason: "Exposed: we saw Widget 1.2.", priority_reason: "Exploited", threat: { cves: ["CVE-2026-1111", "CVE-2026-2222"], epss: 0.5 } });
    expect(j.sources).toEqual({ "big-bug": [{ title: "Vendor <advisory>", url: "https://vendor.example/advisory", retrieved_at: "2026-12-01" }] });
    expect(j.limitations.join(" ")).toContain("isn't proof that it's absent");
    const html = threatReportHtml(d, { accountLabel: "x" });
    expect(html).toContain("CVE-2026-1111, CVE-2026-2222");
    expect(html).toContain("Vendor &lt;advisory&gt;");
    expect(html).toContain("How we worked this out, and its limits");
  });

  it("says the CVEs couldn't be read, never that there are none", async () => {
    for (const table of ["threats", "threat_versions"]) {
      db.fail({ table, op: "select", message: "boom", once: true });
      const d = await data();
      expect(d.facts).toBeNull();
      expect(threatReportCsv(d).split("\r\n")[1]).toContain("Couldn't check");
      expect(threatReportJson(d)).toMatchObject({ sources: null, exposures: expect.arrayContaining([expect.objectContaining({ threat: expect.objectContaining({ cves: null }) })]) });
      expect(threatReportHtml(d, { accountLabel: "x" })).toContain(COULDNT_CHECK.slice(0, 40));
    }
  });

  it("the JSON has the sections asked for, null where unread", async () => {
    const d = await data({ sections: ["headline", "approvals"] });
    const j = threatReportJson({ ...d, approvals: null });
    expect(Object.keys(j)).toEqual(expect.arrayContaining(["headline", "approvals", "exposures"]));
    expect(j).not.toHaveProperty("trends");
    expect(j.approvals).toBeNull();
    expect(j.exposures).toHaveLength(6);
  });

  it("the HTML says what accepted risks, statements and mitigations are, and escapes what it prints", async () => {
    const html = threatReportHtml(await data(), { accountLabel: "<owner>" });
    expect(html).toContain("&lt;owner&gt;");
    expect(html).toMatch(/Not affected: The affected product isn(&#39;|&#x27;|')t installed on this asset/);
    expect(html).toContain("None of them is a fix.");
    expect(html).toContain("Neither is a fix.");
    expect(html).not.toMatch(/<script/i);
  });

  it("parses the sections from a query string", () => {
    expect(parseSections(undefined)).toEqual(DEFAULT_SECTIONS);
    expect(parseSections("trends,headline,trends")).toEqual(["headline", "trends"]);
    expect(parseSections("headline,secret")).toBeNull();
    expect(parseSections(["headline"])).toBeNull();
  });
});

describe("the PDFs, without a browser", () => {
  const load = async (bytes: Buffer) => {
    expect(bytes.subarray(0, 5).toString("latin1")).toBe("%PDF-");
    return PDFDocument.load(new Uint8Array(bytes));
  };

  it("draws the full report, titled with its view", async () => {
    const doc = await load(await renderHtmlPdf(threatReportHtml(await data(), { accountLabel: "owner@example.test" })));
    expect(doc.getTitle()).toBe("Threat Watch report: Production");
    expect(doc.getPageCount()).toBeGreaterThanOrEqual(1);
  });

  it("the board summary is one page, however many rows the view has", async () => {
    rows = Array.from({ length: 400 }, (_, i) => listed(i + 10, { overdue: i % 3 === 0 }));
    const d = await data({ sections: ["board_summary"] });
    const doc = await load(await renderHtmlPdf(threatReportHtml(d, { accountLabel: "owner@example.test" })));
    expect(doc.getPageCount()).toBe(1);
  });

  it("a long list runs onto more pages and says how many more are in the CSV", async () => {
    rows = Array.from({ length: 400 }, (_, i) => listed(i + 10, { overdue: true }));
    const d = await data({ sections: ["overdue"] });
    const html = threatReportHtml(d, { accountLabel: "x" });
    expect(html).toContain("And 250 more, in the CSV.");
    expect((await load(await renderHtmlPdf(html))).getPageCount()).toBeGreaterThan(1);
  });
});
