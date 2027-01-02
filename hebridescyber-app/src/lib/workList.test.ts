import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const m = vi.hoisted(() => ({ view: vi.fn(), gate: vi.fn(), exposures: vi.fn(), people: vi.fn(), software: vi.fn(), lookalikes: vi.fn() }));
vi.mock("./otherWork", async (o) => ({ ...(await o<typeof import("./otherWork")>()), loadSoftwareWork: m.software, loadLookalikeWork: m.lookalikes }));
vi.mock("./findingsView", async (o) => ({ ...(await o<typeof import("./findingsView")>()), loadFindingsView: m.view }));
vi.mock("./planAccess", async (o) => ({ ...(await o<typeof import("./planAccess")>()), planGate: m.gate }));
vi.mock("./findingAssignments", async (o) => ({ ...(await o<typeof import("./findingAssignments")>()), loadAssignees: m.people }));
vi.mock("./threatWatch/exposureList", async (o) => ({ ...(await o<typeof import("./threatWatch/exposureList")>()), loadExposureList: m.exposures }));

import { createFakeDb, type FakeDb } from "./assetRegister/testFakeDb";
import type { FindingRow } from "./findingsView";
import { filterWork, loadTestFindings, loadWorkList, saveTestWork, workCounts, type WorkItem } from "./workList";

const NOW = new Date("2026-12-24T12:00:00Z");
const ME = "me";
const SAM = { id: "sam", email: "sam@example.test", role: "developer" };

const finding = (over: Partial<FindingRow> = {}): FindingRow =>
  ({ key: "shop.example c1", host: "shop.example", checkId: "c1", checkBase: "c1", category: "headers", severity: "high", title: "Scan finding", detail: null, firstSeenAt: "2026-12-01T00:00:00Z", ageDays: 3, slaState: null, slaDueAt: null, knownExploited: false, ransomware: false, epss: null, cvssScore: null, cveIds: [], scanId: "s1", triage: null, assignee: null, exploitabilityAssessment: null, source: "base", status: "open", statusSince: null, stillDetected: false, ...over }) as FindingRow;
const view = (rows: FindingRow[], over = {}) => ({ ok: true, data: { available: true, detailComplete: true, truncated: false, slaEnabled: true, rows, detailByHost: new Map(), ...over } });
const exposure = (over = {}) => ({ id: "e1", asset: { kind: "web_host", label: "vpn.example" }, status: "open", assignee: null, dueAt: "2026-12-20T00:00:00Z", overdue: true, threat: { slug: "big-one", name: "Big one", severity: "critical" }, priority: { score: 70, reason: "On CISA's list" }, ...over });

const item = (id: string, report: string, over = {}) => ({ id, report_id: report, host: "app.example", check_id: `x-${id}`, severity: "critical", title: `Test ${id}`, remediation: "Do this", business_impact: "Bad", included: true, outcome: "confirmed", retest_status: "not_retested", retested_at: null, ...over });
function seed(): FakeDb {
  return createFakeDb({
    monitored_targets: [],
    assets: [],
    ticket_links: [
      { id: "t1", owner: ME, target_host: "shop.example", check_id: "c1", exposure_id: null, issue_key: "SEC-1", issue_url: "https://j.test/SEC-1", closed_at: null },
      { id: "t2", owner: ME, target_host: "vpn.example", check_id: "z", exposure_id: "e1", issue_key: "SEC-2", issue_url: "https://j.test/SEC-2", closed_at: null },
    ],
    engagements: [{ id: "g1", owner: ME, reference: "HC-1" }, { id: "g2", owner: ME, reference: "HC-2" }, { id: "g9", owner: "other", reference: "HC-9" }],
    engagement_reports: [{ id: "r1", engagement_id: "g1", status: "published" }, { id: "r2", engagement_id: "g2", status: "draft" }, { id: "r9", engagement_id: "g9", status: "published" }],
    engagement_report_items: [
      item("i1", "r1"),
      item("i2", "r1", { retest_status: "fixed", retested_at: "2026-12-20T00:00:00Z" }),
      item("i3", "r1", { included: false }),
      item("i4", "r1", { outcome: "not_confirmed" }),
      item("i5", "r2"),
      item("i9", "r9"),
    ],
    engagement_findings: [
      // g1's report is published, so its report items count, not this working copy.
      { id: "f1", owner: ME, engagement_id: "g1", host: "app.example", check_id: "x-i1", severity: "critical", title: "Working copy", remediation: "", business_impact: "", status: "confirmed" },
      { id: "f2", owner: ME, engagement_id: "g2", host: "app.example", check_id: "x-f2", severity: "medium", title: "Confirmed early", remediation: "", business_impact: "", status: "confirmed" },
      { id: "f3", owner: ME, engagement_id: "g2", host: "app.example", check_id: "x-f3", severity: "high", title: "Our draft", remediation: "", business_impact: "", status: "draft" },
      { id: "f9", owner: "other", engagement_id: "g9", host: "app.example", check_id: "x-f9", severity: "high", title: "Theirs", remediation: "", business_impact: "", status: "confirmed" },
    ],
    engagement_finding_work: [],
  });
}
const load = (db: FakeDb) => loadWorkList(db.client, ME, NOW);

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  m.view.mockReset().mockResolvedValue(view([finding()]));
  m.gate.mockReset().mockResolvedValue("ok");
  m.software.mockReset().mockResolvedValue([]);
  m.lookalikes.mockReset().mockResolvedValue([]);
  m.people.mockReset().mockResolvedValue({ ok: true, assignees: [{ id: ME, email: "me@example.test", role: "owner" }, SAM] });
  m.exposures.mockReset().mockResolvedValue({ ok: true, exposures: [exposure()], nextCursor: null });
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("software parts and lookalike domains", () => {
  const other = (over = {}) => ({ kind: "software", subject: "s1", severity: "critical", knownExploited: true, title: "left-pad 1.0.0", host: "Web shop", advice: "", note: null, href: "/dashboard/threats/software", state: "open", fixFailed: false, returned: false, work: { assignee: SAM.id, due_on: "2026-12-01", issue_key: "SEC-3", issue_url: "https://j.test/SEC-3" }, ...over });
  it("are ranked with everything else, with their person, date and ticket", async () => {
    m.software.mockResolvedValue([other()]);
    m.lookalikes.mockResolvedValue([other({ kind: "lookalike", subject: "exmple.test", severity: "medium", knownExploited: false, work: null })]);
    const { items, complete } = await load(seed());
    const part = items.find((i) => i.product === "software");
    expect(part).toMatchObject({ id: "s1", assignee: { id: SAM.id }, overdue: true, ticket: { key: "SEC-3" }, state: "assigned", reason: expect.stringContaining("KEV listed") });
    const lookalike = items.find((i) => i.product === "lookalike")!;
    expect(part!.score).toBeGreaterThan(lookalike.score);
    expect(lookalike.assignee).toBeNull();
    expect(complete).toBe(true);
    expect(workCounts(items)).toMatchObject({ software: 1, lookalike: 1 });
    expect(filterWork(items, { view: "todo", product: "lookalike" }, ME)).toHaveLength(1);
  });

  it("are named when they couldn't be read", async () => {
    m.software.mockRejectedValue(new Error("down"));
    expect(await load(seed())).toMatchObject({ complete: false, couldNotCheck: ["software"] });
  });
});

describe("loadTestFindings", () => {
  it("takes confirmed findings from a published report, or from the live test before one, and only this account's", async () => {
    const found = await loadTestFindings(seed().client, ME);
    expect(found.map((f) => f.title).sort()).toEqual(["Confirmed early", "Test i1", "Test i2"]);
  });

  it("keeps who, when and the ticket when a finding moves from the live test into the report", async () => {
    const db = seed();
    await saveTestWork(db.client, { owner: ME, engagementId: "g1", host: "app.example", checkId: "x-i1", by: ME, change: { assignee: SAM.id, due_on: "2027-01-05" }, now: NOW });
    db.tables.engagement_reports[0].status = "draft";
    const early = (await loadTestFindings(db.client, ME)).find((f) => f.id === "f1");
    db.tables.engagement_reports[0].status = "published";
    const late = (await loadTestFindings(db.client, ME)).find((f) => f.id === "i1");
    expect(early?.work).toMatchObject({ assignee: SAM.id, due_on: "2027-01-05" });
    expect(late?.work).toEqual(early?.work);
  });

  it("changes only what it was asked to", async () => {
    const db = seed();
    const at = { owner: ME, engagementId: "g1", host: "app.example", checkId: "x-i1", by: ME, now: NOW };
    await saveTestWork(db.client, { ...at, change: { status: "in_progress" } });
    await saveTestWork(db.client, { ...at, change: { assignee: SAM.id }, now: new Date("2026-12-25T00:00:00Z") });
    expect(db.tables.engagement_finding_work).toHaveLength(1);
    expect(db.tables.engagement_finding_work[0]).toMatchObject({ status: "in_progress", status_at: NOW.toISOString(), assignee: SAM.id });
  });
});

describe("loadWorkList", () => {
  it("raises a scan finding's ticket from the scan that last saw it, not a newer one that didn't look", async () => {
    m.view.mockResolvedValue(view([finding({ scanId: "newest", seenScanId: "saw-it" })]));
    expect((await load(seed())).items.find((i) => i.product === "scan")).toMatchObject({ href: "/dashboard/scans/newest", ticketScanId: "saw-it" });
  });

  it("puts all three in one order, each with its state, person, date and ticket", async () => {
    const db = seed();
    m.view.mockResolvedValue(view([finding({ assignee: { id: SAM.id, email: SAM.email }, slaDueAt: "2027-01-01T00:00:00Z" })]));
    await saveTestWork(db.client, { owner: ME, engagementId: "g1", host: "app.example", checkId: "x-i1", by: ME, change: { assignee: SAM.id, due_on: "2026-12-23", issue_key: "SEC-3", issue_url: "https://j.test/SEC-3" }, now: NOW });
    const { items, complete, couldNotCheck } = await load(db);
    expect([complete, couldNotCheck]).toEqual([true, []]);
    expect(items.map((i) => [i.product, i.title])).toEqual([["threat", "Big one"], ["test", "Test i1"], ["scan", "Scan finding"], ["test", "Confirmed early"]]);
    expect(items.map((i) => i.ticket?.key ?? null)).toEqual(["SEC-2", "SEC-3", "SEC-1", null]);
    expect(items[1]).toMatchObject({ state: "assigned", assignee: { email: SAM.email }, dueAt: "2026-12-23", overdue: true, href: "/dashboard/engagements/g1" });
    expect(items[2]).toMatchObject({ state: "assigned", overdue: false });
    expect(items.every((i, n) => n === 0 || items[n - 1].score >= i.score)).toBe(true);
  });

  it("adds up: every product's count together is the whole list", async () => {
    const { items } = await load(seed());
    const counts = workCounts(items);
    expect(counts).toEqual({ total: 4, scan: 1, threat: 1, test: 2, software: 0, lookalike: 0, todo: 4, waiting: 0 });
    expect(counts.scan + counts.threat + counts.test + counts.software + counts.lookalike).toBe(counts.total);
  });

  it("lists a flaw once when the scanner and the tester both found it, as the tester's", async () => {
    m.view.mockResolvedValue(view([finding({ host: "app.example", checkId: "x-i1" })]));
    const { items } = await load(seed());
    expect(items.filter((i) => i.host === "app.example" && i.product === "scan")).toEqual([]);
    expect(items.filter((i) => i.title === "Test i1")).toHaveLength(1);
  });

  it("leaves a finding whose risk was accepted, the scanner's copy too, until the review date", async () => {
    m.view.mockResolvedValue(view([finding({ host: "app.example", checkId: "x-i1" })]));
    const db = seed();
    db.tables.engagement_risk_decisions = [{ id: "d1", owner: ME, engagement_id: "g1", host: "app.example", check_id: "x-i1", review_on: "2026-12-24", created_at: "2026-12-20T00:00:00Z", ended_at: null }];
    const titles = async (on: Date) => (await loadWorkList(db.client, ME, on)).items.filter((i) => i.host === "app.example").map((i) => i.title);
    expect(await titles(NOW)).toEqual(["Confirmed early"]);
    expect(await titles(new Date("2026-12-25T00:00:00Z"))).toEqual(["Test i1", "Confirmed early"]);
  });

  it("leaves a finding once a retest confirms the fix, and brings back one that failed", async () => {
    const db = seed();
    const at = { owner: ME, engagementId: "g1", host: "app.example", checkId: "x-i1", by: ME, now: NOW };
    await saveTestWork(db.client, { ...at, change: { status: "fixed" } });
    const state = async () => (await load(db)).items.find((i) => i.title === "Test i1")?.state;
    expect(await state()).toBe("fixed_unchecked");
    Object.assign(db.tables.engagement_report_items[0], { retest_status: "still_present", retested_at: "2026-12-26T00:00:00Z" });
    expect(await state()).toBe("in_progress");
    Object.assign(db.tables.engagement_report_items[0], { retest_status: "fixed" });
    expect(await state()).toBeUndefined();
  });

  it("puts back one a retest showed fixed when a later scan sees it again", async () => {
    const db = seed();
    db.tables.finding_lifecycle = [{ id: "l", owner: ME, target_host: "app.example", check_id: "x-i2", first_seen_at: "2026-12-22T00:00:00Z", last_seen_at: "2026-12-22T00:00:00Z", resolved_at: null }];
    expect((await load(db)).items.find((i) => i.title === "Test i2")).toMatchObject({ state: "open", returned: true, fixFailed: false });
    // Work done since it came back stands, though every scan sees it again until it is fixed.
    const work = { engagement_id: "g1", owner: ME, host: "app.example", check_id: "x-i2", assignee: null, due_on: "2026-12-01", issue_key: null, issue_url: null };
    const item = async () => (await load(db)).items.find((i) => i.title === "Test i2");
    db.tables.engagement_finding_work = [{ id: "w", ...work, status: "fixed", status_at: "2026-12-19T00:00:00Z", updated_at: "2026-12-19T00:00:00Z" }];
    expect(await item()).toMatchObject({ state: "open", dueAt: null, overdue: false, fixFailed: false });
    Object.assign(db.tables.finding_lifecycle[0], { last_seen_at: "2026-12-23T12:00:00Z" });
    Object.assign(db.tables.engagement_finding_work[0], { status: "in_progress", status_at: "2026-12-23T00:00:00Z", due_on: "2027-01-05", updated_at: "2026-12-23T00:00:00Z" });
    expect(await item()).toMatchObject({ state: "in_progress", dueAt: "2027-01-05" });
    Object.assign(db.tables.engagement_finding_work[0], { status: "fixed" });
    expect(await item()).toMatchObject({ state: "in_progress", fixFailed: true });
    Object.assign(db.tables.engagement_finding_work[0], { status_at: "2026-12-24T00:00:00Z" });
    expect(await item()).toMatchObject({ state: "fixed_unchecked", fixFailed: false });
    Object.assign(db.tables.finding_lifecycle[0], { resolved_at: "2026-12-23T00:00:00Z" });
    expect((await load(db)).items.some((i) => i.title === "Test i2")).toBe(false);
  });

  it("says when a scan or a retest found something we were told was fixed", async () => {
    const db = seed();
    m.view.mockResolvedValue(view([finding({ status: "awaiting_validation", stillDetected: true })]));
    await saveTestWork(db.client, { owner: ME, engagementId: "g1", host: "app.example", checkId: "x-i1", by: ME, change: { status: "fixed" }, now: NOW });
    Object.assign(db.tables.engagement_report_items[0], { retest_status: "still_present", retested_at: "2026-12-26T00:00:00Z" });
    const { items } = await load(db);
    expect(items.filter((i) => i.fixFailed).map((i) => i.title).sort()).toEqual(["Scan finding", "Test i1"]);
  });

  it("doesn't name someone who has left the account", async () => {
    const db = seed();
    await saveTestWork(db.client, { owner: ME, engagementId: "g1", host: "app.example", checkId: "x-i1", by: ME, change: { assignee: "left" }, now: NOW });
    expect((await load(db)).items.find((i) => i.title === "Test i1")).toMatchObject({ assignee: null, state: "open" });
  });

  it("reads every page of threats, and says when it had to stop", async () => {
    m.exposures.mockResolvedValueOnce({ ok: true, exposures: [exposure({ id: "a" })], nextCursor: "n" }).mockResolvedValueOnce({ ok: true, exposures: [exposure({ id: "b" })], nextCursor: null });
    expect((await load(seed())).items.filter((i) => i.product === "threat")).toHaveLength(2);
    m.exposures.mockReset().mockResolvedValue({ ok: true, exposures: [exposure()], nextCursor: "again" });
    expect((await load(seed())).complete).toBe(false);
  });

  it("names a part it couldn't read, and keeps the rest", async () => {
    const db = seed();
    db.failures.engagements = { message: "down" };
    m.exposures.mockResolvedValue({ ok: false, status: 500, error: "no" });
    const list = await load(db);
    expect(list).toMatchObject({ complete: false, couldNotCheck: ["threat", "test"] });
    expect(list.items.map((i) => i.product)).toEqual(["scan"]);
    m.exposures.mockResolvedValue({ ok: true, exposures: [], nextCursor: null });
    m.view.mockResolvedValue({ ok: false, error: "no" });
    expect((await load(seed())).couldNotCheck).toEqual(["scan"]);
  });

  it("still lists everything, but isn't complete, when tickets can't be read", async () => {
    const db = seed();
    db.failures.ticket_links = { message: "down" };
    expect(await load(db)).toMatchObject({ complete: false, couldNotCheck: ["tickets"], items: { length: 4 } });
  });

  it("leaves threats out when the plan doesn't include them, and flags a plan it couldn't read", async () => {
    m.gate.mockResolvedValue("denied");
    expect(await load(seed())).toMatchObject({ complete: true, items: { length: 3 } });
    m.gate.mockResolvedValue("error");
    expect((await load(seed())).couldNotCheck).toEqual(["threat"]);
  });

  it("works before the new table exists", async () => {
    const db = seed();
    db.failures.engagement_finding_work = { code: "42P01", message: 'relation "engagement_finding_work" does not exist' };
    expect(await load(db)).toMatchObject({ complete: true, items: { length: 4 } });
  });
});

describe("filterWork", () => {
  const w = (over: Partial<WorkItem>) => ({ key: "k", product: "scan", state: "open", assignee: null, ...over }) as WorkItem;
  const all = [w({ key: "1" }), w({ key: "2", state: "fixed_unchecked", product: "test" }), w({ key: "3", assignee: { id: ME, email: null } })];
  it("separates what to do from what is waiting for a check, by product and person", () => {
    const keys = (f: Parameters<typeof filterWork>[1]) => filterWork(all, f, ME).map((i) => i.key);
    expect(keys({ view: "todo" })).toEqual(["1", "3"]);
    expect(keys({ view: "waiting" })).toEqual(["2"]);
    expect(keys({ view: "todo", assignee: "me" })).toEqual(["3"]);
    expect(keys({ view: "todo", assignee: "unassigned" })).toEqual(["1"]);
    expect(keys({ view: "waiting", product: "scan" })).toEqual([]);
  });
});
