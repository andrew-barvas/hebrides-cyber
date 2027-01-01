// @vitest-environment node
// The analyst's side of an engagement under way, against an in-memory database.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { addEngagementFunctions } from "@/__tests__/helpers/engagementFunctions";
import { fakeDb, type FakeDb } from "@/__tests__/helpers/fakeDb";

const h = vi.hoisted(() => ({ tickets: vi.fn(), requireAdmin: vi.fn(), audit: vi.fn(), db: { current: null as unknown } }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: { from: (t: string) => (h.db.current as FakeDb).from(t), rpc: (name: string, args: Record<string, unknown>) => (h.db.current as FakeDb).rpc(name, args) } }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: h.audit }));
vi.mock("@/lib/engagementTickets", () => ({ followTestTicketsNow: h.tickets }));

import handler from "@/pages/api/admin/engagement-progress";

const EID = "e1000000-0000-4000-8000-000000000001";
const OTHER = "e2000000-0000-4000-8000-000000000002";
const FID = "f1000000-0000-4000-8000-000000000001";
const AID = "a1000000-0000-4000-8000-000000000001";
let db: ReturnType<typeof fakeDb>;

beforeEach(() => {
  h.requireAdmin.mockReset().mockResolvedValue("admin-1");
  h.audit.mockReset();
  h.tickets.mockReset();
  db = fakeDb(
    {
      engagements: [{ id: EID, owner: "o1", state: "in_window", window_start: "2026-12-01T00:00:00Z", window_end: "2026-12-14T00:00:00Z" }],
      engagement_scope_hosts: [
        { engagement_id: EID, host: "a.example", included: true, removed_at: null },
        { engagement_id: EID, host: "b.example", included: false, removed_at: null },
      ],
      engagement_findings: [{ id: FID, engagement_id: EID, status: "draft", severity: "high", title: "T", host: "a.example", withdrawn_reason: null }],
      engagement_activity: [{ id: AID, engagement_id: EID, host: "a.example", description: "D", started_at: "2026-12-02T09:00:00Z", shared_at: null, response: null }],
      engagement_reports: [],
    },
    { engagement_findings: { status: "draft" }, engagement_activity: { shared_at: null } },
  );
  addEngagementFunctions(db.functions, (t) => (db.tables[t] ??= []));
  h.db.current = db;
});

async function send(method: "GET" | "POST" | "PUT", body?: unknown, query: Record<string, string> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body: body as Record<string, unknown> });
  await handler(req, res);
  return { status: res._getStatusCode(), json: JSON.parse(res._getData() || "{}") };
}
const post = (action: string, body: object = {}) => send("POST", { engagementId: EID, action, ...body });
const FINDING = { host: "A.example", title: "Weak lock-out", severity: "high", area: "ATHN", cvssVector: "cvss:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" };

describe("the customer's own ticket", () => {
  it("is asked for when a finding is confirmed, and not when a draft is edited", async () => {
    await post("edit_finding", { findingId: FID, changes: { title: "Reworded" } });
    expect(h.tickets).not.toHaveBeenCalled();
    expect((await post("edit_finding", { findingId: FID, status: "confirmed" })).status).toBe(200);
    expect(h.tickets).toHaveBeenCalledWith(expect.anything(), EID, "make");
  });
});

describe("the webhook event for a confirmed finding", () => {
  const confirm = () => post("edit_finding", { findingId: FID, status: "confirmed" });
  const queued = () => db.tables.webhook_deliveries ?? [];
  beforeEach(() => {
    db.tables.engagements[0].reference = "HC-1";
    db.tables.webhooks = [{ id: "w1", owner: "o1", events: ["engagement.finding_confirmed"], disabled_at: null }];
  });

  it("is queued once, without the finding or the system, and not for other edits", async () => {
    expect((await post("edit_finding", { findingId: FID, changes: { title: "Weak lock-out" } })).status).toBe(200);
    expect(queued()).toEqual([]);
    await confirm();
    await confirm();
    await post("edit_finding", { findingId: FID, changes: { severity: "low" } });
    expect(queued()).toHaveLength(1);
    expect(queued()[0]).toMatchObject({ webhook_id: "w1", event_type: "engagement.finding_confirmed", payload: { data: { reference: "HC-1", severity: "high" } } });
    expect(JSON.stringify(queued())).not.toMatch(/Weak lock-out|a\.example/);
  });

  it("never fails the analyst's action when it can't be queued", async () => {
    const errors = vi.spyOn(console, "error").mockImplementation(() => undefined);
    db.failing.webhooks = { message: "down" };
    expect((await confirm()).status).toBe(200);
    expect(db.tables.engagement_findings[0].status).toBe("confirmed");
    expect(errors.mock.calls.flat().join(" ")).toContain("engagement.finding_confirmed");
    errors.mockRestore();
  }, 15_000);
});

describe("access", () => {
  it("is for admins only", async () => {
    h.requireAdmin.mockResolvedValue(null);
    expect((await post("import_findings")).status).toBe(403);
    expect((await send("GET", undefined, { engagementId: EID })).status).toBe(403);
  });

  it("answers bad methods, ids and unknown engagements", async () => {
    expect((await send("PUT")).status).toBe(405);
    expect((await send("GET", undefined, { engagementId: "x" })).status).toBe(400);
    expect((await send("POST", { engagementId: OTHER, action: "import_findings" })).status).toBe(404);
    expect((await post("nonsense")).status).toBe(400);
    db.failing.engagements = { message: "down" };
    expect((await post("import_findings")).status).toBe(500);
    db.failing.engagements = { code: "42P01", message: "missing" };
    expect((await post("import_findings")).status).toBe(500);
  });
});

describe("GET", () => {
  it("shows the analyst drafts and unshared entries, and scores only shared ones", async () => {
    const { status, json } = await send("GET", undefined, { engagementId: EID });
    expect(status).toBe(200);
    expect(json.findings).toHaveLength(1);
    expect(json.activity).toHaveLength(1);
    expect(json.defence.shared).toBe(0);
    expect(json.coverage).toHaveLength(12);
    expect(h.audit.mock.calls[0][1]).toMatchObject({ action: "engagement_evidence.viewed", resourceId: EID });
  });

  it.each(["engagement_coverage", "engagement_findings", "engagement_activity"])("fails when %s can't be read", async (t) => {
    db.failing[t] = { message: "down" };
    expect((await send("GET", undefined, { engagementId: EID })).status).toBe(500);
  });
});

describe("lists of test areas", () => {
  const lists = (...ids: string[]) => post("coverage_lists", { lists: ids });

  it("adds the API and cloud areas, in our order, and records the change", async () => {
    expect((await lists("cloud", "web", "api")).status).toBe(200);
    expect(db.tables.engagements[0].coverage_lists).toEqual(["web", "api", "cloud"]);
    const { json } = await send("GET", undefined, { engagementId: EID });
    expect(json.lists).toEqual(["web", "api", "cloud"]);
    expect(json.coverage).toHaveLength(11 + 10 + 8);
    expect(h.audit.mock.calls[0][1]).toMatchObject({ action: "engagement_coverage.lists_changed", metadata: { lists: ["web", "api", "cloud"] } });
  });

  it("takes only areas on the engagement's own lists", async () => {
    expect((await post("coverage", { areas: [{ area: "AOBJ", status: "done" }] })).status).toBe(400);
    await lists("web", "api");
    expect((await post("coverage", { areas: [{ area: "AOBJ", status: "done" }] })).status).toBe(200);
  });

  it("won't drop a list with progress in it, or every list", async () => {
    await lists("web", "api");
    await post("coverage", { areas: [{ area: "AOBJ", status: "done" }] });
    const r = await lists("web");
    expect(r.status).toBe(409);
    expect(r.json.error).toContain("API list");
    expect((await lists()).status).toBe(400);
    expect((await lists("mobile")).status).toBe(400);
    expect((await lists("api")).status).toBe(200);
  });

  it("records who changed the lists, since they are part of the report", async () => {
    const save = vi.spyOn(db.functions, "set_coverage_lists");
    await lists("web", "api");
    expect(save).toHaveBeenCalledWith({ p_engagement_id: EID, p_lists: ["web", "api"], p_by: "admin-1" });
  });

  it("changes nothing while the report is being saved or has just been published", async () => {
    db.failing.set_coverage_lists = { code: "55000", message: "busy" };
    const r = await lists("web", "api");
    expect(r.status).toBe(409);
    expect(r.json.error).toMatch(/report/);
    expect(h.audit).not.toHaveBeenCalled();
  });

  it("is fixed once the report is published", async () => {
    db.tables.engagement_reports = [{ id: "r1", engagement_id: EID, status: "published" }];
    expect((await lists("api")).status).toBe(409);
  });

  it("changes no test area while the report is being saved or has just been published", async () => {
    // Read normally, refused by the trigger on the write.
    const from = db.from;
    db.from = (t) => ({ ...from(t), ...(t === "engagement_coverage" ? { upsert: async () => ({ data: null, error: { code: "55000", message: "busy" } }) } : {}) });
    const r = await post("coverage", { areas: [{ area: "ATHN", status: "done" }] });
    expect(r.status).toBe(409);
    expect(r.json.error).toMatch(/report/);
    expect(h.audit).not.toHaveBeenCalled();
  });

  it("answers a read that failed", async () => {
    db.failing.engagement_coverage = { message: "down" };
    expect((await lists("api")).status).toBe(500);
    expect((await post("coverage", { areas: [{ area: "ATHN", status: "done" }] })).status).toBe(500);
  });
});

describe("areas whose checklist is in use", () => {
  const tests = (...rows: Array<[string, string, string?]>) => (db.tables.engagement_checklist = rows.map(([test_id, status, reason = ""]) => ({ engagement_id: EID, test_id, status, reason, note: "" })));
  const done = (area: string) => post("coverage", { areas: [{ area, status: "done" }] });

  it("can't be done while a test hasn't been started, but others aren't held back", async () => {
    tests(["WSTG-ERRH-01", "passed"]);
    const r = await done("ERRH");
    expect(r.status).toBe(409);
    expect(r.json.error).toContain("Error handling (1 test)");
    expect(db.tables.engagement_coverage ?? []).toHaveLength(0);
    expect((await post("coverage", { areas: [{ area: "ERRH", status: "in_progress" }] })).status).toBe(200);
    expect((await done("ATHN")).status).toBe(200);
    tests(["WSTG-ERRH-01", "passed"], ["WSTG-ERRH-02", "not_tested", "Out of time"]);
    expect((await done("ERRH")).status).toBe(200);
  });

  it("aren't done on a guess when the checklist can't be read, and need no checklist before migration 168", async () => {
    db.failing.engagement_checklist = { message: "down" };
    expect((await done("ERRH")).status).toBe(500);
    expect((await post("coverage_lists", { lists: ["web", "api"] })).status).toBe(500);
    db.failing.engagement_checklist = { code: "42P01", message: "missing" };
    expect((await done("ERRH")).status).toBe(200);
  });

  it("can't be dropped with their list, or give way to the API list, while a test has a result", async () => {
    tests(["WSTG-APIT-01", "passed"]);
    const r = await post("coverage_lists", { lists: ["web", "api"] });
    expect(r.status).toBe(409);
    expect(r.json.error).toContain("APIs");
    expect((await post("coverage_lists", { lists: ["cloud"] })).status).toBe(409);
    expect((await post("coverage_lists", { lists: ["web", "cloud"] })).status).toBe(200);
    tests(["WSTG-APIT-01", "not_started"]);
    expect((await post("coverage_lists", { lists: ["web", "api"] })).status).toBe(200);
  });
});

describe("when changes are allowed", () => {
  it("records nothing before testing could have started, except ruling areas out", async () => {
    db.tables.engagements[0].state = "scoped";
    expect((await post("add_finding", { finding: FINDING })).status).toBe(409);
    expect((await post("import_activity")).status).toBe(409);
    expect((await post("coverage", { areas: [{ area: "APIT", status: "not_applicable", note: "No API" }] })).status).toBe(200);
  });

  it("once closed, takes only the test areas an unpublished report still needs", async () => {
    db.tables.engagements[0].state = "closed";
    const r = await post("import_findings");
    expect(r.status).toBe(409);
    expect(r.json.error).toMatch(/closed/);
    expect((await post("coverage", { areas: [{ area: "APIT", status: "done" }] })).status).toBe(200);
  });

  it("always leaves room to add by hand, and refuses rather than hide an entry", async () => {
    db.tables.engagement_findings = Array.from({ length: 400 }, (_, i) => ({ id: `f${i}`, engagement_id: EID, host: "h", check_id: `c${i}`, severity: "info", status: "draft" }));
    db.tables.scans = [{ id: "s1", owner: "o1", target_url: "https://a.example", status: "completed", created_at: "2026-12-03T00:00:00Z" }];
    db.tables.scan_results = [{ scan_id: "s1", findings: [{ checkId: "x.y", title: "New", severity: "low", detail: "D", remediation: "R" }] }];
    const imported = await post("import_findings");
    expect(imported.json.added).toBe(0);
    expect(imported.json.leftOut).toBeGreaterThan(0);
    expect((await post("add_finding", { finding: { ...FINDING, severity: "critical" } })).status).toBe(201);
    h.requireAdmin.mockResolvedValue("admin-1");
    db.tables.engagement_findings.push(...Array.from({ length: 99 }, (_, i) => ({ id: `g${i}`, engagement_id: EID })));
    const full = await post("add_finding", { finding: FINDING });
    expect(full.status).toBe(409);
    expect(full.json.error).toMatch(/full/);
  });

  it.each(["published", "acknowledged"])("holds coverage and findings still while the report is %s, but not the test log", async (status) => {
    db.tables.engagement_reports = [{ engagement_id: EID, status }];
    expect((await post("coverage", { areas: [{ area: "APIT", status: "done" }] })).status).toBe(409);
    expect((await post("edit_finding", { findingId: FID, status: "confirmed" })).status).toBe(409);
    expect((await post("share_activity", { activityIds: [AID] })).status).toBe(200);
  });

  it("doesn't guess when the report's status can't be read", async () => {
    db.failing.engagement_reports = { message: "down" };
    expect((await post("edit_finding", { findingId: FID, status: "confirmed" })).status).toBe(500);
    expect(db.tables.engagement_findings[0].status).toBe("draft");
  });
});

describe("findings", () => {
  it("adds one found by hand as a draft, with the host and CVSS vector tidied", async () => {
    const { status, json } = await post("add_finding", { finding: FINDING });
    expect(status).toBe(201);
    const added = db.tables.engagement_findings.find((f) => f.id === json.id)!;
    expect(added).toMatchObject({ source: "manual", status: "draft", host: "a.example", owner: "o1", cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" });
    expect(added.check_id).toMatch(/^manual:[0-9a-f]{8}$/);
  });

  it.each(["b.example", "elsewhere.example", "not a host"])("refuses one on %s, which isn't in scope", async (host) => {
    expect((await post("add_finding", { finding: { ...FINDING, host } })).status).toBe(400);
    expect(db.tables.engagement_findings).toHaveLength(1);
  });

  it("takes one on a system that was tested until it was taken out", async () => {
    db.tables.engagement_scope_hosts.push({ engagement_id: db.tables.engagement_scope_hosts[0].engagement_id, host: "out.example", included: false, removed_at: null, taken_out_at: "2026-12-03T10:00:00Z" });
    expect((await post("add_finding", { finding: { ...FINDING, host: "out.example" } })).status).toBe(201);
  });

  it("refuses a password pasted into evidence, new or edited", async () => {
    expect((await post("add_finding", { finding: { ...FINDING, evidence: "The password is Winter2026!" } })).json.error).toMatch(/Passwords and keys/);
    expect((await post("edit_finding", { findingId: FID, changes: { evidence: "api_key=9f8e7d6c5b" } })).status).toBe(400);
    expect(JSON.stringify(db.tables)).not.toMatch(/Winter2026|9f8e7d/);
  });

  it("refuses a password in the reason a finding is withdrawn, which the customer reads", async () => {
    await post("edit_finding", { findingId: FID, status: "confirmed" });
    const r = await post("edit_finding", { findingId: FID, status: "withdrawn", withdrawnReason: "Not real: password is Winter2026!" });
    expect(r.status).toBe(400);
    expect(r.json.error).toMatch(/Passwords and keys/);
    expect(db.tables.engagement_findings[0]).toMatchObject({ status: "confirmed", withdrawn_reason: null });
  });

  it("refuses a password in any coverage note, saving none of them", async () => {
    const r = await post("coverage", { areas: [{ area: "ATHN", status: "done" }, { area: "APIT", status: "not_applicable", note: "api_key=9f8e7d6c5b" }] });
    expect(r.status).toBe(400);
    expect(r.json.error).toMatch(/Passwords and keys/);
    expect(db.tables.engagement_coverage ?? []).toEqual([]);
  });

  it("keeps a CVSS 4.0 vector", async () => {
    expect((await post("add_finding", { finding: { ...FINDING, cvssVector: "cvss:4.0/av:n/ac:l/at:n/pr:n/ui:n/vc:h/vi:h/va:h/sc:n/si:n/sa:n" } })).status).toBe(201);
    expect(db.tables.engagement_findings.at(-1)).toMatchObject({ cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" });
  });

  it("refuses a CVSS vector it can't score", async () => {
    expect((await post("add_finding", { finding: { ...FINDING, cvssVector: "CVSS:3.1/AV:N" } })).status).toBe(400);
  });

  it("confirms with who and when, and audits it without the finding's text", async () => {
    expect((await post("edit_finding", { findingId: FID, status: "confirmed", changes: { title: "Clearer title" } })).status).toBe(200);
    expect(db.tables.engagement_findings[0]).toMatchObject({ status: "confirmed", title: "Clearer title", confirmed_by: "admin-1", severity: "high" });
    const event = h.audit.mock.calls.at(-1)![1];
    expect(event).toMatchObject({ action: "engagement_finding.confirmed", metadata: { finding_id: FID, severity: "high" } });
    expect(JSON.stringify(event)).not.toMatch(/Clearer title|a\.example/);
  });

  it("can't hide a confirmed finding again: it can only be withdrawn, with a reason", async () => {
    await post("edit_finding", { findingId: FID, status: "confirmed" });
    expect((await post("edit_finding", { findingId: FID, status: "draft" })).status).toBe(409);
    expect((await post("edit_finding", { findingId: FID, status: "withdrawn" })).status).toBe(400);
    expect((await post("edit_finding", { findingId: FID, status: "withdrawn", withdrawnReason: "Not real" })).status).toBe(200);
    expect(db.tables.engagement_findings[0]).toMatchObject({ status: "withdrawn", withdrawn_reason: "Not real" });
  });

  it("withdraws only what was confirmed, saves plain edits, and only in this engagement", async () => {
    expect((await post("edit_finding", { findingId: FID, status: "withdrawn", withdrawnReason: "x" })).status).toBe(409);
    expect((await post("edit_finding", { findingId: FID, changes: { severity: "low", cvssVector: null } })).status).toBe(200);
    expect(db.tables.engagement_findings[0]).toMatchObject({ severity: "low", status: "draft" });
    db.tables.engagement_findings[0].engagement_id = OTHER;
    expect((await post("edit_finding", { findingId: FID, changes: { severity: "high" } })).status).toBe(409);
  });

  it("imports the window's scan findings", async () => {
    db.tables.scans = [{ id: "s1", owner: "o1", status: "completed", target_url: "https://a.example/", created_at: "2026-12-02T09:00:00Z" }];
    db.tables.scan_results = [{ scan_id: "s1", findings: [{ checkId: "x", severity: "low", title: "X" }] }];
    expect((await post("import_findings")).json).toEqual({ added: 1, leftOut: 0 });
    expect((await post("import_activity")).json).toEqual({ added: 1, leftOut: 0 });
  });
});

describe("bringing in another tool's results", () => {
  const ITEM = { host: "A.example", checkId: "import:nessus:104743", title: "Old TLS", severity: "medium", cvssVector: null, evidence: "Seen at:\n- 443/tcp", remediation: "Turn it off." };
  const bring = (...items: object[]) => post("import_results", { items });
  const imported = () => db.tables.engagement_findings.filter((f) => f.source === "import");

  it("adds them as drafts for a person to confirm, and audits counts only", async () => {
    const { status, json } = await bring(ITEM);
    expect(status).toBe(200);
    expect(json).toEqual({ added: 1, alreadyListed: 0, notInScope: 0, leftOut: 0 });
    expect(imported()[0]).toMatchObject({ owner: "o1", host: "a.example", check_id: ITEM.checkId, status: "draft", severity: "medium", created_by: "admin-1" });
    const event = h.audit.mock.calls[0][1];
    expect(event).toMatchObject({ action: "engagement_finding.imported", metadata: { tool: "nessus", added: 1 } });
    expect(JSON.stringify(event)).not.toMatch(/Old TLS|a\.example/i);
  });

  it("brings in what was found on a system before it was taken out", async () => {
    db.tables.engagement_scope_hosts.push({ engagement_id: db.tables.engagement_scope_hosts[0].engagement_id, host: "out.example", included: false, removed_at: null, taken_out_at: "2026-12-03T10:00:00Z" });
    expect((await bring({ ...ITEM, host: "out.example" })).json).toMatchObject({ added: 1, notInScope: 0 });
  });

  it("doesn't trust the preview: a system out of scope is left out", async () => {
    expect((await bring(ITEM, { ...ITEM, host: "b.example" }, { ...ITEM, host: "elsewhere.example" })).json).toMatchObject({ added: 1, notInScope: 2 });
    expect(imported()).toHaveLength(1);
  });

  it("adds nothing the second time, and leaves an edit alone", async () => {
    await bring(ITEM);
    imported()[0].title = "Our wording";
    expect((await bring(ITEM)).json).toMatchObject({ added: 0, alreadyListed: 1 });
    expect(imported()).toHaveLength(1);
    expect(imported()[0].title).toBe("Our wording");
  });

  it("takes the ids of every tool it can read, and no others", async () => {
    for (const tool of ["nuclei", "greenbone", "sarif", "csv"]) expect((await bring({ ...ITEM, checkId: `import:${tool}:a.1` })).json).toMatchObject({ added: 1 });
    for (const checkId of ["import:other:1", "import:constructor:1", "import:csv:", "import:csv:a b"]) expect((await bring({ ...ITEM, checkId })).status).toBe(400);
  });

  it("hides a password the browser let through", async () => {
    await bring({ ...ITEM, evidence: "password=Winter2026!" });
    expect(imported()[0].evidence).toBe("[hidden: looks like a secret]");
  });

  it("stops at the import limit with the worst kept", async () => {
    db.tables.engagement_findings = Array.from({ length: 399 }, (_, i) => ({ id: `x${i}`, engagement_id: EID, host: "a.example", check_id: `c${i}` }));
    expect((await bring({ ...ITEM, checkId: "import:zap:1", severity: "low" }, { ...ITEM, checkId: "import:zap:2", severity: "critical" })).json).toMatchObject({ added: 1, leftOut: 1 });
    expect(imported()[0].severity).toBe("critical");
  });

  it.each([
    ["an id that isn't an import's", { checkId: "manual:1" }],
    ["a severity we don't use", { severity: "urgent" }],
    ["evidence that is too long", { evidence: "x".repeat(4001) }],
  ])("refuses %s", async (_what, change) => {
    expect((await bring({ ...ITEM, ...change })).status).toBe(400);
  });

  it("refuses an empty list, a test that hasn't begun and a published report", async () => {
    expect((await bring()).status).toBe(400);
    db.tables.engagement_reports = [{ engagement_id: EID, status: "published" }];
    expect((await bring(ITEM)).status).toBe(409);
    db.tables.engagements[0].state = "authorised";
    expect((await bring(ITEM)).status).toBe(409);
  });

  it("says so when it can't read the scope, or the database isn't ready for imports", async () => {
    db.failing.engagement_scope_hosts = { message: "down" };
    expect((await bring(ITEM)).status).toBe(500);
    delete db.failing.engagement_scope_hosts;
    db.failing.engagement_findings = { message: "down" };
    expect((await bring(ITEM)).status).toBe(500);
    delete db.failing.engagement_findings;
    const from = db.from;
    db.from = (t) => {
      const q = from(t);
      return t === "engagement_findings" ? { ...q, upsert: () => ({ select: async () => ({ data: null, error: { code: "23514", message: "engagement_findings_source_check" } }) }) } : q;
    };
    expect((await bring(ITEM)).status).toBe(503);
  });
});

describe("the test log", () => {
  const ENTRY = { host: "a.example", description: "Repeated failed sign-ins", area: "ATHN", sourceIp: "192.0.2.1", startedAt: "2026-12-02T09:00:00Z", endedAt: "2026-12-02T10:00:00Z" };

  it("adds work done by hand, unshared, for in-scope systems only", async () => {
    const { status, json } = await post("add_activity", { entry: ENTRY });
    expect(status).toBe(201);
    expect(db.tables.engagement_activity.find((a) => a.id === json.id)).toMatchObject({ kind: "manual", shared_at: null, source_ip: "192.0.2.1" });
    expect((await post("add_activity", { entry: { ...ENTRY, host: "b.example" } })).status).toBe(400);
    expect((await post("add_activity", { entry: { ...ENTRY, endedAt: "2026-12-01T10:00:00Z" } })).status).toBe(400);
    expect((await post("add_activity", { entry: { ...ENTRY, sourceIp: "nope" } })).status).toBe(400);
  });

  it("shares entries once, and never deletes one the customer has seen", async () => {
    expect((await post("share_activity", { activityIds: [AID] })).json).toEqual({ shared: 1 });
    expect((await post("share_activity", { activityIds: [AID] })).json).toEqual({ shared: 0 });
    expect((await post("delete_activity", { activityId: AID })).status).toBe(409);
    expect(db.tables.engagement_activity).toHaveLength(1);
  });

  it("deletes an entry that isn't shared", async () => {
    expect((await post("delete_activity", { activityId: AID })).status).toBe(200);
    expect(db.tables.engagement_activity).toHaveLength(0);
  });
});

it.each([
  ["coverage", { areas: [{ area: "APIT", status: "done" }] }, "engagement_coverage"],
  ["import_findings", {}, "scans"],
  ["add_finding", { finding: FINDING }, "engagement_findings"],
  ["add_finding", { finding: FINDING }, "engagement_scope_hosts"],
  ["edit_finding", { findingId: FID, changes: { title: "x" } }, "engagement_findings"],
  ["add_activity", { entry: { host: "a.example", description: "d", startedAt: "2026-12-02T09:00:00Z" } }, "engagement_activity"],
  ["share_activity", { activityIds: [AID] }, "engagement_activity"],
  ["delete_activity", { activityId: AID }, "engagement_activity"],
])("%s says so when the database fails, and audits nothing (%#)", async (action, body, table) => {
  db.failing[table] = { message: "down" };
  expect((await post(action, body)).status).toBe(500);
  expect(h.audit).not.toHaveBeenCalled();
});
