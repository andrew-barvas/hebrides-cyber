// @vitest-environment node
// The analyst's side of an engagement under way, against an in-memory database.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { fakeDb } from "@/__tests__/helpers/fakeDb";

const h = vi.hoisted(() => ({ requireAdmin: vi.fn(), audit: vi.fn(), db: { current: null as unknown } }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: { from: (t: string) => (h.db.current as { from: (t: string) => unknown }).from(t) } }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: h.audit }));

import handler from "@/pages/api/admin/engagement-progress";

const EID = "e1000000-0000-4000-8000-000000000001";
const OTHER = "e2000000-0000-4000-8000-000000000002";
const FID = "f1000000-0000-4000-8000-000000000001";
const AID = "a1000000-0000-4000-8000-000000000001";
let db: ReturnType<typeof fakeDb>;

beforeEach(() => {
  h.requireAdmin.mockReset().mockResolvedValue("admin-1");
  h.audit.mockReset();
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
  h.db.current = db;
});

async function send(method: "GET" | "POST" | "PUT", body?: unknown, query: Record<string, string> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body: body as Record<string, unknown> });
  await handler(req, res);
  return { status: res._getStatusCode(), json: JSON.parse(res._getData() || "{}") };
}
const post = (action: string, body: object = {}) => send("POST", { engagementId: EID, action, ...body });
const FINDING = { host: "A.example", title: "Weak lock-out", severity: "high", area: "ATHN", cvssVector: "cvss:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" };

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

  it("is fixed once the report is published", async () => {
    db.tables.engagement_reports = [{ id: "r1", engagement_id: EID, status: "published" }];
    expect((await lists("api")).status).toBe(409);
  });

  it("answers a read that failed", async () => {
    db.failing.engagement_coverage = { message: "down" };
    expect((await lists("api")).status).toBe(500);
    expect((await post("coverage", { areas: [{ area: "ATHN", status: "done" }] })).status).toBe(500);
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

  it("refuses a password pasted into evidence, new or edited", async () => {
    expect((await post("add_finding", { finding: { ...FINDING, evidence: "The password is Winter2026!" } })).json.error).toMatch(/Passwords and keys/);
    expect((await post("edit_finding", { findingId: FID, changes: { evidence: "api_key=9f8e7d6c5b" } })).status).toBe(400);
    expect(JSON.stringify(db.tables)).not.toMatch(/Winter2026|9f8e7d/);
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
