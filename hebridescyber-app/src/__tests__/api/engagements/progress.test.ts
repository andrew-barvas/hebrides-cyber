// @vitest-environment node
// The customer's progress and defence-check routes, against an in-memory database.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { fakeDb } from "@/__tests__/helpers/fakeDb";

const h = vi.hoisted(() => ({ auth: vi.fn(), requireAdmin: vi.fn(), audit: vi.fn(), db: { current: null as unknown } }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: { from: (t: string) => (h.db.current as { from: (t: string) => unknown }).from(t) } }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: {} }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: h.audit }));

import progress from "@/pages/api/engagements/[id]/progress";
import activity from "@/pages/api/engagements/[id]/activity";

const EID = "e1000000-0000-4000-8000-000000000001";
const SHARED = "a1000000-0000-4000-8000-000000000001";
const HIDDEN = "a2000000-0000-4000-8000-000000000002";
let db: ReturnType<typeof fakeDb>;

beforeEach(() => {
  h.auth.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
  h.requireAdmin.mockReset().mockResolvedValue(null);
  h.audit.mockReset();
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  db = fakeDb({
    engagements: [{ id: EID, owner: "o1", state: "reported" }],
    engagement_coverage: [],
    engagement_findings: [{ id: "f1", engagement_id: EID, status: "draft", severity: "high", host: "a.example" }],
    engagement_activity: [
      { id: SHARED, engagement_id: EID, started_at: "2026-12-02T09:00:00Z", shared_at: "2026-12-05T00:00:00Z", response: null },
      { id: HIDDEN, engagement_id: EID, started_at: "2026-12-02T09:00:00Z", shared_at: null, response: null },
    ],
  });
  h.db.current = db;
});

async function call(handler: NextApiHandler, method: "GET" | "POST" | "PUT", body?: unknown) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { id: EID }, body: body as Record<string, unknown> });
  await handler(req, res);
  return { status: res._getStatusCode(), json: JSON.parse(res._getData() || "{}") };
}
const answer = (body: object) => call(activity, "POST", { activityId: SHARED, response: "alerted", ...body });

describe("both routes", () => {
  it.each([
    ["progress", progress, "GET"],
    ["activity", activity, "POST"],
  ] as const)("%s needs the owner's own session", async (_name, handler, method) => {
    h.auth.mockResolvedValue(null);
    expect((await call(handler, method)).status).toBe(401);
    h.auth.mockResolvedValue({ ownerId: "o1", via: "key" });
    expect((await call(handler, method)).status).toBe(403);
    h.auth.mockResolvedValue({ ownerId: "someone-else", via: "session" });
    expect((await call(handler, method)).status).toBe(404);
    expect((await call(handler, "PUT")).status).toBe(405);
  });
});

describe("GET progress", () => {
  it("gives the customer's view, even to an admin", async () => {
    h.auth.mockResolvedValue({ ownerId: "admin-1", via: "session" });
    h.requireAdmin.mockResolvedValue("admin-1");
    const { status, json } = await call(progress, "GET");
    expect(status).toBe(200);
    expect(json.findings).toEqual([]);
    expect(json.activity.map((a: { id: string }) => a.id)).toEqual([SHARED]);
  });

  it("counts an area's tests, without the analyst's note or which test raised a finding", async () => {
    db.tables.engagement_coverage = [{ engagement_id: EID, area: "ERRH", status: "in_progress", note: "ours" }];
    db.tables.engagement_checklist = [
      { engagement_id: EID, test_id: "WSTG-ERRH-01", status: "finding", reason: "", note: "private words", updated_by: "admin-1" },
      { engagement_id: EID, test_id: "WSTG-ERRH-02", status: "not_tested", reason: "The system was offline", note: "", updated_by: "admin-1" },
    ];
    const { json } = await call(progress, "GET");
    expect(json.coverage.find((c: { area: string }) => c.area === "ERRH")).toEqual(expect.objectContaining({ note: "", tests: { total: 2, done: 1, notTested: 1, reasons: ["The system was offline"] } }));
    expect(json.coverage.find((c: { area: string }) => c.area === "ATHN")).not.toHaveProperty("tests");
    expect(JSON.stringify(json)).not.toMatch(/private words|admin-1|WSTG|"finding"/);
  });

  it("fails when the checklist can't be read, and does without it before migration 167", async () => {
    db.failing.engagement_checklist = { message: "down" };
    expect((await call(progress, "GET")).status).toBe(500);
    db.failing.engagement_checklist = { code: "PGRST205", message: "missing" };
    expect((await call(progress, "GET")).status).toBe(200);
  });

  it("tells a missing table from a failure, and gives away no database text", async () => {
    db.failing.engagement_coverage = { code: "42P01", message: "relation missing" };
    expect((await call(progress, "GET")).status).toBe(503);
    db.failing.engagement_coverage = { message: "secret column" };
    const failed = await call(progress, "GET");
    expect(failed.status).toBe(500);
    expect(JSON.stringify(failed.json)).not.toContain("secret column");
  });
});

describe("GET activity", () => {
  const download = async () => {
    const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET", query: { id: EID } });
    await activity(req, res);
    return res;
  };

  it("downloads only what has been shared", async () => {
    Object.assign(db.tables.engagements[0], { reference: "HC-2026-7" });
    Object.assign(db.tables.engagement_activity[0], { host: "shared.example", kind: "manual", description: "seen" });
    Object.assign(db.tables.engagement_activity[1], { host: "hidden.example", kind: "manual", description: "unseen" });
    const res = await download();
    expect(res._getStatusCode()).toBe(200);
    expect(res.getHeader("Content-Disposition")).toBe('attachment; filename="test-timeline-HC-2026-7.csv"');
    expect(res._getData()).toContain("shared.example");
    expect(res._getData()).not.toContain("hidden.example");
  });

  it("is refused to anyone else, and a failed read isn't an empty file", async () => {
    h.auth.mockResolvedValue({ ownerId: "someone-else", via: "session" });
    expect((await download())._getStatusCode()).toBe(404);
    h.auth.mockResolvedValue({ ownerId: "o1", via: "session" });
    db.failing.engagement_activity = { message: "secret column" };
    const res = await download();
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("secret column");
  });
});

describe("POST activity", () => {
  it("stores the answer with when it was noticed", async () => {
    expect((await answer({ noticedAt: "2026-12-02T09:30:00.000Z", note: "Firewall alert" })).status).toBe(200);
    expect(db.tables.engagement_activity[0]).toMatchObject({ response: "alerted", noticed_at: "2026-12-02T09:30:00.000Z", response_note: "Firewall alert", responded_by: "o1" });
    expect(h.audit).toHaveBeenCalledOnce();
  });

  it("drops the time when nobody was told", async () => {
    await answer({ response: "not_noticed", noticedAt: "2026-12-02T09:30:00.000Z" });
    expect(db.tables.engagement_activity[0]).toMatchObject({ response: "not_noticed", noticed_at: null });
  });

  it("refuses a time before the test started or in the future", async () => {
    expect((await answer({ noticedAt: "2026-12-02T08:59:00.000Z" })).status).toBe(400);
    expect((await answer({ noticedAt: "2999-01-01T00:00:00.000Z" })).status).toBe(400);
    expect(db.tables.engagement_activity[0].response).toBeNull();
  });

  it("hides an entry that isn't shared, and refuses an unknown answer", async () => {
    expect((await answer({ activityId: HIDDEN })).status).toBe(404);
    expect((await answer({ response: "maybe" })).status).toBe(400);
  });

  it("is the customer's to answer, not an admin's", async () => {
    h.auth.mockResolvedValue({ ownerId: "admin-1", via: "session" });
    h.requireAdmin.mockResolvedValue("admin-1");
    expect((await answer({})).status).toBe(403);
  });

  it("says so when the database fails", async () => {
    db.failing.engagement_activity = { message: "down" };
    expect((await answer({})).status).toBe(500);
  });
});
