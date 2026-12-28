// @vitest-environment node
// The tests under each area of an engagement, against an in-memory database.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { fakeDb } from "@/__tests__/helpers/fakeDb";

const h = vi.hoisted(() => ({ requireAdmin: vi.fn(), audit: vi.fn(), db: { current: null as unknown } }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: { from: (t: string) => (h.db.current as { from: (t: string) => unknown }).from(t) } }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: h.audit }));

import handler from "@/pages/api/admin/engagement-checklist";

const EID = "e1000000-0000-4000-8000-000000000001";
const OTHER = "e2000000-0000-4000-8000-000000000002";
let db: ReturnType<typeof fakeDb>;

beforeEach(() => {
  h.requireAdmin.mockReset().mockResolvedValue("admin-1");
  h.audit.mockReset();
  db = fakeDb({
    engagements: [{ id: EID, owner: "o1", state: "in_window" }],
    engagement_coverage: [],
    engagement_checklist: [],
    engagement_reports: [],
    users: [{ id: "admin-1", email: "ann@example.test" }],
  });
  h.db.current = db;
});

async function send(method: "GET" | "POST" | "PUT", body?: unknown, query: Record<string, string> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body: body as Record<string, unknown> });
  await handler(req, res);
  return { status: res._getStatusCode(), json: JSON.parse(res._getData() || "{}"), cache: res.getHeader("Cache-Control") };
}
const save = (...tests: object[]) => send("POST", { engagementId: EID, tests });
const read = () => send("GET", undefined, { engagementId: EID });
const stored = () => db.tables.engagement_checklist;

describe("access", () => {
  it("is for admins only", async () => {
    h.requireAdmin.mockResolvedValue(null);
    expect((await read()).status).toBe(403);
    expect((await save({ id: "WSTG-ERRH-01", status: "passed" })).status).toBe(403);
    expect(stored()).toHaveLength(0);
  });

  it("answers bad methods, ids and unknown engagements", async () => {
    expect((await send("PUT")).status).toBe(405);
    expect((await send("GET", undefined, { engagementId: "x" })).status).toBe(400);
    expect((await send("POST", { engagementId: OTHER, tests: [{ id: "WSTG-ERRH-01", status: "passed" }] })).status).toBe(404);
    db.failing.engagements = { message: "down" };
    expect((await save({ id: "WSTG-ERRH-01", status: "passed" })).status).toBe(500);
  });
});

describe("GET", () => {
  it("gives each result with who set it and when, and records that it was opened", async () => {
    await save({ id: "WSTG-ERRH-01", status: "passed", note: "Looked at three pages" });
    h.audit.mockReset();
    const { status, json, cache } = await read();
    expect(status).toBe(200);
    expect(cache).toBe("private, no-store");
    expect(json.tests).toEqual([{ test_id: "WSTG-ERRH-01", status: "passed", reason: "", note: "Looked at three pages", updated_at: expect.any(String), updated_by: "ann@example.test" }]);
    expect(h.audit.mock.calls[0][1]).toMatchObject({ action: "engagement_evidence.viewed", metadata: { what: "checklist" } });
  });

  it("still answers when the person's account is gone", async () => {
    stored().push({ engagement_id: EID, test_id: "WSTG-ERRH-01", status: "passed", reason: "", note: "", updated_by: null, updated_at: "2026-12-10T00:00:00Z" });
    expect((await read()).json.tests[0].updated_by).toBeNull();
  });

  it("fails when it can't read who set a result, rather than leaving the name out", async () => {
    await save({ id: "WSTG-ERRH-01", status: "passed" });
    db.failing.users = { message: "down" };
    expect((await read()).status).toBe(500);
  });

  it("fails when it can't be read, never an empty checklist, and is empty before migration 167", async () => {
    db.failing.engagement_checklist = { message: "down" };
    expect((await read()).status).toBe(500);
    db.failing.engagement_checklist = { code: "42P01", message: "missing" };
    expect(await read()).toMatchObject({ status: 200, json: { tests: [] } });
    expect((await save({ id: "WSTG-ERRH-01", status: "passed" })).status).toBe(503);
  });
});

describe("POST", () => {
  it("sets several at once, and audits ids and results without any words", async () => {
    expect((await save({ id: "WSTG-ERRH-01", status: "finding", note: "my words" }, { id: "WSTG-ERRH-02", status: "not_tested", reason: " Offline " })).status).toBe(200);
    expect(stored()).toMatchObject([
      { engagement_id: EID, test_id: "WSTG-ERRH-01", status: "finding", note: "my words", updated_by: "admin-1" },
      { test_id: "WSTG-ERRH-02", status: "not_tested", reason: "Offline" },
    ]);
    const event = h.audit.mock.calls[0][1];
    expect(event).toMatchObject({ actorId: "admin-1", ownerId: "o1", action: "engagement_checklist.updated", resourceId: EID, metadata: { tests: [{ test: "WSTG-ERRH-01", status: "finding" }, { test: "WSTG-ERRH-02", status: "not_tested" }] } });
    expect(JSON.stringify(event)).not.toMatch(/my words|Offline/);
  });

  it("keeps a note that wasn't sent, and drops a reason no longer needed", async () => {
    await save({ id: "WSTG-ERRH-01", status: "not_tested", reason: "Offline", note: "keep me" });
    await save({ id: "WSTG-ERRH-01", status: "passed", reason: "Offline" });
    expect(stored()).toMatchObject([{ status: "passed", reason: "", note: "keep me" }]);
  });

  it.each(["not_applicable", "not_tested"])("wants a reason for %s", async (status) => {
    expect((await save({ id: "WSTG-ERRH-01", status, reason: "  " })).status).toBe(400);
    expect(stored()).toHaveLength(0);
  });

  it("refuses unknown tests, ones off this engagement's lists, repeats and an empty change", async () => {
    expect((await save({ id: "WSTG-ERRH-99", status: "passed" })).status).toBe(400);
    expect((await save({ id: "API-AOBJ-01", status: "passed" })).status).toBe(400);
    expect((await save({ id: "WSTG-ERRH-01", status: "passed" }, { id: "WSTG-ERRH-01", status: "finding" })).status).toBe(400);
    expect((await save()).status).toBe(400);
    expect(stored()).toHaveLength(0);
  });

  it("refuses a password in a note or a reason", async () => {
    expect((await save({ id: "WSTG-ERRH-01", status: "passed", note: "The password is Winter2026!" })).json.error).toMatch(/Passwords and keys/);
    expect((await save({ id: "WSTG-ERRH-01", status: "not_tested", reason: "api_key=9f8e7d6c5b" })).status).toBe(400);
    expect(stored()).toHaveLength(0);
  });

  it("won't leave an area marked done with tests not started", async () => {
    db.tables.engagement_coverage = [{ engagement_id: EID, area: "ERRH", status: "done", note: "" }];
    const r = await save({ id: "WSTG-ERRH-01", status: "passed" });
    expect(r.status).toBe(409);
    expect(r.json.error).toMatch(/Error handling \(1 test\).*In progress/);
    expect((await save({ id: "WSTG-ERRH-01", status: "passed" }, { id: "WSTG-ERRH-02", status: "passed" })).status).toBe(200);
    expect((await save({ id: "WSTG-ERRH-02", status: "not_started" })).status).toBe(409);
    expect((await save({ id: "WSTG-ATHN-01", status: "passed" })).status).toBe(200);
  });

  it("is open whenever the test areas are, and fixed once the report is published", async () => {
    for (const state of ["scoped", "closed"]) {
      db.tables.engagements[0].state = state;
      expect((await save({ id: "WSTG-ERRH-01", status: "passed" })).status).toBe(200);
    }
    for (const status of ["published", "acknowledged"]) {
      db.tables.engagement_reports = [{ engagement_id: EID, status }];
      expect((await save({ id: "WSTG-ERRH-01", status: "finding" })).status).toBe(409);
    }
    expect(stored()[0].status).toBe("passed");
  });

  it.each(["engagement_reports", "engagement_coverage", "engagement_checklist"])("changes nothing when %s can't be read", async (table) => {
    db.failing[table] = { message: "down" };
    expect((await save({ id: "WSTG-ERRH-01", status: "passed" })).status).toBe(500);
    expect(stored()).toHaveLength(0);
    expect(h.audit).not.toHaveBeenCalled();
  });
});
