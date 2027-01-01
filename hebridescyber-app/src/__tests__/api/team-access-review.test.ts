// /api/team/access-review: the owner confirms who should still be on the team,
// and what they confirmed is kept in the activity log.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const { holder, auth, audit } = vi.hoisted(() => ({ holder: { db: null as MemoryDb | null }, auth: vi.fn(), audit: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: auth,
  supabaseAdmin: new Proxy({}, { get: (_t, prop) => (holder.db!.client as unknown as Record<string | symbol, unknown>)[prop] }),
}));
vi.mock("@/lib/audit", () => ({ recordAuditEvent: audit, logAuditEvent: audit }));
import handler from "@/pages/api/team/access-review";

const OWNER = "owner-1";
const none = { access_reviewed_at: null, access_review_months: null, access_review_due_on: null, access_review_reminded_at: null };

beforeEach(() => {
  holder.db = memoryDb({
    teams: [{ id: "t1", name: "Harbour", owner_id: OWNER, ...none }, { id: "t2", name: "Pier", owner_id: "owner-2", ...none }],
    team_members: [
      { team_id: "t1", user_id: "m1", role: "admin", joined_at: "2026-10-01T00:00:00Z" },
      { team_id: "t1", user_id: "m2", role: "member", joined_at: "2026-11-01T00:00:00Z" },
      { team_id: "t2", user_id: "m3", role: "member", joined_at: "2026-11-01T00:00:00Z" },
    ],
    users: [{ id: "m1", email: "sam@example.test" }, { id: "m2", email: "jo@example.test" }, { id: "m3", email: "other@example.test" }],
  });
  holder.db.functions.team_members_without_two_step = () => ["m2"];
  holder.db.functions.team_members_last_active = () => [{ user_id: "m1", last_active: "2026-12-30T09:15:00Z" }, { user_id: "m2", last_active: null }];
  auth.mockReset().mockResolvedValue({ ownerId: OWNER, via: "session" });
  audit.mockReset().mockResolvedValue(true);
});

type Body = { error?: string; reviewed_at?: string | null; every_months?: number | null; due_on?: string | null; people?: Array<Record<string, unknown>> };
async function call(method: RequestMethod, body: Record<string, unknown> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body });
  await handler(req, res);
  return { status: res._getStatusCode(), body: res._getJSONData() as Body };
}
const team = (id = "t1") => holder.db!.tables.teams.find((t) => t.id === id)!;
const SEEN = [{ user_id: "m1", role: "admin" }, { user_id: "m2", role: "member" }];

describe("reviewing who has access", () => {
  it("lists each person with what the owner needs to decide, and nobody from another team", async () => {
    const { status, body } = await call("GET");
    expect(status).toBe(200);
    expect(body).toEqual({
      reviewed_at: null, every_months: null, due_on: null,
      people: [
        { user_id: "m1", email: "sam@example.test", role: "admin", joined_at: "2026-10-01T00:00:00Z", two_step: true, last_active: "2026-12-30T09:15:00Z" },
        { user_id: "m2", email: "jo@example.test", role: "member", joined_at: "2026-11-01T00:00:00Z", two_step: false, last_active: null },
      ],
    });
  });

  it("records who was confirmed, then sets when the next one is due", async () => {
    await call("PATCH", { every_months: 6 });
    audit.mockClear();
    const { status, body } = await call("POST", { people: SEEN });
    expect(status).toBe(200);
    expect(audit).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({
      action: "team.access_reviewed", ownerId: OWNER, actorId: OWNER, resourceId: "t1",
      metadata: { people: ["sam@example.test: admin, two-factor on, last here 30 December 2026", "jo@example.test: member, two-factor off, not signed in yet"] },
    }));
    expect(team()).toMatchObject({ access_reviewed_at: body.reviewed_at, access_review_due_on: body.due_on, access_review_reminded_at: null });
    const months = (Date.parse(body.due_on!) - Date.now()) / 86_400_000;
    expect(months).toBeGreaterThan(178);
    expect(months).toBeLessThan(187);
    expect(team("t2")).toMatchObject(none);
  });

  it("refuses when the team isn't what the owner was looking at", async () => {
    for (const people of [SEEN.slice(0, 1), [SEEN[0], { user_id: "m2", role: "admin" }], [...SEEN, { user_id: "m3", role: "member" }], [SEEN[0], SEEN[0]]]) {
      const { status, body } = await call("POST", { people });
      expect([status, body.error]).toEqual([409, "The team has changed since you opened this. Check the list again."]);
    }
    expect(audit).not.toHaveBeenCalled();
    expect(team().access_reviewed_at).toBeNull();
  });

  it("doesn't count as done when it couldn't be recorded, or the team couldn't be read", async () => {
    audit.mockResolvedValue(false);
    expect((await call("POST", { people: SEEN })).status).toBe(500);
    expect(team().access_reviewed_at).toBeNull();
    holder.db!.fail({ table: "users", op: "select", message: "timeout" });
    expect((await call("GET")).status).toBe(500);
  });

  it("asks again every 3, 6 or 12 months, or not at all", async () => {
    expect((await call("PATCH", { every_months: 5 })).status).toBe(400);
    expect((await call("PATCH", { every_months: 3 })).body.due_on).toEqual(expect.any(String));
    team().access_review_reminded_at = "2026-12-01T00:00:00Z";
    expect((await call("PATCH", { every_months: null })).body).toEqual({ every_months: null, due_on: null });
    expect(team()).toMatchObject({ access_review_months: null, access_review_due_on: null, access_review_reminded_at: null });
    expect(audit.mock.calls.map(([, e]) => [e.action, e.metadata])).toEqual([["team.access_review_schedule", { every_months: 3 }], ["team.access_review_schedule", { every_months: "off" }]]);
  });

  it("is for the signed-in owner only", async () => {
    auth.mockResolvedValue({ ownerId: "m1", via: "session" }); // an admin of the team, not its owner
    for (const m of ["GET", "POST", "PATCH"] as const) expect((await call(m, m === "POST" ? { people: SEEN } : { every_months: 3 })).status).toBe(404);
    auth.mockResolvedValue({ ownerId: OWNER, via: "key" });
    expect((await call("GET")).status).toBe(403);
    auth.mockResolvedValue(null);
    expect((await call("GET")).status).toBe(401);
    auth.mockResolvedValue({ ownerId: OWNER, via: "session" });
    expect((await call("DELETE")).status).toBe(405);
    expect(audit).not.toHaveBeenCalled();
  });

  it("says it isn't ready before the migration", async () => {
    holder.db!.fail({ table: "teams", op: "select", message: "column teams.access_reviewed_at does not exist", code: "42703" });
    expect((await call("GET")).status).toBe(503);
  });
});
