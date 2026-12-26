// GET /api/account/audit-export (docs/THREAT-WATCH.md §9): the export contains
// only the caller's account, over an in-memory audit_logs table holding two
// accounts' rows.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";
import { AUDIT_EXPORT_MAX_ROWS, csvCell, readWindow, toCsv } from "@/lib/auditExport";

const { holder, authMock } = vi.hoisted(() => ({ holder: { db: null as MemoryDb | null }, authMock: vi.fn() }));

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: new Proxy({}, { get: (_t, prop) => (holder.db!.client as unknown as Record<string | symbol, unknown>)[prop] }),
}));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));

import handler from "@/pages/api/account/audit-export";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;

const OWNER = "11111111-1111-4111-8111-111111111111";
const OTHER = "22222222-2222-4222-8222-222222222222";
const ADMIN = "33333333-3333-4333-8333-333333333333";
const NOW = Date.now();
const ago = (days: number) => new Date(NOW - days * 86_400_000).toISOString();

beforeEach(() => {
  holder.db = memoryDb({
    audit_logs: [
      { id: "1", owner: OWNER, actor: null, actor_email: null, action: "threat_alert.sent", resource_type: "threat", resource_id: "t1", metadata: { route: "urgent" }, created_at: ago(1) },
      { id: "2", owner: OWNER, actor: OWNER, actor_email: "o@example.test", action: "threat_exposure.status_changed", resource_type: "threat_exposure", resource_id: "e1", metadata: { to: "in_progress" }, created_at: ago(2) },
      { id: "3", owner: OWNER, actor: OWNER, actor_email: "o@example.test", action: "webhook.created", resource_type: "webhook", resource_id: "w1", metadata: null, created_at: ago(2) },
      { id: "4", owner: OTHER, actor: null, actor_email: null, action: "threat_alert.sent", resource_type: "threat", resource_id: "t9", metadata: { secret: "theirs" }, created_at: ago(1) },
      { id: "5", owner: null, actor: OWNER, actor_email: "o@example.test", action: "threat.published", resource_type: "threat", resource_id: "t1", metadata: null, created_at: ago(1) },
      { id: "6", owner: OWNER, actor: null, actor_email: null, action: "threat_alert.sent", resource_type: "threat", resource_id: "old", metadata: null, created_at: ago(60) },
    ],
    teams: [{ id: "team-1", owner_id: OWNER }],
    team_members: [{ team_id: "team-1", user_id: ADMIN, role: "admin" }, { team_id: "team-1", user_id: OTHER, role: "developer" }],
    users: [{ id: OWNER, email: "o@example.test" }],
  });
  authMock.mockResolvedValue({ ownerId: OWNER, via: "session" });
});

function call(query: Record<string, string>) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET", query });
  return Promise.resolve(handler(req, res)).then(() => res);
}

describe("GET /api/account/audit-export", () => {
  it("returns only the caller's account's threat events (JSON)", async () => {
    const res = await call({ prefix: "threat", format: "json" });
    expect(res._getStatusCode()).toBe(200);
    const body = json(res) as { events: Array<{ resource_id: string }>; account: string };
    expect(body.account).toBe(OWNER);
    expect(body.events.map((e) => e.resource_id).sort()).toEqual(["e1", "t1"]);
    expect(JSON.stringify(body)).not.toContain("theirs");
  });

  it("returns CSV, and records the export", async () => {
    const res = await call({ prefix: "threat" });
    expect(res._getHeaders()["content-type"]).toContain("text/csv");
    const csv = res._getData() as string;
    expect(csv.split("\r\n")[0]).toBe("created_at,action,actor,actor_email,resource_type,resource_id,metadata,area,what,who");
    expect(csv).toContain("threat_alert.sent");
    expect(csv).not.toContain("t9");
    expect(holder.db!.rows("audit_logs").some((r) => r.action === "audit_log.exported" && r.owner === OWNER)).toBe(true);
  });

  it("exports every event past the 1,000 rows Supabase sends at once, and gives the rest in a second part", async () => {
    const total = AUDIT_EXPORT_MAX_ROWS + 3;
    holder.db = memoryDb({ audit_logs: Array.from({ length: total }, (_, i) => ({ id: `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`, owner: OWNER, actor: null, actor_email: null, action: "scan.completed", resource_type: "scan", resource_id: `r${i}`, metadata: null, created_at: new Date(NOW - 86_400_000 - i * 1000).toISOString() })) });
    holder.db.maxRows = 1000;
    const first = await call({ format: "json", area: "sites" });
    const a = json(first);
    expect(a.events).toHaveLength(AUDIT_EXPORT_MAX_ROWS);
    expect(a.truncated).toBe(true);
    expect(a.events[0].resource_id).toBe("r0"); // newest first
    expect(first._getHeaders()["x-next-cursor"]).toBe(a.next_cursor);
    const b = json(await call({ format: "json", area: "sites", cursor: a.next_cursor }));
    expect(b.events.map((e: { resource_id: string }) => e.resource_id)).toEqual(["r5000", "r5001", "r5002"]);
    expect(b).toMatchObject({ truncated: false, next_cursor: null });
    expect(holder.db.rows("audit_logs").filter((r) => r.action === "audit_log.exported")).toHaveLength(1);
  });

  it("exports everything unless asked for one area", async () => {
    holder.db!.rows("audit_logs").push({ id: "00000000-0000-4000-8000-000000000001", owner: OWNER, actor: OWNER, actor_email: "o@example.test", action: "team_member.role_changed", resource_type: "team", resource_id: "team", metadata: { email: "m@example.test", new_role: "auditor", target_user_id: ADMIN }, created_at: ago(1) });
    expect(json(await call({ format: "json" })).events.map((e: { action: string }) => e.action)).toEqual(expect.arrayContaining(["team_member.role_changed", "threat_alert.sent"]));
    const team = json(await call({ format: "json", area: "team" })).events;
    expect(team).toEqual([expect.objectContaining({ what: "Team role changed", who: "o@example.test", metadata: { email: "m@example.test", new_role: "auditor" } })]);
  });

  it("lets a team auditor export the account, but not a plain member", async () => {
    const membership = holder.db!.rows("team_members").find((m) => m.user_id === ADMIN)!;
    authMock.mockResolvedValue({ ownerId: ADMIN, via: "session" });
    membership.role = "auditor";
    expect((await call({ account: OWNER }))._getStatusCode()).toBe(200);
    for (const role of ["member", "developer"]) {
      membership.role = role;
      expect((await call({ account: OWNER }))._getStatusCode()).toBe(404);
    }
  });

  it("lets a team admin export the account, but no other role", async () => {
    authMock.mockResolvedValue({ ownerId: ADMIN, via: "session" });
    const ok = await call({ prefix: "threat", format: "json", account: OWNER });
    expect(ok._getStatusCode()).toBe(200);
    expect((json(ok) as { events: unknown[] }).events).toHaveLength(2);
    authMock.mockResolvedValue({ ownerId: OTHER, via: "session" });
    expect((await call({ prefix: "threat", account: OWNER }))._getStatusCode()).toBe(404);
  });

  it("is session only, and checks its parameters", async () => {
    authMock.mockResolvedValue({ ownerId: OWNER, via: "key" });
    expect((await call({}))._getStatusCode()).toBe(403);
    authMock.mockResolvedValue({ ownerId: OWNER, via: "session" });
    expect((await call({ prefix: "scan" }))._getStatusCode()).toBe(400);
    expect((await call({ format: "xml" }))._getStatusCode()).toBe(400);
    expect((await call({ from: ago(400), to: ago(0) }))._getStatusCode()).toBe(400);
    expect((await call({ area: "phishing" }))._getStatusCode()).toBe(400);
    expect((await call({ area: "team", prefix: "threat" }))._getStatusCode()).toBe(400);
    expect((await call({ cursor: "rubbish" }))._getStatusCode()).toBe(400);
    authMock.mockResolvedValue(null);
    expect((await call({}))._getStatusCode()).toBe(401);
  });
});

describe("auditExport helpers", () => {
  it("neutralises spreadsheet formulas and quotes", () => {
    expect(csvCell("=HYPERLINK(1)")).toBe(`"'=HYPERLINK(1)"`);
    expect(csvCell('say "hi"')).toBe(`"say ""hi"""`);
    expect(csvCell({ a: 1 })).toBe(`"{""a"":1}"`);
    expect(toCsv([])).toBe("created_at,action,actor,actor_email,resource_type,resource_id,metadata,area,what,who\r\n");
  });

  it("defaults to 30 days and caps a request at a year", () => {
    const now = new Date("2026-12-15T00:00:00.000Z");
    expect(readWindow(undefined, undefined, now)).toEqual({ from: "2026-11-15T00:00:00.000Z", to: "2026-12-15T00:00:00.000Z" });
    expect(readWindow("2025-01-01", "2026-12-15", now)).toHaveProperty("error");
    expect(readWindow("nope", undefined, now)).toHaveProperty("error");
  });
});
