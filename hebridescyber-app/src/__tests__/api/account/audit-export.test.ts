// GET /api/account/audit-export (docs/THREAT-WATCH.md §9): the export contains
// only the caller's account, over an in-memory audit_logs table holding two
// accounts' rows.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";
import type { SupabaseClient } from "@supabase/supabase-js";
import { AUDIT_EXPORT_MAX_ROWS, csvCell, loadAuditExport, readWindow, toCsv } from "@/lib/auditExport";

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

/** An audit log that answers as Supabase does: never more than 1,000 rows, whatever is asked for. */
function cappedAuditLog(rows: Array<Record<string, unknown>>): SupabaseClient {
  const from = () => {
    let first = 0;
    let last = Infinity;
    const b: Record<string, unknown> = {};
    for (const m of ["select", "eq", "like", "gte", "lte", "order"]) b[m] = () => b;
    b.limit = (n: number) => ((last = n - 1), b);
    b.range = (a: number, z: number) => ((first = a), (last = z), b);
    b.then = (resolve: (v: unknown) => unknown) => Promise.resolve({ data: rows.slice(first, Math.min(last + 1, first + 1000)), error: null }).then(resolve);
    return b;
  };
  return { from } as unknown as SupabaseClient;
}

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
    expect(csv.split("\r\n")[0]).toBe("created_at,action,actor,actor_email,resource_type,resource_id,metadata");
    expect(csv).toContain("threat_alert.sent");
    expect(csv).not.toContain("t9");
    expect(holder.db!.rows("audit_logs").some((r) => r.action === "audit_log.exported" && r.owner === OWNER)).toBe(true);
  });

  it("exports every event past the 1,000 rows Supabase sends at once, and says when it had to stop", async () => {
    const rows = (n: number) => Array.from({ length: n }, (_, i) => ({ id: `a-${String(i).padStart(5, "0")}`, owner: OWNER, actor: null, actor_email: null, action: "threat_alert.sent", resource_type: "threat", resource_id: `r${i}`, metadata: null, created_at: new Date(NOW - 86_400_000 - i * 1000).toISOString() }));
    const load = async (n: number) => {
      const answered = await loadAuditExport(cappedAuditLog(rows(n)), OWNER, "threat", { from: ago(30), to: ago(0) });
      if (!answered.ok) throw new Error(answered.error);
      return answered;
    };
    const all = await load(2500);
    expect(all.rows).toHaveLength(2500);
    expect(new Set(all.rows.map((r) => r.resource_id)).size).toBe(2500);
    expect(all.rows[0].resource_id).toBe("r0"); // newest first
    expect(all.truncated).toBe(false);
    const cut = await load(AUDIT_EXPORT_MAX_ROWS + 1);
    expect(cut.rows).toHaveLength(AUDIT_EXPORT_MAX_ROWS);
    expect(cut.truncated).toBe(true);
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
    expect((await call({ from: ago(120), to: ago(0) }))._getStatusCode()).toBe(400);
    authMock.mockResolvedValue(null);
    expect((await call({}))._getStatusCode()).toBe(401);
  });
});

describe("auditExport helpers", () => {
  it("neutralises spreadsheet formulas and quotes", () => {
    expect(csvCell("=HYPERLINK(1)")).toBe(`"'=HYPERLINK(1)"`);
    expect(csvCell('say "hi"')).toBe(`"say ""hi"""`);
    expect(csvCell({ a: 1 })).toBe(`"{""a"":1}"`);
    expect(toCsv([])).toBe("created_at,action,actor,actor_email,resource_type,resource_id,metadata\r\n");
  });

  it("defaults to 30 days and caps a request at 90", () => {
    const now = new Date("2026-12-15T00:00:00.000Z");
    expect(readWindow(undefined, undefined, now)).toEqual({ from: "2026-11-15T00:00:00.000Z", to: "2026-12-15T00:00:00.000Z" });
    expect(readWindow("2026-01-01", "2026-12-15", now)).toHaveProperty("error");
    expect(readWindow("nope", undefined, now)).toHaveProperty("error");
  });
});
