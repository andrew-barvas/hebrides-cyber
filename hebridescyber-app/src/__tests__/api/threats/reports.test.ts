// Threat Watch reports (E-80 phase 7b): run now, schedules and trends, over
// the in-memory database with the real libraries behind them. The exposures
// list itself is the database's (threat_exposure_page), so it is stubbed.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { MemoryDb } from "@/lib/threatWatch/testDb";

const { authMock, gateMock, rateMock, holder, list } = vi.hoisted(() => ({
  authMock: vi.fn(),
  gateMock: vi.fn(),
  rateMock: vi.fn(),
  holder: { db: null as unknown },
  list: { loadExposureList: vi.fn(), countExposures: vi.fn() },
}));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: { from: (t: string) => (holder.db as MemoryDb).client.from(t) },
}));
vi.mock("@/lib/planAccess", async (orig) => ({ ...(await orig<typeof import("@/lib/planAccess")>()), planGate: gateMock }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: rateMock }));
vi.mock("@/lib/threatWatch/exposureList", async (orig) => ({ ...(await orig<typeof import("@/lib/threatWatch/exposureList")>()), ...list }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));

import { memoryDb } from "@/lib/threatWatch/testDb";
import reportHandler from "@/pages/api/threats/report/index";
import schedulesHandler from "@/pages/api/threats/report/schedules";
import trendsHandler from "@/pages/api/threats/trends";

const id = (n: number) => `0000000${n}-0000-4000-8000-000000000000`;
const OWNER = id(1), ADMIN = id(2), AUDITOR = id(4), STRANGER = id(5), VIEW = id(8);

let db: MemoryDb;
type Reply = { status: number; body: string; headers: (h: string) => unknown };
async function call(handler: (req: NextApiRequest, res: NextApiResponse) => unknown, method: RequestMethod, opts: { as?: string; body?: unknown; query?: Record<string, string> } = {}): Promise<Reply> {
  if (opts.as) authMock.mockResolvedValueOnce({ ownerId: opts.as, via: "session" });
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: opts.query ?? {}, body: (opts.body ?? {}) as never });
  await handler(req, res);
  const data = res._getData();
  return { status: res._getStatusCode(), body: Buffer.isBuffer(data) ? data.toString("latin1") : String(data ?? ""), headers: (h) => res.getHeader(h) };
}
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: Reply): any => JSON.parse(r.body || "{}");

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  authMock.mockReset().mockResolvedValue({ ownerId: OWNER, via: "session" });
  gateMock.mockReset().mockResolvedValue("ok");
  rateMock.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  list.loadExposureList.mockReset().mockResolvedValue({ ok: true, exposures: [], nextCursor: null });
  list.countExposures.mockReset().mockResolvedValue(0);
  vi.spyOn(console, "error").mockImplementation(() => {});
  db = memoryDb({
    users: [OWNER, ADMIN, AUDITOR, STRANGER].map((u, i) => ({ id: u, email: `${["owner", "admin", "auditor", "stranger"][i]}@example.test` })),
    teams: [{ id: "team", owner_id: OWNER }],
    team_members: [
      { team_id: "team", user_id: ADMIN, role: "admin" },
      { team_id: "team", user_id: AUDITOR, role: "auditor" },
    ],
    saved_views: [{ id: VIEW, owner: OWNER, created_by: OWNER, scope: "threat_exposures", name: "Everything", shared: true, is_default: false, filters: {}, sort: "priority", group_by: null, columns: [], updated_at: "x" }],
    account_tags: [],
    scheduled_reports: [],
    threat_risk_acceptances: [],
    threat_exposure_mitigations: [],
    threat_exposure_events: [{ id: 1, exposure_id: "e1", owner: OWNER, at: new Date().toISOString(), kind: "opened", to_value: "open" }],
  });
  holder.db = db;
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("who can reach them", () => {
  const routes = [
    ["report", reportHandler, "GET"],
    ["schedules", schedulesHandler, "GET"],
    ["trends", trendsHandler, "GET"],
  ] as const;
  it.each(routes)("%s: hidden when off, session only, Pro, the caller's own account or a team's", async (_n, handler, method) => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect((await call(handler, method)).status).toBe(404);
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
    expect((await call(handler, "PUT")).status).toBe(405);
    authMock.mockResolvedValueOnce(null);
    expect((await call(handler, method)).status).toBe(401);
    expect((await call(handler, method, { as: STRANGER, query: { account: OWNER } })).status).toBe(404);
    gateMock.mockImplementation(async (_s: unknown, _o: string, tier: string) => (tier === "pro" ? "denied" : "ok"));
    expect(json(await call(handler, method)).code).toBe("plan_required");
  });
});

describe("GET /api/threats/report", () => {
  it("makes the PDF without a browser, as the caller, and audits it", async () => {
    const r = await call(reportHandler, "GET", { as: ADMIN, query: { account: OWNER, view: VIEW } });
    expect(r.status).toBe(200);
    expect(r.headers("Content-Type")).toBe("application/pdf");
    expect(r.body.startsWith("%PDF-")).toBe(true);
    expect(list.loadExposureList.mock.calls[0][1]).toMatchObject({ ownerId: OWNER, viewerId: ADMIN });
    expect(db.rows("audit_logs").at(-1)).toMatchObject({ action: "threat_report.run", actor: ADMIN, owner: OWNER });
  });

  it("CSV and JSON, and an auditor can run one", async () => {
    expect((await call(reportHandler, "GET", { query: { format: "csv" } })).headers("Content-Type")).toContain("text/csv");
    const j = await call(reportHandler, "GET", { as: AUDITOR, query: { account: OWNER, format: "json", sections: "headline,trends" } });
    expect(j.status).toBe(200);
    expect(json(j)).toMatchObject({ headline: { total: 0 }, trends: expect.any(Array), exposures: [] });
  });

  it("refuses what it doesn't know, a view it can't find and too many", async () => {
    expect((await call(reportHandler, "GET", { query: { format: "docx" } })).status).toBe(400);
    expect((await call(reportHandler, "GET", { query: { sections: "everything" } })).status).toBe(400);
    expect(json(await call(reportHandler, "GET", { query: { view: "nope" } })).code).toBe("view_missing");
    expect(json(await call(reportHandler, "GET", { query: { view: id(9) } })).code).toBe("view_missing");
    rateMock.mockResolvedValueOnce({ allowed: false, retryAfterSeconds: 60 });
    const limited = await call(reportHandler, "GET");
    expect([limited.status, limited.headers("Retry-After")]).toEqual([429, "60"]);
  });

  it("a list it can't read is a fixed 500, not an empty report", async () => {
    list.loadExposureList.mockResolvedValueOnce({ ok: false, status: 500, error: "relation threat_exposures leaked" });
    const r = await call(reportHandler, "GET");
    expect(r.status).toBe(500);
    expect(r.body).not.toContain("leaked");
  });
});

describe("/api/threats/report/schedules", () => {
  const body = { view_id: VIEW, sections: ["headline"], format: "pdf", frequency: "monthly", recipients: ["admin@example.test"] };

  it("an admin sets one up for the team's account; an auditor reads but can't", async () => {
    const made = await call(schedulesHandler, "POST", { as: ADMIN, query: { account: OWNER }, body });
    expect(made.status).toBe(201);
    expect(db.rows("scheduled_reports")[0]).toMatchObject({ owner: OWNER, kind: "threat_watch", created_by: ADMIN });
    expect((await call(schedulesHandler, "POST", { as: AUDITOR, query: { account: OWNER }, body })).status).toBe(403);
    expect(json(await call(schedulesHandler, "GET", { as: AUDITOR, query: { account: OWNER } })).schedules).toHaveLength(1);
  });

  it("changes and removes one, and refuses a recipient off the account", async () => {
    const post = await call(schedulesHandler, "POST", { body });
    expect([post.status, post.body]).toEqual([201, expect.stringContaining('"id"')]);
    // Postgres gives a uuid; the in-memory database doesn't.
    db.rows("scheduled_reports")[0].id = id(7);
    const made = { id: id(7) };
    const patched = await call(schedulesHandler, "PATCH", { body: { id: made.id, enabled: false } });
    expect([patched.status, patched.body]).toEqual([200, expect.stringContaining('"enabled":false')]);
    expect((await call(schedulesHandler, "PATCH", { body: { enabled: false } })).status).toBe(400);
    expect(json(await call(schedulesHandler, "PATCH", { body: { id: made.id, recipients: ["someone@elsewhere.example"] } })).code).toBe("recipient_not_on_account");
    expect((await call(schedulesHandler, "DELETE", { body: { id: made.id } })).status).toBe(204);
    expect((await call(schedulesHandler, "DELETE", { body: { id: made.id } })).status).toBe(404);
  });
});

describe("GET /api/threats/trends", () => {
  it("answers the months, and a history it can't read is a 500", async () => {
    const r = await call(trendsHandler, "GET");
    expect(json(r).trends).toHaveLength(6);
    expect(json(r).trends.at(-1)).toMatchObject({ partial: true, openExposedAtEnd: 0 });
    db.fail({ table: "threat_exposure_events", op: "select", message: "boom", once: true });
    expect((await call(trendsHandler, "GET")).status).toBe(500);
  });
});
