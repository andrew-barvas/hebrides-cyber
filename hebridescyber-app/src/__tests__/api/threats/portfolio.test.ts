// The portfolio's two routes (E-80 phase 6) over the in-memory database:
// Agency only, session only, read only, and the CSV's own rules.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { MemoryDb } from "@/lib/threatWatch/testDb";

const { authMock, limitMock, auditMock, holder } = vi.hoisted(() => ({ authMock: vi.fn(), limitMock: vi.fn(), auditMock: vi.fn(), holder: { db: null as unknown } }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: { from: (t: string) => (holder.db as MemoryDb).client.from(t) },
}));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: limitMock }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: auditMock }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));

import { memoryDb } from "@/lib/threatWatch/testDb";
import portfolioHandler from "@/pages/api/threats/portfolio";
import metricsHandler from "@/pages/api/threats/portfolio/metrics";
import schedulesHandler from "@/pages/api/threats/portfolio/schedules";

const routes = [
  ["portfolio", portfolioHandler],
  ["metrics", metricsHandler],
] as const;

let db: MemoryDb;
async function call(handler: (req: NextApiRequest, res: NextApiResponse) => unknown, opts: { method?: RequestMethod; query?: Record<string, string>; body?: unknown } = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: opts.method ?? "GET", query: opts.query ?? {}, body: (opts.body ?? {}) as never });
  await handler(req, res);
  const data = res._getData();
  const text = Buffer.isBuffer(data) ? data.toString("latin1") : String(data ?? "");
  return { status: res._getStatusCode(), text, body: text.startsWith("{") ? JSON.parse(text) : null, header: (h: string) => res.getHeader(h) };
}

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  vi.spyOn(console, "error").mockImplementation(() => {});
  authMock.mockReset().mockResolvedValue({ ownerId: "msp", via: "session" });
  limitMock.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  auditMock.mockReset().mockResolvedValue(undefined);
  const snapshot = {
    schema: 1, version: 1, publishedAt: "2026-12-10T00:00:00Z", changeNote: null, slug: "big-one", name: "Big one", severity: "high", summary: "", affectedText: "", fixText: "", mitigationText: null, blogSlug: null,
    disclosedAt: null, cves: [], rules: [{ id: "r", source: "web_tech" }], safeChecks: [], guidance: { fix: [], afterPatch: [] }, sources: [],
  };
  db = memoryDb({
    users: ["msp", "client", "stranger"].map((id) => ({ id, email: `${id}@example.test`, is_admin: false })),
    subscriptions: [
      { owner: "msp", plan: "agency", status: "active" },
      { owner: "client", plan: "pro", status: "active" },
      { owner: "stranger", plan: "pro", status: "active" },
    ],
    teams: [{ id: "t-client", owner_id: "client" }, { id: "t-stranger", owner_id: "stranger" }],
    team_members: [{ team_id: "t-client", user_id: "msp", role: "auditor" }],
    threats: [{ id: "t1", slug: "big-one", status: "published", current_version: 1, published_at: "2026-12-10T00:00:00Z" }],
    threat_versions: [{ threat_id: "t1", version: 1, snapshot }],
    threat_owner_summaries: ["client", "stranger"].map((owner) => ({ owner, threat_id: "t1", exposed: 1, possibly: 0, not_seen: 0, error: 0, fixed: 0, check_failed: 0, updated_at: "2026-12-14T00:00:00Z" })),
  });
  holder.db = db;
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe.each(routes)("%s: who can reach it", (_n, handler) => {
  it("is hidden when off, GET only, signed in, and session only", async () => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect((await call(handler)).status).toBe(404);
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
    for (const method of ["POST", "PUT", "PATCH", "DELETE"] as const) expect((await call(handler, { method })).status).toBe(405);
    authMock.mockResolvedValueOnce(null);
    expect((await call(handler)).status).toBe(401);
    authMock.mockResolvedValueOnce({ ownerId: "msp", via: "key" });
    expect((await call(handler)).status).toBe(403);
  });

  it.each(["pro", "basic", "lookout_essentials"])("needs the caller's own Agency plan, whatever the client has: %s", async (plan) => {
    db.rows("subscriptions")[0].plan = plan;
    expect(await call(handler)).toMatchObject({ status: 403, body: { code: "plan_required" } });
  });

  it("a plan that can't be read is an error, not a refusal", async () => {
    db.fail({ table: "subscriptions", op: "select", message: "boom", once: true });
    const r = await call(handler);
    expect(r.status).toBe(500);
    expect(r.text).not.toContain("boom");
  });

  it("answers for the caller's clients and nobody else, and isn't cached", async () => {
    const r = await call(handler);
    expect(r.status).toBe(200);
    expect(r.header("Cache-Control")).toBe("private, no-store");
    expect(r.text).toContain("client@example.test");
    expect(r.text).not.toContain("stranger");
  });

  it("pauses with the board's switch", async () => {
    db.tables.tool_kill_switches = [{ tool_name: "threat_watch.board", disabled: true }];
    expect(await call(handler)).toMatchObject({ status: 503, body: { code: "paused" } });
  });

  it("never shows the database's own error", async () => {
    for (const table of ["threats", "threat_owner_summaries", "threat_exposures"]) db.fail({ table, op: "select", message: "secret detail" });
    expect((await call(handler)).text).not.toContain("secret detail");
  });
});

it("without the threats there is no page, and the fix times are unread rather than empty", async () => {
  for (const table of ["threats", "threat_exposures"]) db.fail({ table, op: "select", message: "boom" });
  expect((await call(portfolioHandler)).status).toBe(500);
  expect((await call(metricsHandler)).body.metrics).toMatchObject({ overall: null, clients: [{ state: "unread" }, { state: "unread" }] });
});

describe("?format=csv", () => {
  const csv = () => call(portfolioHandler, { query: { format: "csv" } });

  it("downloads, and is audited", async () => {
    const r = await csv();
    expect(r.status).toBe(200);
    expect(r.header("Content-Type")).toBe("text/csv; charset=utf-8");
    expect(r.header("Content-Disposition")).toMatch(/^attachment; filename="threat-watch-clients-\d{4}-\d{2}-\d{2}\.csv"$/);
    expect(r.text).toContain("client@example.test,Read only,Big one");
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "threat_portfolio.exported", ownerId: "msp", metadata: { format: "csv", accounts: 2, threats: 1 } }));
  });

  it("is rate limited; the page isn't, and isn't audited", async () => {
    limitMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 });
    const r = await csv();
    expect([r.status, r.header("Retry-After")]).toEqual([429, "9"]);
    expect((await call(portfolioHandler)).status).toBe(200);
    expect(auditMock).not.toHaveBeenCalled();
  });

  it("refuses a file that would be missing the clients, and an unknown format", async () => {
    expect((await call(portfolioHandler, { query: { format: "xlsx" } })).status).toBe(400);
    db.fail({ table: "team_members", op: "select", message: "boom" });
    const r = await csv();
    expect(r.status).toBe(500);
    expect(r.body.error).toContain("would be incomplete");
    expect(auditMock).not.toHaveBeenCalled();
    expect((await call(portfolioHandler)).body.portfolio).toMatchObject({ clientsRead: false });
  });
});

describe("?format=pdf, the internal all-clients report", () => {
  it("downloads a PDF marked internal, rate limited and audited like the CSV", async () => {
    const r = await call(portfolioHandler, { query: { format: "pdf" } });
    expect(r.status).toBe(200);
    expect(r.header("Content-Type")).toBe("application/pdf");
    expect(r.header("Content-Disposition")).toMatch(/^attachment; filename="internal-threat-watch-all-clients-\d{4}-\d{2}-\d{2}\.pdf"$/);
    expect(r.text.startsWith("%PDF-")).toBe(true);
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "threat_portfolio.exported", metadata: { format: "pdf", accounts: 2, threats: 1 } }));
    limitMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 });
    expect((await call(portfolioHandler, { query: { format: "pdf" } })).status).toBe(429);
  });

  it("is refused below Agency, and when the clients can't be listed", async () => {
    db.fail({ table: "team_members", op: "select", message: "boom" });
    expect((await call(portfolioHandler, { query: { format: "pdf" } })).status).toBe(500);
    authMock.mockResolvedValue({ ownerId: "client", via: "session" });
    expect((await call(portfolioHandler, { query: { format: "pdf" } })).body).toMatchObject({ code: "plan_required" });
  });
});

describe("/api/threats/portfolio/schedules", () => {
  it("sets one up for the caller's own account, to their own people only", async () => {
    db.tables.scheduled_reports = [];
    const made = await call(schedulesHandler, { method: "POST", body: { format: "pdf", frequency: "weekly", recipients: ["msp@example.test"] } });
    expect(made.status).toBe(201);
    expect(db.rows("scheduled_reports")[0]).toMatchObject({ owner: "msp", kind: "threat_portfolio" });
    expect((await call(schedulesHandler, { method: "POST", body: { format: "pdf", frequency: "weekly", recipients: ["client@example.test"] } })).body).toMatchObject({ code: "recipient_not_on_account" });
    expect((await call(schedulesHandler)).body.schedules).toHaveLength(1);
    const id = "11111111-1111-4111-8111-111111111111";
    db.rows("scheduled_reports")[0].id = id;
    expect((await call(schedulesHandler, { method: "PATCH", body: { id, enabled: false } })).body.schedule).toMatchObject({ enabled: false });
    expect((await call(schedulesHandler, { method: "PATCH", body: { enabled: false } })).status).toBe(400);
    expect((await call(schedulesHandler, { method: "DELETE", body: { id } })).status).toBe(204);
  });

  it("is Agency only and hidden when Threat Watch is off", async () => {
    authMock.mockResolvedValue({ ownerId: "client", via: "session" });
    expect((await call(schedulesHandler)).body).toMatchObject({ code: "plan_required" });
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect((await call(schedulesHandler)).status).toBe(404);
  });
});
