import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const m = vi.hoisted(() => ({ auth: vi.fn(), gate: vi.fn(), limit: vi.fn(), ssrf: vi.fn(), audit: vi.fn(), row: vi.fn(), updates: [] as Array<{ patch: Record<string, unknown>; where: Array<[string, unknown]> }>, reads: [] as Array<[string, unknown]> }));

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: m.auth,
  supabaseAdmin: {
    from: () => {
      const read = { eq: (c: string, v: unknown) => (m.reads.push([c, v]), read), maybeSingle: () => m.row() };
      return {
        select: () => read,
        update: (patch: Record<string, unknown>) => {
          const where: Array<[string, unknown]> = [];
          m.updates.push({ patch, where });
          const q = { eq: (c: string, v: unknown) => (where.push([c, v]), q), then: (r: (v: unknown) => void) => r({ error: null }) };
          return q;
        },
      };
    },
  },
}));
vi.mock("@/lib/planAccess", () => ({ planGate: m.gate }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.limit }));
vi.mock("@/lib/ownership", () => ({ validateNoSsrf: m.ssrf }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: m.audit }));

import handler from "@/pages/api/webhooks/test";
import { verifySignatureHeader } from "@/lib/webhooks";

const ID = "44444444-4444-4444-8444-444444444444";
const TEAMS = "https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x";
const hook = (over = {}) => ({ data: { id: ID, url: TEAMS, secret: "whsec_x", disabled_at: null, ...over }, error: null });
const fetchMock = vi.fn();

async function call(method: RequestMethod = "POST", body: Record<string, unknown> = { id: ID }) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body });
  await handler(req, res);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return { status: res._getStatusCode(), body: res._getJSONData() as any };
}

beforeEach(() => {
  vi.clearAllMocks();
  m.updates.length = 0;
  m.reads.length = 0;
  m.auth.mockResolvedValue({ ownerId: "owner-1", via: "session" });
  m.gate.mockResolvedValue("allowed");
  m.limit.mockResolvedValue({ allowed: true });
  m.ssrf.mockResolvedValue("ok");
  m.row.mockResolvedValue(hook());
  fetchMock.mockReset().mockResolvedValue({ ok: true, status: 202 });
  vi.stubGlobal("fetch", fetchMock);
});

describe("POST /api/webhooks/test", () => {
  it("sends Teams a card, to the caller's own webhook only", async () => {
    expect(await call()).toEqual({ status: 200, body: { ok: true, turned_on: false } });
    expect(m.reads).toEqual(expect.arrayContaining([["id", ID], ["owner", "owner-1"]]));
    expect(JSON.parse(fetchMock.mock.calls[0][1].body).type).toBe("message");
    expect(fetchMock.mock.calls[0][1].redirect).toBe("manual");
    expect(m.audit).not.toHaveBeenCalled();
  });

  it("turns a switched-off webhook back on once a test gets through", async () => {
    m.row.mockResolvedValue(hook({ disabled_at: "2026-12-01T00:00:00Z" }));
    expect((await call()).body).toEqual({ ok: true, turned_on: true });
    expect(m.updates[0].patch).toMatchObject({ disabled_at: null, failure_count: 0, last_error: null });
    expect(m.updates[0].where).toEqual(expect.arrayContaining([["owner", "owner-1"]]));
    expect(m.audit).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "webhook.turned_on", ownerId: "owner-1", resourceId: ID }));
  });

  it("can sign with the secret being switched to, and then changes nothing", async () => {
    const url = "https://hooks.example.test/a";
    m.row.mockResolvedValue(hook({ url, secret: "whsec_old", next_secret: "whsec_new", disabled_at: "2026-12-01T00:00:00Z" }));
    expect(await call("POST", { id: ID, new_secret: true })).toEqual({ status: 200, body: { ok: true, turned_on: false } });
    const [, init] = fetchMock.mock.calls[0];
    expect(verifySignatureHeader("whsec_new", init.body, init.headers["hc-signature"])).toBe(true);
    expect(verifySignatureHeader("whsec_old", init.body, init.headers["hc-signature"])).toBe(false);
    expect(m.updates).toEqual([]);

    fetchMock.mockClear();
    m.row.mockResolvedValue(hook({ url, secret: "whsec_old", next_secret: null }));
    expect((await call("POST", { id: ID, new_secret: true })).status).toBe(409);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("leaves it off, and says why, when the test fails", async () => {
    m.row.mockResolvedValue(hook({ disabled_at: "2026-12-01T00:00:00Z" }));
    fetchMock.mockResolvedValue({ ok: false, status: 400 });
    const res = await call();
    expect(res.status).toBe(502);
    expect(res.body.error).toContain("HTTP 400");
    expect(m.updates[0].patch).not.toHaveProperty("disabled_at");
    expect(m.updates[0].patch).toMatchObject({ last_error: "HTTP 400" });
    expect(m.audit).not.toHaveBeenCalled();
  });

  it("signs a test to an ordinary address", async () => {
    m.row.mockResolvedValue(hook({ url: "https://hooks.example.test/a" }));
    await call();
    const [, init] = fetchMock.mock.calls[0];
    expect(init.headers["hc-event"]).toBe("webhook.test");
    expect(init.headers["hc-signature"]).toMatch(/^t=\d+,v1=[0-9a-f]{64}$/);
    expect(JSON.parse(init.body).event).toBe("webhook.test");
    expect(m.gate).not.toHaveBeenCalled();
  });

  it("sends nothing to a private address", async () => {
    m.ssrf.mockRejectedValue(new Error("private range"));
    expect((await call()).status).toBe(502);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("refuses everyone it should", async () => {
    expect((await call("GET")).status).toBe(405);
    expect((await call("POST", { id: "nope" })).status).toBe(400);
    m.gate.mockResolvedValue("denied");
    expect((await call()).status).toBe(403);
    m.gate.mockResolvedValue("error");
    expect((await call()).status).toBe(500);
    m.gate.mockResolvedValue("allowed");
    m.row.mockResolvedValue({ data: null, error: null });
    expect((await call()).status).toBe(404);
    m.row.mockResolvedValue({ data: null, error: { message: "down" } });
    expect((await call()).status).toBe(500);
    m.limit.mockResolvedValue({ allowed: false, retryAfterSeconds: 60 });
    expect((await call()).status).toBe(429);
    m.auth.mockResolvedValue({ ownerId: "owner-1", via: "api_key" });
    expect((await call()).status).toBe(403);
    m.auth.mockResolvedValue(null);
    expect((await call()).status).toBe(401);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
