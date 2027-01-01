// The customer's choice to have a ticket follow each finding of a test. What it
// then does is in src/lib/engagementTickets.test.ts.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";

const h = vi.hoisted(() => ({ access: vi.fn(), rate: vi.fn(), audit: vi.fn(), load: vi.fn(), set: vi.fn(), now: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ supabaseAdmin: {}, authenticateApiRequest: async () => ({ ownerId: "o1", via: "session" }) }));
vi.mock("@/lib/engagementAccess", () => ({ resolveEngagementAccess: h.access }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: h.rate }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: h.audit }));
vi.mock("@/lib/engagementTickets", () => ({ loadTestTickets: h.load, setAutoTickets: h.set, followTestTicketsNow: h.now }));

import handler from "@/pages/api/engagements/[id]/tickets";

const E = { id: "e1", owner: "o1", reference: "HC-1" };
const view = { on: false, tracker: { provider: "jira", destination: "project SEC", autoCloseEnabled: false }, toMake: 3, tickets: [] };

async function call(method: RequestMethod, body?: object) {
  const { req, res } = createMocks({ method, query: { id: "e1" }, body });
  await handler(req as never, res as never);
  return { status: res._getStatusCode(), body: res._getData() ? JSON.parse(res._getData()) : null, res };
}

beforeEach(() => {
  for (const f of Object.values(h)) f.mockReset();
  h.access.mockResolvedValue({ engagement: E, callerId: "o1", isOwner: true });
  h.rate.mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  h.load.mockResolvedValue(view);
  h.set.mockResolvedValue({ ok: true });
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("/api/engagements/{id}/tickets", () => {
  it("shows the choice and the tickets, and keeps them out of any cache", async () => {
    const got = await call("GET");
    expect(got).toMatchObject({ status: 200, body: { ...view, canChange: true } });
    expect(got.res.getHeader("Cache-Control")).toBe("private, no-store");
    expect((await call("DELETE")).status).toBe(405);
  });

  it("turns it on once they've seen how many it makes, records who did, and starts straight away", async () => {
    expect((await call("PUT", { on: true, making: 3 })).status).toBe(200);
    expect(h.set).toHaveBeenCalledWith({}, E, true);
    expect(h.audit).toHaveBeenCalledWith({}, expect.objectContaining({ actorId: "o1", action: "engagement.auto_tickets_set", metadata: { on: true, making: 3 } }));
    expect(h.now).toHaveBeenCalledWith({}, "e1", "make");
  });

  it("asks again when the number has changed since they looked", async () => {
    const r = await call("PUT", { on: true, making: 2 });
    expect(r).toMatchObject({ status: 409, body: { toMake: 3 } });
    expect((await call("PUT", { on: true })).status).toBe(400);
    expect(h.set).not.toHaveBeenCalled();
  });

  it("needs a tracker to turn it on, but not to turn it off", async () => {
    h.load.mockResolvedValue({ ...view, tracker: null });
    expect((await call("PUT", { on: true, making: 3 })).status).toBe(409);
    expect((await call("PUT", { on: false })).status).toBe(200);
    expect(h.set).toHaveBeenCalledTimes(1);
    expect(h.now).not.toHaveBeenCalled();
  });

  it("is only the customer's to change: an admin can look", async () => {
    h.access.mockResolvedValue({ engagement: E, callerId: "a1", isOwner: false });
    expect((await call("GET")).body.canChange).toBe(false);
    expect((await call("PUT", { on: true, making: 3 })).status).toBe(403);
    expect(h.set).not.toHaveBeenCalled();
  });

  it("is limited, and keeps database wording out of a failure", async () => {
    h.rate.mockResolvedValueOnce({ allowed: false, retryAfterSeconds: 9 });
    expect((await call("PUT", { on: false })).status).toBe(429);
    h.set.mockResolvedValueOnce({ ok: false, error: { message: "relation secret_table" } });
    const failed = await call("PUT", { on: false });
    expect(failed.status).toBe(500);
    expect(JSON.stringify(failed.body)).not.toContain("secret_table");
    h.load.mockRejectedValueOnce(new Error("relation secret_table"));
    expect((await call("GET")).status).toBe(500);
    h.access.mockResolvedValueOnce(null);
    h.load.mockClear();
    await call("GET");
    expect(h.load).not.toHaveBeenCalled();
  });
});
