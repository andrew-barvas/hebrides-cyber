import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const m = vi.hoisted(() => ({ limit: vi.fn(), request: vi.fn(), confirm: vi.fn(), stop: vi.fn() }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.limit, getClientIp: () => "203.0.113.7" }));
vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: {} }));
vi.mock("@/lib/threatWatch/threatFollows", () => ({ requestFollow: m.request, confirmFollow: m.confirm, stopFollow: m.stop }));
import ask from "@/pages/api/threat-follows";
import confirm from "@/pages/api/threat-follows/confirm";
import stop from "@/pages/api/threat-follows/stop";

const TOKEN = "11111111-2222-4333-8444-555555555555";
const call = async (handler: (req: NextApiRequest, res: NextApiResponse) => unknown, o: { method?: "GET" | "POST"; body?: object; query?: Record<string, string> } = {}) => {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: o.method ?? "POST", body: o.body, query: o.query });
  await handler(req, res);
  return res;
};
const good = { email: "Ann@example.test", query: "?vendor=Cisco" };
const refuse = (namespace: string) => m.limit.mockImplementation(async (_k: string, ns: string) => (ns === namespace ? { allowed: false, retryAfterSeconds: 42 } : { allowed: true, retryAfterSeconds: 0 }));

beforeEach(() => {
  m.limit.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  m.request.mockReset().mockResolvedValue("ok");
  m.confirm.mockReset().mockResolvedValue("?vendor=Cisco");
  m.stop.mockReset().mockResolvedValue(undefined);
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});

describe("POST /api/threat-follows", () => {
  it("passes a good request on", async () => {
    expect((await call(ask, { body: good }))._getStatusCode()).toBe(202);
    expect(m.request).toHaveBeenCalledWith({}, good.email, good.query);
  });

  it("refuses a bad address and a search that narrows nothing, before using up the day's limit", async () => {
    for (const body of [{ ...good, email: "nope" }, { ...good, query: "?days=7" }, { email: good.email }]) expect((await call(ask, { body }))._getStatusCode()).toBe(400);
    expect(m.limit.mock.calls.every((c) => c[1] === "threat-follow")).toBe(true);
    expect(m.request).not.toHaveBeenCalled();
  });

  it("limits each caller and the whole day, refusing when the limits can't be read", async () => {
    for (const ns of ["threat-follow", "threat-follow-all"]) {
      refuse(ns);
      const res = await call(ask, { body: good });
      expect(res._getStatusCode()).toBe(429);
      expect(res.getHeader("Retry-After")).toBe("42");
    }
    expect(m.request).not.toHaveBeenCalled();
    expect(m.limit.mock.calls.every((c) => c[3]?.failClosed === true)).toBe(true);
  });

  it("limits each address without saying so, whatever its case, and never keys on the address itself", async () => {
    refuse("threat-follow-address");
    expect((await call(ask, { body: good }))._getStatusCode()).toBe(202);
    await call(ask, { body: { ...good, email: "ANN@example.test" } });
    const keys = m.limit.mock.calls.filter((c) => c[1] === "threat-follow-address").map((c) => c[0]);
    expect(keys[0]).toBe(keys[1]);
    expect(keys[0]).not.toContain("example");
    expect(m.request).not.toHaveBeenCalled();
  });

  it("drops what a form-filling bot sends", async () => {
    expect((await call(ask, { body: { ...good, website: "https://spam.test" } }))._getStatusCode()).toBe(202);
    expect(m.request).not.toHaveBeenCalled();
  });

  it("says when the list is off or something failed, without the details", async () => {
    m.request.mockResolvedValueOnce("off");
    expect((await call(ask, { body: good }))._getStatusCode()).toBe(503);
    m.request.mockRejectedValueOnce(new Error("relation missing"));
    const res = await call(ask, { body: good });
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("relation");
  });
});

describe("the links", () => {
  it("starts the emails, or says the link has expired", async () => {
    expect((await call(confirm, { body: { token: TOKEN } }))._getJSONData()).toEqual({ following: "Cisco", href: "/threats?vendor=Cisco" });
    m.confirm.mockResolvedValueOnce(null);
    expect((await call(confirm, { body: { token: TOKEN } }))._getStatusCode()).toBe(404);
    expect((await call(confirm, { body: { token: "x" } }))._getStatusCode()).toBe(400);
  });

  it("never starts or stops anything because a link was opened", async () => {
    expect((await call(confirm, { method: "GET", query: { token: TOKEN } }))._getStatusCode()).toBe(405);
    const res = await call(stop, { method: "GET", query: { token: TOKEN, all: "1" } });
    expect(res._getStatusCode()).toBe(303);
    expect(res._getRedirectUrl()).toBe(`/threats/follow#stop=${TOKEN}`);
    expect(m.confirm).not.toHaveBeenCalled();
    expect(m.stop).not.toHaveBeenCalled();
  });

  it("stops from our page and from a mail app's own button", async () => {
    await call(stop, { body: { token: TOKEN } });
    await call(stop, { body: { "List-Unsubscribe": "One-Click" }, query: { token: TOKEN, all: "1" } });
    expect(m.stop.mock.calls.map((c) => c.slice(1))).toEqual([[TOKEN, false], [TOKEN, true]]);
    expect((await call(stop, { body: {} }))._getStatusCode()).toBe(400);
  });

  it("is limited by caller", async () => {
    refuse("threat-follow-link");
    for (const h of [confirm, stop]) expect((await call(h, { body: { token: TOKEN } }))._getStatusCode()).toBe(429);
  });
});
