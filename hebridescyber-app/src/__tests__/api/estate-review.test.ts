import { beforeEach, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const m = vi.hoisted(() => ({ auth: vi.fn(), role: vi.fn(), rows: vi.fn(), decide: vi.fn(), audit: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.auth, supabaseAdmin: {} }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: m.audit }));
vi.mock("@/lib/teamAccess", () => ({ accountRole: m.role }));
vi.mock("@/lib/hostReview", () => ({ loadReviewRows: m.rows, decideHosts: m.decide }));
import handler from "@/pages/api/estate/review";

const ID = "11111111-1111-4111-8111-111111111111";
const ID2 = "22222222-2222-4222-8222-222222222222";
async function call(body: unknown = { ids: [ID], decision: "rejected" }, method: RequestMethod = "POST") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as Record<string, unknown> });
  await handler(req, res);
  return res;
}

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  m.auth.mockReset().mockResolvedValue({ ownerId: "u1", via: "session" });
  m.role.mockReset().mockResolvedValue("admin");
  m.rows.mockReset().mockResolvedValue({ ok: true, rows: [{ id: ID, owner: "o1", hostname: "a.example" }] });
  m.decide.mockReset().mockResolvedValue({ ok: true, hosts: ["a.example"] });
  m.audit.mockReset();
});

it("records a team admin's decision against the account, and audits it", async () => {
  expect((await call()).statusCode).toBe(200);
  expect(m.decide).toHaveBeenCalledWith(expect.anything(), "o1", expect.any(Array), "rejected", "u1");
  expect(m.audit).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ actorId: "u1", ownerId: "o1", action: "discovered_host.rejected", metadata: { hosts: ["a.example"] } }));
});

it("takes \"someone else's\" as a decision, and audits it", async () => {
  expect((await call({ ids: [ID], decision: "third_party" })).statusCode).toBe(200);
  expect(m.decide).toHaveBeenCalledWith(expect.anything(), "o1", expect.any(Array), "third_party", "u1");
  expect(m.audit).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "discovered_host.third_party" }));
});

it("refuses everyone else, without saying whose the host is", async () => {
  m.role.mockResolvedValue("developer");
  expect((await call()).statusCode).toBe(403);
  m.role.mockResolvedValue(null);
  expect((await call()).statusCode).toBe(404);
  m.rows.mockResolvedValue({ ok: true, rows: [{ id: ID, owner: "o1" }, { id: ID2, owner: "o2" }] });
  expect((await call({ ids: [ID, ID2], decision: "accepted" })).statusCode).toBe(404);
  m.rows.mockResolvedValue({ ok: true, rows: [] });
  expect((await call()).statusCode).toBe(404);
  m.auth.mockResolvedValue({ ownerId: "u1", via: "api_key" });
  expect((await call()).statusCode).toBe(403);
  m.auth.mockResolvedValue(null);
  expect((await call()).statusCode).toBe(401);
  expect(m.decide).not.toHaveBeenCalled();
});

it("refuses bad input and other methods, and hides database errors", async () => {
  expect((await call({ ids: [ID], decision: "candidate" })).statusCode).toBe(400);
  expect((await call({ ids: [], decision: "accepted" })).statusCode).toBe(400);
  expect((await call({}, "GET")).statusCode).toBe(405);
  m.decide.mockResolvedValue({ ok: false, status: 409, error: "Stop monitoring it first." });
  const clash = await call();
  expect([clash.statusCode, JSON.parse(clash._getData()).error]).toEqual([409, "Stop monitoring it first."]);
  m.decide.mockResolvedValue({ ok: false, status: 500, error: "secret" });
  expect((await call())._getData()).not.toContain("secret");
  m.role.mockRejectedValue(new Error("secret"));
  expect((await call()).statusCode).toBe(500);
  m.rows.mockResolvedValue({ ok: false, error: "secret" });
  expect((await call()).statusCode).toBe(500);
  expect(m.audit).not.toHaveBeenCalled();
});
