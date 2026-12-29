// PATCH /api/lookalikes: what the owner did about a lookalike domain.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { fakeDb, type FakeDb } from "../../helpers/fakeDb";

const { holder, authMock, limitMock } = vi.hoisted(() => ({ holder: { db: null as unknown }, authMock: vi.fn(), limitMock: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: new Proxy({}, { get: (_t, prop) => Reflect.get(holder.db as object, prop) }),
}));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: limitMock }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));

import handler from "@/pages/api/lookalikes";

let db: FakeDb;
const row = (owner: string) => ({ owner, candidate_domain: "examp1e.com", target_domain: "example.com", case_status: "new", reported_to: [], reported_at: null, case_note: "", case_updated_at: null, reopened_at: null });
const mine = () => db.tables.lookalike_domains.find((r) => r.owner === "me")!;

beforeEach(() => {
  db = fakeDb({ lookalike_domains: [row("someone-else"), row("me")], audit_logs: [] });
  holder.db = db;
  authMock.mockResolvedValue({ ownerId: "me", via: "session" });
  limitMock.mockResolvedValue({ allowed: true });
});

async function call(body: unknown, method: RequestMethod = "PATCH") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as Record<string, unknown> });
  await handler(req, res);
  return res;
}
const report = { domain: "Examp1e.com", status: "reported", reportedTo: ["ncsc", "registrar"], note: "  Case 123 " };

describe("PATCH /api/lookalikes", () => {
  it("saves the caller's own case only, and records the change without the note", async () => {
    const res = await call(report);
    expect(res._getStatusCode()).toBe(200);
    expect(mine()).toMatchObject({ case_status: "reported", reported_to: ["registrar", "ncsc"], case_note: "Case 123" });
    expect(mine().reported_at).toEqual(expect.any(String));
    expect(db.tables.lookalike_domains.find((r) => r.owner === "someone-else")).toEqual(row("someone-else"));
    expect(db.tables.audit_logs).toEqual([expect.objectContaining({ action: "lookalike_domain.updated" })]);
    expect(JSON.stringify(db.tables.audit_logs)).not.toContain("Case 123");
  });

  it("keeps the first reported date, and clears it when nobody was told after all", async () => {
    Object.assign(mine(), { reported_at: "2026-12-01T00:00:00.000Z" });
    await call({ ...report, status: "down" });
    expect(mine().reported_at).toBe("2026-12-01T00:00:00.000Z");
    await call({ domain: "examp1e.com", status: "unrelated" });
    expect(mine()).toMatchObject({ reported_at: null, reported_to: [], case_note: "" });
  });

  it("answers 404 for a domain that isn't on the caller's list", async () => {
    db.tables.lookalike_domains = [row("someone-else")];
    expect((await call(report))._getStatusCode()).toBe(404);
    expect(db.tables.lookalike_domains).toEqual([row("someone-else")]);
  });

  it("refuses a bad status, place, method, key or too many changes", async () => {
    expect((await call({ ...report, status: "gone" }))._getStatusCode()).toBe(400);
    expect((await call({ ...report, reportedTo: ["them"] }))._getStatusCode()).toBe(400);
    expect((await call({}, "GET"))._getStatusCode()).toBe(405);
    limitMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 60 });
    expect((await call(report))._getStatusCode()).toBe(429);
    authMock.mockResolvedValue({ ownerId: "me", via: "api_key" });
    expect((await call(report))._getStatusCode()).toBe(403);
    authMock.mockResolvedValue(null);
    expect((await call(report))._getStatusCode()).toBe(401);
    expect(mine().case_status).toBe("new");
  });

  it("gives nothing away when the database fails", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    db.failing.lookalike_domains = { message: "secret table" };
    const res = await call(report);
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("secret table");
  });
});
