// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { fakeDb } from "@/__tests__/helpers/fakeDb";

const h = vi.hoisted(() => ({ requireAdmin: vi.fn(), audit: vi.fn(), db: { current: null as unknown } }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: { from: (t: string) => (h.db.current as { from: (t: string) => unknown }).from(t) } }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: h.audit }));

import handler from "@/pages/api/admin/finding-library";

const EID = "e1000000-0000-4000-8000-000000000001";
const LID = "b1000000-0000-4000-8000-000000000001";
const ENTRY = { title: "Weak lock-out", severity: "high", area: "ATHN", cvssVector: null, businessImpact: "Someone could guess a password.", remediation: "Lock after ten tries." };
let db: ReturnType<typeof fakeDb>;

beforeEach(() => {
  h.requireAdmin.mockReset().mockResolvedValue("admin-1");
  h.audit.mockReset();
  db = fakeDb({
    engagements: [{ id: EID, owner: "o1", state: "in_window" }],
    engagement_scope_hosts: [{ engagement_id: EID, host: "portal.example.com", included: false, removed_at: "2026-12-01T00:00:00Z" }],
    finding_library: [{ id: LID, title: "Old TLS", severity: "medium", area: null, cvss_vector: null, business_impact: "", remediation: "Turn it off." }],
  });
  h.db.current = db;
});

async function send(method: "GET" | "POST" | "PUT", body?: unknown) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as Record<string, unknown> });
  await handler(req, res);
  return { status: res._getStatusCode(), json: JSON.parse(res._getData() || "{}") };
}
const save = (change: object = {}) => send("POST", { action: "save", engagementId: EID, entry: { ...ENTRY, ...change } });
const remove = (id = LID) => send("POST", { action: "delete", id });

it("is for admins only", async () => {
  h.requireAdmin.mockResolvedValue(null);
  expect((await send("GET")).status).toBe(403);
  expect((await save()).status).toBe(403);
});

it("lists entries, and is empty before its table exists", async () => {
  expect((await send("GET")).json.entries).toMatchObject([{ id: LID, title: "Old TLS" }]);
  db.failing.finding_library = { code: "42P01", message: "missing" };
  expect((await send("GET")).json).toMatchObject({ entries: [], ready: expect.arrayContaining([expect.objectContaining({ severity: "critical" })]) });
  db.failing.finding_library = { message: "down" };
  expect((await send("GET")).status).toBe(500);
  expect((await send("PUT")).status).toBe(405);
});

it("gives our ready-made wording too, apart from any we have saved our own version of", async () => {
  const titles = async () => (await send("GET")).json.ready.map((e: { title: string }) => e.title);
  const all = await titles();
  expect(all.length).toBeGreaterThan(40);
  db.tables.finding_library[0].title = all[0].toUpperCase();
  expect(await titles()).toEqual(all.slice(1));
  // Saving under a ready-made title is how one is replaced.
  expect((await save({ title: all[1] })).status).toBe(201);
  expect(await titles()).toEqual(all.slice(2));
});

describe("saving", () => {
  it("stores the wording and nothing about where it came from", async () => {
    expect((await save()).status).toBe(201);
    const row = db.tables.finding_library[1];
    expect(row).toMatchObject({ title: "Weak lock-out", area: "ATHN", business_impact: ENTRY.businessImpact, created_by: "admin-1" });
    expect(JSON.stringify(row)).not.toContain(EID);
    expect(h.audit.mock.calls[0][1]).toMatchObject({ action: "finding_library.saved", ownerId: null, resourceId: row.id });
    expect(JSON.stringify(h.audit.mock.calls[0][1])).not.toMatch(/lock-out/);
  });

  it("refuses evidence outright", async () => {
    await save({ evidence: "seen" });
    expect(db.tables.finding_library.at(-1)).not.toHaveProperty("evidence");
  });

  it("refuses wording that still names one of the customer's systems, even one no longer in scope", async () => {
    const r = await save({ businessImpact: "https://portal.example.com/x is open" });
    expect(r.status).toBe(400);
    expect(r.json.error).toMatch(/system|email/);
    expect(db.tables.finding_library).toHaveLength(1);
  });

  it("refuses a password, a title already used, and an unknown engagement", async () => {
    expect((await save({ remediation: "password=Winter2026!" })).status).toBe(400);
    expect((await save({ title: " old tls " })).status).toBe(409);
    db.tables.engagements = [];
    expect((await save()).status).toBe(404);
  });

  it("won't save when it can't check the customer's systems", async () => {
    db.failing.engagement_scope_hosts = { message: "down" };
    expect((await save()).status).toBe(500);
    expect(db.tables.finding_library).toHaveLength(1);
  });

  it("answers a full library, a database that isn't ready and one that failed", async () => {
    db.tables.finding_library = Array.from({ length: 500 }, (_, i) => ({ id: String(i), title: `T${i}` }));
    expect((await save()).status).toBe(409);
    db.failing.finding_library = { code: "42P01", message: "missing" };
    expect((await save()).status).toBe(503);
    db.failing.finding_library = { message: "down" };
    expect((await save()).status).toBe(500);
  });
});

it("deletes one entry", async () => {
  expect((await remove()).status).toBe(200);
  expect(db.tables.finding_library).toEqual([]);
  expect(h.audit.mock.calls[0][1]).toMatchObject({ action: "finding_library.deleted", resourceId: LID });
  expect((await remove()).status).toBe(404);
  db.failing.finding_library = { message: "down" };
  expect((await remove()).status).toBe(500);
});
