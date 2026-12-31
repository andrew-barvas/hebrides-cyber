// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ auth: vi.fn(), db: { current: null as unknown } }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.auth, supabaseAdmin: { from: (t: string) => (m.db.current as MemoryDb["client"]).from(t) } }));
import handler from "@/pages/api/notices";

const ME = "aaaaaaaa-0000-4000-8000-000000000001";
const OTHER = "aaaaaaaa-0000-4000-8000-000000000002";
const MINE = "11111111-0000-4000-8000-000000000001";
const PAID = "11111111-0000-4000-8000-000000000002";
const THEIRS = "11111111-0000-4000-8000-000000000003";
let db: MemoryDb;

async function call(method: RequestMethod, { query = {}, body }: { query?: Record<string, string>; body?: object } = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body });
  await handler(req, res);
  return { status: res._getStatusCode(), body: res._getJSONData() as { notices: Array<{ id: string }>; unread: number; error?: string }, headers: res._getHeaders() };
}

beforeEach(() => {
  m.auth.mockReset().mockResolvedValue({ ownerId: ME, via: "session" });
  const row = (id: string, person: string, kind: string, minute: number) => ({ id, person, owner: person, kind, title: "T", path: "/dashboard", created_at: `2026-12-20T00:0${minute}:00.000Z`, read_at: null });
  db = memoryDb({ team_members: [], notices: [row(MINE, ME, "site-down", 1), row(PAID, ME, "billing", 2), row(THEIRS, OTHER, "site-down", 3)] });
  m.db.current = db.client;
});

describe("/api/notices", () => {
  it("lists only the caller's own, and isn't kept by a browser", async () => {
    const { status, body, headers } = await call("GET");
    expect(status).toBe(200);
    expect(body.notices.map((n) => n.id)).toEqual([PAID, MINE]);
    expect(headers["cache-control"]).toBe("no-store");
  });

  it("counts, and filters by area and date", async () => {
    expect((await call("GET", { query: { count: "1" } })).body).toEqual({ unread: 2 });
    expect((await call("GET", { query: { area: "Your account" } })).body.notices.map((n) => n.id)).toEqual([PAID]);
    expect((await call("GET", { query: { unread: "1", before: "2026-12-20T00:02:00.000Z" } })).body.notices.map((n) => n.id)).toEqual([MINE]);
  });

  it.each<Record<string, string>>([{ area: "Nowhere" }, { before: "yesterday" }, { unread: "maybe" }])("refuses %o", async (query) => {
    expect((await call("GET", { query })).status).toBe(400);
  });

  it("marks the caller's own as read, never someone else's", async () => {
    expect((await call("POST", { body: { ids: [MINE, THEIRS] } })).status).toBe(200);
    expect(db.rows("notices").filter((n) => n.read_at).map((n) => n.id)).toEqual([MINE]);
    expect((await call("POST", { body: { upTo: "2026-12-21T00:00:00.000Z" } })).status).toBe(200);
    expect(db.rows("notices").filter((n) => !n.read_at).map((n) => n.id)).toEqual([THEIRS]);
  });

  it.each([{}, { ids: [] }, { ids: ["x"] }, { ids: [MINE], upTo: "2026-12-21T00:00:00.000Z" }])("refuses to mark %o", async (body) => {
    expect((await call("POST", { body })).status).toBe(400);
  });

  it("is for a signed-in person only", async () => {
    m.auth.mockResolvedValueOnce(null);
    expect((await call("GET")).status).toBe(401);
    m.auth.mockResolvedValueOnce({ ownerId: ME, via: "api_key" });
    expect((await call("GET")).status).toBe(403);
    expect((await call("DELETE")).status).toBe(405);
  });

  it("says when it can't be read, without the reason", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    db.fail({ table: "notices", op: "select", message: "secret detail" });
    const { status, body } = await call("GET");
    expect(status).toBe(500);
    expect(body.error).toBe("Couldn't read your notices. Try again.");
  });
});
