import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ auth: vi.fn(), db: null as unknown }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: m.auth,
  supabaseAdmin: { from: (table: string) => (m.db as MemoryDb).client.from(table) },
}));
vi.mock("@sentry/nextjs", () => ({ captureException: vi.fn(), captureMessage: vi.fn() }));

import handler from "@/pages/api/account/never-visit";

let db: MemoryDb;
async function post(body: Record<string, unknown>) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "POST", body });
  await handler(req, res);
  return res;
}
const site = (id: string) => db.rows("monitored_targets").find((t) => t.id === id)!;

beforeEach(() => {
  m.auth.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
  db = memoryDb({
    users: [{ id: "o1", email: "o1@example.test" }],
    audit_logs: [],
    monitored_targets: [
      { id: "mine", owner: "o1", target_url: "https://shop.test/", never_visit: [] },
      { id: "app", owner: "o1", target_url: "https://www.shop.test/app", never_visit: [] },
      { id: "theirs", owner: "o2", target_url: "https://other.test/", never_visit: [] },
    ],
  });
  m.db = db;
});

describe("POST /api/account/never-visit", () => {
  it("refuses a caller who isn't signed in", async () => {
    m.auth.mockResolvedValue(null);
    expect((await post({ targetUrl: "https://shop.test/", paths: [] }))._getStatusCode()).toBe(401);
  });

  it("saves the tidied list for that site only, and records who did", async () => {
    const res = await post({ targetUrl: "https://shop.test/", paths: ["admin", " ", "https://shop.test/admin", "/basket/*"] });
    expect(res._getJSONData()).toEqual({ ok: true, paths: ["/admin", "/basket/*"] });
    expect(site("mine").never_visit).toEqual(["/admin", "/basket/*"]);
    expect(site("app").never_visit).toEqual([]);
    expect(db.rows("audit_logs")).toMatchObject([{ action: "never_visit.updated", resource_id: "mine", owner: "o1", metadata: { pages: 2 } }]);
  });

  it("clears the list", async () => {
    await post({ targetUrl: "https://shop.test/", paths: ["/admin"] });
    await post({ targetUrl: "https://shop.test/", paths: [] });
    expect(site("mine").never_visit).toEqual([]);
  });

  it("refuses an entry that would leave out a page a scan starts from, on any site with that host", async () => {
    const res = await post({ targetUrl: "https://shop.test/", paths: ["/app"] });
    expect(res._getStatusCode()).toBe(400);
    expect((res._getJSONData() as { error: string }).error).toContain("https://www.shop.test/app");
    expect(site("mine").never_visit).toEqual([]);
  });

  it("answers 404, and changes nothing, for another account's site", async () => {
    expect((await post({ targetUrl: "https://other.test/", paths: ["/x"] }))._getStatusCode()).toBe(404);
    expect(site("theirs").never_visit).toEqual([]);
    expect(db.rows("audit_logs")).toEqual([]);
  });
});
