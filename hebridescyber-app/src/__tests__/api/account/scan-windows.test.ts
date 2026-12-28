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

import handler from "@/pages/api/account/scan-windows";

const GOOD = { targetUrl: "https://shop.test/", scanWindowStart: "22:00", scanWindowEnd: "06:00", scanWindowTz: "Europe/London" };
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
      { id: "mine", owner: "o1", target_url: "https://shop.test/", scan_window_start: null },
      { id: "theirs", owner: "o2", target_url: "https://other.test/", scan_window_start: null },
    ],
  });
  m.db = db;
});

describe("POST /api/account/scan-windows", () => {
  it("refuses a caller who isn't signed in", async () => {
    m.auth.mockResolvedValue(null);
    expect((await post(GOOD))._getStatusCode()).toBe(401);
  });

  it("saves the window and records who did", async () => {
    expect((await post(GOOD))._getStatusCode()).toBe(200);
    expect(site("mine")).toMatchObject({ scan_window_start: "22:00", scan_window_end: "06:00", scan_window_tz: "Europe/London" });
    expect(db.rows("audit_logs")).toMatchObject([{ action: "scan_window.updated", resource_id: "mine", owner: "o1" }]);
  });

  it("answers 404, and changes nothing, for another account's site", async () => {
    expect((await post({ ...GOOD, targetUrl: "https://other.test/" }))._getStatusCode()).toBe(404);
    expect(site("theirs").scan_window_start).toBeNull();
    expect(db.rows("audit_logs")).toEqual([]);
  });

  it.each([
    ["never opens", { scanWindowEnd: "22:00" }],
    ["is too short", { scanWindowEnd: "23:00" }],
    ["has only one end", { scanWindowEnd: null }],
    ["isn't a time", { scanWindowStart: "29:00" }],
    ["is in an unknown time zone", { scanWindowTz: "Mars/Base" }],
  ])("refuses a window that %s", async (_why, change) => {
    const res = await post({ ...GOOD, ...change });
    expect(res._getStatusCode()).toBe(400);
    expect(site("mine").scan_window_start).toBeNull();
  });
});
