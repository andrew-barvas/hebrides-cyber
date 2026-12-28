import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ auth: vi.fn(), db: null as unknown }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: m.auth,
  supabaseAdmin: { from: (table: string) => (m.db as MemoryDb).client.from(table) },
}));
vi.mock("@sentry/nextjs", () => ({ captureException: vi.fn(), captureMessage: vi.fn() }));

import handler from "@/pages/api/account/scan-frequency";

let db: MemoryDb;
async function send(body: Record<string, unknown>, method: RequestMethod = "POST") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body });
  await handler(req, res);
  return res._getStatusCode();
}
const every = (id: string) => db.rows("monitored_targets").find((t) => t.id === id)!.scan_every_days;

beforeEach(() => {
  m.auth.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
  db = memoryDb({
    users: [{ id: "o1", email: "o1@example.test" }],
    audit_logs: [],
    monitored_targets: [
      { id: "mine", owner: "o1", target_url: "https://shop.test/", scan_every_days: null },
      { id: "theirs", owner: "o2", target_url: "https://other.test/", scan_every_days: null },
    ],
  });
  m.db = db;
});

describe("POST /api/account/scan-frequency", () => {
  it("saves the choice, records it, and can go back to the plan's", async () => {
    expect(await send({ targetUrl: "https://shop.test/", everyDays: 7 })).toBe(200);
    expect(every("mine")).toBe(7);
    expect(db.rows("audit_logs")).toMatchObject([{ action: "scan_frequency.updated", resource_id: "mine", owner: "o1" }]);
    expect(await send({ targetUrl: "https://shop.test/", everyDays: null })).toBe(200);
    expect(every("mine")).toBeNull();
  });

  it("answers 404, and changes nothing, for another account's site", async () => {
    expect(await send({ targetUrl: "https://other.test/", everyDays: 7 })).toBe(404);
    expect(every("theirs")).toBeNull();
    expect(db.rows("audit_logs")).toEqual([]);
  });

  it("refuses anything but the choices offered, a missing sign-in and another method", async () => {
    for (const everyDays of [1, 0, 30, "7", undefined]) expect(await send({ targetUrl: "https://shop.test/", everyDays })).toBe(400);
    expect(await send({}, "GET")).toBe(405);
    m.auth.mockResolvedValue(null);
    expect(await send({ targetUrl: "https://shop.test/", everyDays: 7 })).toBe(401);
  });
});
