import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const h = vi.hoisted(() => ({ db: null as unknown as { client: unknown } }));
vi.mock("@/lib/supabaseAdmin", () => ({ get supabaseAdmin() { return h.db.client; } }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: async () => ({ allowed: true }), getClientIp: () => "192.0.2.1" }));

import handler from "@/pages/api/reports/[token]";

let db: MemoryDb;
const view = async (token = "good") => {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET", query: { token } });
  await handler(req, res);
  return res;
};

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h.db = db = memoryDb({
    report_shares: [{ id: "sh", token: "good", scan_id: "s", expires_at: null, revoked_at: null, view_count: 0 }],
    scans: [{ id: "s", owner: "o", target_url: "https://x.test", status: "completed", created_at: "2026-12-01T00:00:00Z" }],
    scan_results: [{ id: "r", scan_id: "s", results: { findings: [] }, summary: "", score: 90, created_at: "2026-12-01T00:00:00Z" }],
    audit_logs: [],
  });
});

describe("GET /api/reports/{token}", () => {
  it("says a link is bad only when it is", async () => {
    expect((await view("bad"))._getStatusCode()).toBe(404);
  });

  it.each(["report_shares", "scans", "scan_results"])("says to try again when %s can't be read, not that the link or report is missing", async (table) => {
    db.fail({ table, op: "select", message: "secret detail" });
    const res = await view();
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("secret detail");
  });
});
