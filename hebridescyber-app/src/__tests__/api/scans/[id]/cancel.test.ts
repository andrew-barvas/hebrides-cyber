import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const h = vi.hoisted(() => ({ db: null as unknown as { client: unknown }, auth: vi.fn(), limit: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, get supabaseAdmin() { return h.db.client; } }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: h.limit }));

import handler from "@/pages/api/scans/[id]/cancel";

let db: MemoryDb;
const call = async (method = "POST") => {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: method as "POST", query: { id: "s" } });
  await handler(req, res);
  return res;
};

beforeEach(() => {
  h.db = db = memoryDb({
    scans: [{ id: "s", owner: "o", target_url: "https://x.test", status: "queued" }],
    scan_jobs: [{ id: "j", owner: "o", scan_id: "s", status: "pending", retest_check_ids: null }],
    teams: [{ id: "t", owner_id: "o" }],
    team_members: [{ team_id: "t", user_id: "dev", role: "developer" }, { team_id: "t", user_id: "aud", role: "auditor" }],
    audit_logs: [],
    exposure_rechecks: [],
    threat_rechecks: [],
  });
  h.auth.mockReset().mockResolvedValue({ ownerId: "o", callerId: "o", via: "session" });
  h.limit.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
});

describe("POST /api/scans/[id]/cancel", () => {
  it("cancels the owner's scan and records who did it", async () => {
    const res = await call();
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toEqual({ state: "cancelled" });
    expect(db.rows("audit_logs")[0]).toMatchObject({ action: "scan.cancelled", resource_id: "s", metadata: { state: "cancelled" } });
  });

  it("answers 202 while a running scan stops", async () => {
    db.rows("scan_jobs")[0].status = "running";
    const res = await call();
    expect(res._getStatusCode()).toBe(202);
    expect(res._getJSONData()).toEqual({ state: "stopping" });
  });

  it("lets a team developer, but not an auditor or a stranger", async () => {
    h.auth.mockResolvedValue({ ownerId: "aud", callerId: "aud", via: "session" });
    expect((await call())._getStatusCode()).toBe(403);
    h.auth.mockResolvedValue({ ownerId: "other", callerId: "other", via: "session" });
    expect((await call())._getStatusCode()).toBe(403);
    expect(db.rows("scan_jobs")[0].status).toBe("pending");
    h.auth.mockResolvedValue({ ownerId: "dev", callerId: "dev", via: "session" });
    expect((await call())._getStatusCode()).toBe(200);
  });

  it("says when it never started, and when cancelling isn't available yet", async () => {
    db.rows("scan_jobs").length = 0;
    db.rows("scans")[0].status = "pending";
    const res = await call();
    expect(res._getStatusCode()).toBe(409);
    expect(JSON.parse(res._getData()).error).toMatch(/hasn't started/);
    db.rows("scan_jobs").push({ id: "j", owner: "o", scan_id: "s", status: "pending", retest_check_ids: null });
    db.fail({ table: "scan_jobs", op: "update", message: "no column", code: "PGRST204" });
    expect((await call())._getStatusCode()).toBe(503);
  });

  it("says when it is too late, or is a recheck", async () => {
    db.rows("scan_jobs")[0].status = "completed";
    expect((await call())._getStatusCode()).toBe(409);
    Object.assign(db.rows("scan_jobs")[0], { status: "running", retest_check_ids: ["x"] });
    expect((await call())._getStatusCode()).toBe(409);
    expect(db.rows("audit_logs")).toHaveLength(0);
  });

  it("refuses other methods, no sign-in, too many calls and unknown scans", async () => {
    expect((await call("GET"))._getStatusCode()).toBe(405);
    h.auth.mockResolvedValueOnce(null);
    expect((await call())._getStatusCode()).toBe(401);
    h.limit.mockResolvedValueOnce({ allowed: false, retryAfterSeconds: 9 });
    expect((await call())._getStatusCode()).toBe(429);
    db.rows("scans").length = 0;
    expect((await call())._getStatusCode()).toBe(404);
  });

  it("answers 500, not success, when the database fails", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    db.fail({ table: "scan_jobs", op: "*", message: "down" });
    expect((await call())._getStatusCode()).toBe(500);
  });
});
