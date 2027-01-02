// @vitest-environment node
// Watching fixed findings: what the customer is told, and our team choosing the
// scan check for one written by hand.
import { beforeEach, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const h = vi.hoisted(() => ({ auth: vi.fn(), requireAdmin: vi.fn(), db: { current: null as unknown } }));
const client = vi.hoisted(() => new Proxy({}, { get: (_t, k) => (h.db.current as Record<PropertyKey, unknown>)[k] }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: client }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: client }));

import admin from "@/pages/api/admin/engagement-watch";
import watch from "@/pages/api/engagements/[id]/watch";

const EID = "e1000000-0000-4000-8000-000000000001";
const FID = "f1000000-0000-4000-8000-000000000001";
const OWNER = "0a000000-0000-4000-8000-000000000001";
const STRANGER = "0b000000-0000-4000-8000-000000000001";
const ADMIN = "a1000000-0000-4000-8000-000000000001";
const SEEN = { id: "l1", owner: OWNER, target_host: "a.example", check_id: "tls.expired", title: "Expired certificate", first_seen_at: "2027-01-05T00:00:00Z", last_seen_at: "2027-01-06T00:00:00Z", resolved_at: null };

let db: MemoryDb;
beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h.auth.mockReset().mockResolvedValue({ ownerId: OWNER, via: "session" });
  h.requireAdmin.mockReset().mockImplementation(async () => ADMIN);
  const item = { report_id: "r1", host: "a.example", check_id: "manual:1", severity: "high", outcome: "confirmed", included: true, retest_status: "fixed", retested_at: "2027-01-01T00:00:00Z" };
  db = memoryDb({
    users: [{ id: OWNER, email: "owner@example.test" }],
    engagements: [{ id: EID, owner: OWNER, reference: "ENG-1", state: "reported" }],
    engagement_reports: [{ id: "r1", engagement_id: EID, status: "published" }],
    engagement_report_items: [{ id: "i1", ...item }, { id: "i2", ...item, check_id: "manual:2", retest_status: "not_fixed" }, { id: "i3", ...item, check_id: "manual:3", included: false }],
    engagement_findings: [{ id: FID, engagement_id: EID, owner: OWNER, host: "a.example", check_id: "manual:1", title: "Old certificate", severity: "high", status: "confirmed", watch_check_id: null }],
    finding_lifecycle: [SEEN], finding_triage: [], scans: [], scan_results: [], audit_logs: [], engagement_testers: [],
  });
  h.db.current = db.client;
});

async function run(handler: typeof watch, method: "GET" | "POST" | "PUT", input: { query?: Record<string, string>; body?: object } = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, ...input });
  await handler(req, res);
  return { status: res._getStatusCode(), json: JSON.parse(res._getData() || "{}") };
}
const mine = () => run(watch, "GET", { query: { id: EID } });
const choose = (checkId: string | null, findingId = FID) => run(admin, "POST", { body: { engagementId: EID, findingId, checkId } });

it("tells the customer a finding written by hand isn't watched, until we choose its check", async () => {
  expect(await mine()).toEqual({ status: 200, json: { watch: { i1: { state: "unwatched", at: null } } } });
  expect((await choose("tls.expired")).status).toBe(200);
  expect((await mine()).json.watch.i1).toEqual({ state: "back", at: SEEN.first_seen_at });
  expect((await choose(null)).status).toBe(200);
  expect((await mine()).json.watch.i1.state).toBe("unwatched");
  expect(db.rows("audit_logs").filter((a) => a.action === "engagement_finding.watch_set")).toHaveLength(2);
});

it("is only for the customer whose report it is, once it is published", async () => {
  h.auth.mockResolvedValue({ ownerId: OWNER, via: "key" });
  expect((await mine()).status).toBe(403);
  h.requireAdmin.mockResolvedValue(null);
  h.auth.mockResolvedValue({ ownerId: STRANGER, via: "session" });
  expect((await mine()).status).toBe(404);
  h.auth.mockResolvedValue({ ownerId: OWNER, via: "session" });
  db.rows("engagement_reports")[0].status = "draft";
  expect((await mine()).status).toBe(404);
  expect((await run(watch, "POST", { query: { id: EID } })).status).toBe(405);
});

it("doesn't show the customer why it couldn't be read", async () => {
  for (const table of ["engagement_report_items", "finding_lifecycle"]) {
    await choose("tls.expired");
    db.fail({ table, op: "select", message: "secret table", once: true });
    const res = await mine();
    expect(res.status).toBe(500);
    expect(JSON.stringify(res.json)).not.toContain("secret table");
  }
});

it("lists what can be connected, and refuses anything else", async () => {
  expect((await run(admin, "GET", { query: { engagementId: EID } })).json).toMatchObject({ findings: [{ id: FID }], checks: [{ check_id: "tls.expired" }] });
  expect((await choose("headers.csp-absent")).status).toBe(400);
  expect((await choose("tls.expired", "f2000000-0000-4000-8000-000000000001")).status).toBe(404);
  db.rows("finding_lifecycle")[0].owner = STRANGER;
  expect((await choose("tls.expired")).status).toBe(400);
  db.rows("engagement_findings")[0].status = "draft";
  expect((await choose(null)).status).toBe(404);
  expect(db.rows("engagement_findings")[0].watch_check_id).toBeNull();
  expect((await run(admin, "GET", { query: { engagementId: "x" } })).status).toBe(400);
  expect((await run(admin, "GET", { query: { engagementId: STRANGER } })).status).toBe(404);
  expect((await run(admin, "PUT")).status).toBe(405);
});

it("is for our admins only, and says when it couldn't be saved", async () => {
  db.fail({ table: "engagement_findings", op: "update", message: "down", once: true });
  expect((await choose("tls.expired")).status).toBe(500);
  db.fail({ table: "finding_lifecycle", op: "select", message: "down", once: true });
  expect((await choose("tls.expired")).status).toBe(500);
  h.requireAdmin.mockResolvedValue(null);
  expect((await choose("tls.expired")).status).toBe(403);
});
