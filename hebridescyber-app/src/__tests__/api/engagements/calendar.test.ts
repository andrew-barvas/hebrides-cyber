// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const h = vi.hoisted(() => ({ auth: vi.fn(), requireAdmin: vi.fn(), db: { current: null as unknown } }));
const client = vi.hoisted(() => new Proxy({}, { get: (_t, k) => (h.db.current as Record<PropertyKey, unknown>)[k] }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: client }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: client }));

import handler from "@/pages/api/engagements/[id]/calendar";

const EID = "e1000000-0000-4000-8000-000000000001";
const OWNER = "0a000000-0000-4000-8000-000000000001";
const STRANGER = "0b000000-0000-4000-8000-000000000001";
const inDays = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString();
const ymd = (n: number) => inDays(n).slice(0, 10);

let db: MemoryDb;
const seed = (engagement: object = {}, over: Record<string, Array<Record<string, unknown>>> = {}) => {
  db = memoryDb({
    engagements: [{ id: EID, owner: OWNER, reference: "ENG 1/a", state: "reported", window_start: inDays(-20), window_end: inDays(-10), retests_included: 1, retest_days: 60, ...engagement }],
    engagement_reports: [{ id: "r1", engagement_id: EID, owner: OWNER, status: "published", published_at: inDays(-5) }],
    engagement_findings: [{ id: "f1", engagement_id: EID, owner: OWNER, host: "secret-host.example", check_id: "one", severity: "high", title: "Secret finding", remediation: "", business_impact: "", status: "confirmed", evidence: "", withdrawn_reason: null }],
    engagement_fix_dates: [{ id: "d1", engagement_id: EID, owner: OWNER, host: "secret-host.example", check_id: "one", due_on: ymd(20), note: "", from_team: false, created_at: inDays(-4), agreed_at: inDays(-3) }],
    engagement_report_items: [{ id: "i1", report_id: "r1", host: "secret-host.example", check_id: "one", severity: "high", title: "Secret finding", included: true, priority: 1, outcome: "confirmed", evidence: "", business_impact: "", remediation: "", retest_status: "not_retested", retested_at: null }],
    engagement_testing_windows: [], engagement_retests: [], engagement_finding_work: [], audit_logs: [], finding_lifecycle: [], finding_triage: [],
    ...over,
  });
  h.db.current = db.client;
};
async function call(who: string | null, method: "GET" | "POST" = "GET", via = "session") {
  h.auth.mockResolvedValue(who ? { ownerId: who, via } : null);
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { id: EID } });
  await handler(req, res);
  return { status: res._getStatusCode(), text: String(res._getData()).replace(/\r\n /g, ""), name: res.getHeader("Content-Disposition"), type: res.getHeader("Content-Type") };
}

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h.requireAdmin.mockReset().mockResolvedValue(null);
  seed();
});

describe("GET /api/engagements/<id>/calendar", () => {
  it("is for the engagement's owner, signed in", async () => {
    expect((await call(OWNER, "POST")).status).toBe(405);
    expect((await call(null)).status).toBe(401);
    expect((await call(OWNER, "GET", "key")).status).toBe(403);
    expect((await call(STRANGER)).status).toBe(404);
  });

  it("gives the agreed fix date and the retest deadline, naming no system or finding", async () => {
    const r = await call(OWNER);
    expect(r).toMatchObject({ status: 200, type: "text/calendar; charset=utf-8", name: 'attachment; filename="penetration-test-ENG-1-a.ics"' });
    expect(r.text).toContain("1 penetration test fix due (ENG 1/a)");
    expect(r.text).toContain(`DTSTART;VALUE=DATE:${ymd(20).replace(/-/g, "")}`);
    expect(r.text).toContain(`DTSTART;VALUE=DATE:${ymd(55).replace(/-/g, "")}`);
    expect(r.text).not.toMatch(/secret/i);
  });

  it("leaves out a retest that can't be asked for, and a draft report's dates", async () => {
    seed({ retests_included: 0 });
    expect((await call(OWNER)).text).not.toContain("retest");
    seed({}, { engagement_reports: [{ id: "r1", engagement_id: EID, owner: OWNER, status: "draft", published_at: null }] });
    expect((await call(OWNER)).text).not.toContain("retest");
  });

  it("says so when there is nothing still to come", async () => {
    seed({ retests_included: 0 }, { engagement_fix_dates: [] });
    expect((await call(OWNER)).status).toBe(409);
  });

  it.each(["engagement_fix_dates", "engagement_testing_windows", "engagement_reports", "engagement_retests"])("gives no file with dates missing when %s can't be read", async (table) => {
    db.fail({ table, op: "select", message: "timeout" });
    expect((await call(OWNER)).status).toBe(500);
  });
});
