import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const h = vi.hoisted(() => ({ client: null as unknown, auth: vi.fn(), twoStep: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: new Proxy({}, { get: (_t, p) => Reflect.get(h.client as object, p) }) }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: async () => ({ allowed: true, retryAfterSeconds: 0 }) }));
vi.mock("@/lib/teamTwoStep", () => ({ turnsAway: h.twoStep }));

import given from "@/pages/api/work/given";

const [OWNER, SAM, ANN] = ["a1000000-0000-4000-8000-000000000001", "b1000000-0000-4000-8000-000000000001", "c1000000-0000-4000-8000-000000000001"];
const [ITEM, OTHER] = ["11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"];
const item = (id: string, check: string) => ({ id, report_id: "r1", host: "app.example", check_id: check, severity: "high", title: `Finding ${check}`, remediation: "Check the owner", business_impact: "Orders can be read", evidence: "Opened order 1002", included: true, outcome: "confirmed", retest_status: "not_retested", retested_at: null });

let db: MemoryDb;
beforeEach(() => {
  h.twoStep.mockReset().mockResolvedValue(false);
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  db = memoryDb({
    users: [{ id: OWNER, email: "owner@example.test" }, { id: SAM, email: "sam@example.test" }],
    teams: [{ id: "t1", owner_id: OWNER }],
    team_members: [{ id: "m1", team_id: "t1", user_id: SAM, role: "developer" }],
    engagements: [{ id: "e1", owner: OWNER, reference: "ENG-1" }],
    engagement_reports: [{ id: "r1", engagement_id: "e1", status: "published" }],
    engagement_report_items: [item(ITEM, "one"), item(OTHER, "two")],
    engagement_findings: [], engagement_risk_decisions: [], audit_logs: [],
    engagement_finding_work: [
      { id: "w1", owner: OWNER, engagement_id: "e1", host: "app.example", check_id: "one", assignee: SAM, details_shared_with: SAM, due_on: "2027-02-01", status: "open", status_at: "2027-01-01T00:00:00Z" },
      { id: "w2", owner: OWNER, engagement_id: "e1", host: "app.example", check_id: "two", assignee: SAM, details_shared_with: null, due_on: null, status: "open", status_at: "2027-01-01T00:00:00Z" },
    ],
  });
  h.client = db.client;
});

type Answer = { findings: Array<Record<string, unknown>>; error: string };
async function call(who: string | null, method: RequestMethod = "GET", body?: object, via = "session") {
  h.auth.mockResolvedValue(who && { ownerId: who, via });
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as never });
  await given(req, res);
  return { status: res._getStatusCode(), json: res._getJSONData() as Answer, raw: res._getData() as string };
}
const work = () => db.rows("engagement_finding_work")[0];
const mark = (who: string, status = "fixed", id = ITEM) => call(who, "PATCH", { id, status });

describe("what a colleague sees", () => {
  it("is only the finding they were let see, and how to fix it, never the evidence", async () => {
    const r = await call(SAM);
    expect(r.status).toBe(200);
    expect(r.json.findings).toEqual([{ id: ITEM, severity: "high", title: "Finding one", host: "app.example", meaning: "Orders can be read", fix: "Check the owner", state: "assigned", dueOn: "2027-02-01", account: "owner@example.test", canUpdate: true }]);
    expect(r.raw).not.toMatch(/order 1002|Finding two|ENG-1/);
  });

  const ends: Array<[string, () => void]> = [
    ["the owner takes it back", () => { work().details_shared_with = null; }],
    ["it is given to somebody else", () => { work().assignee = ANN; }],
    ["they leave the team", () => { db.rows("team_members").length = 0; }],
    ["the team turns them away for two-step sign-in", () => { h.twoStep.mockResolvedValue(true); }],
    ["a retest confirms the fix", () => { Object.assign(db.rows("engagement_report_items")[0], { retest_status: "fixed", retested_at: "2027-01-05T00:00:00Z" }); }],
    ["it is taken out of the report", () => { db.rows("engagement_report_items")[0].included = false; }],
  ];
  it.each(ends)("ends when %s", async (_why, end) => {
    end();
    expect((await call(SAM)).json.findings).toEqual([]);
    expect((await mark(SAM)).status).toBe(404);
    expect(work().status).toBe("open");
  });

  it("is nothing for the owner here, or for a stranger", async () => {
    for (const who of [OWNER, ANN]) {
      expect((await call(who)).json.findings).toEqual([]);
      expect((await mark(who)).status).toBe(404);
    }
  });
});

describe("saying how far they are", () => {
  it("is saved as theirs on the owner's account, and recorded", async () => {
    expect((await mark(SAM)).status).toBe(200);
    expect(work()).toMatchObject({ status: "fixed", updated_by: SAM, assignee: SAM, details_shared_with: SAM });
    expect(db.rows("audit_logs")).toMatchObject([{ action: "engagement_finding.updated", actor: SAM, owner: OWNER, resource_id: "e1" }]);
    expect((await call(SAM)).json.findings).toMatchObject([{ state: "fixed_unchecked" }]);
  });

  it("isn't for a read-only role, one they weren't let see, or a fix only a retest can confirm", async () => {
    expect((await mark(SAM, "fixed", OTHER)).status).toBe(404);
    expect((await mark(SAM, "confirmed_fixed")).status).toBe(400);
    db.rows("team_members")[0].role = "auditor";
    expect((await call(SAM)).json.findings).toMatchObject([{ canUpdate: false }]);
    expect((await mark(SAM)).status).toBe(403);
    expect(db.rows("engagement_finding_work").map((w) => w.status)).toEqual(["open", "open"]);
  });
});

it("needs a signed-in session and the right method", async () => {
  expect((await call(null)).status).toBe(401);
  expect((await call(SAM, "GET", undefined, "api_key")).status).toBe(403);
  expect((await call(SAM, "DELETE")).status).toBe(405);
});

it.each(["engagement_finding_work", "team_members", "engagement_report_items"])("says it couldn't look when %s can't be read, never that there is nothing", async (table) => {
  db.fail({ table, op: "select", message: "relation secret_table" });
  const r = await call(SAM);
  expect(r.status).toBe(500);
  expect(r.raw).not.toContain("secret_table");
});
