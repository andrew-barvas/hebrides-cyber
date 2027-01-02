// @vitest-environment node
// Ruling out a finding (migration 213): who may suggest, who decides, and when a
// second admin has to agree. Against an in-memory database.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { fakeDb, type FakeDb } from "@/__tests__/helpers/fakeDb";

const h = vi.hoisted(() => ({ staff: vi.fn(), audit: vi.fn(), tickets: vi.fn(), db: { current: null as unknown } }));
vi.mock("@/lib/adminAuth", () => ({ supabaseAdmin: { from: (t: string) => (h.db.current as FakeDb).from(t) } }));
vi.mock("@/lib/engagementStaff", async (original) => ({ ...(await original<typeof import("@/lib/engagementStaff")>()), requireEngagementStaff: h.staff }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: h.audit }));
vi.mock("@/lib/engagementTickets", () => ({ followTestTicketsNow: h.tickets }));

import handler from "@/pages/api/admin/engagement-progress";
import { TESTER_MAY } from "@/lib/engagementStaff";

const EID = "e1000000-0000-4000-8000-000000000001";
const FID = "f1000000-0000-4000-8000-000000000001";
const SEEN = "2026-12-03T09:00:00.000Z";
let db: ReturnType<typeof fakeDb>;
const row = () => db.tables.engagement_findings[0];
const as = (id: string, tester = false) => h.staff.mockResolvedValue({ id, tester: tester ? { id: "t1", engagement_id: EID, may_open_secrets: false, ends_at: "2027-01-01T00:00:00Z" } : null });

beforeEach(() => {
  h.audit.mockReset();
  h.tickets.mockReset();
  as("admin-1");
  db = fakeDb({
    engagements: [{ id: EID, owner: "o1", state: "in_window", window_start: "2026-12-01T00:00:00Z", window_end: "2026-12-14T00:00:00Z" }],
    engagement_scope_hosts: [{ engagement_id: EID, host: "a.example", included: true, removed_at: null }],
    engagement_findings: [{ id: FID, engagement_id: EID, status: "draft", severity: "high", worst_severity: "high", source: "scan", title: "Old server", host: "a.example", check_id: "x", evidence: "", updated_at: SEEN, rule_out_reason: null, rule_out_note: "", rule_out_suggested_by: null, rule_out_by: null, rule_out_at: null, rule_out_agreed_by: null }],
    engagement_reports: [],
    users: [{ id: "admin-1", email: "one@example.test" }, { id: "admin-2", email: "two@example.test" }, { id: "tess", email: "tess@example.test" }],
  });
  h.db.current = db;
});
afterEach(() => vi.unstubAllEnvs());

async function send(method: "GET" | "POST", body?: object) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: method === "GET" ? { engagementId: EID } : {}, body: body as Record<string, unknown> });
  await handler(req, res);
  return { status: res._getStatusCode(), json: JSON.parse(res._getData() || "{}") };
}
const post = (action: string, body: object = {}) => send("POST", { engagementId: EID, action, findingId: FID, ...body });
const ruleOut = (over: object = {}) => post("rule_out_finding", { reason: "false_alarm", note: "The banner is old; the fix was applied.", seen: row().updated_at, ...over });
const shown = async () => (await send("GET")).json.findings[0];

describe("an admin", () => {
  it("rules a draft out with a reason and a note, and it is recorded without the finding's text", async () => {
    expect(await ruleOut()).toMatchObject({ status: 200, json: { stage: "done" } });
    expect(row()).toMatchObject({ status: "ruled_out", rule_out_reason: "false_alarm", rule_out_by: "admin-1", rule_out_agreed_by: null, rule_out_suggested_by: null });
    expect(h.audit.mock.calls[0][1]).toMatchObject({ action: "engagement_finding.ruled_out", actorId: "admin-1", metadata: { finding_id: FID, severity: "high", reason: "false_alarm", second_person: false } });
    expect(JSON.stringify(h.audit.mock.calls)).not.toMatch(/banner|Old server|a\.example/);
    expect(h.tickets).not.toHaveBeenCalled();
  });

  it("must say why and how it was checked, and can't paste a password", async () => {
    for (const bad of [{ note: " " }, { reason: "bored" }, { reason: undefined }, { note: "password: Winter2026!" }]) expect((await ruleOut(bad)).status).toBe(400);
    expect(row().status).toBe("draft");
  });

  it("rules out only what was on screen, and never what the customer has seen", async () => {
    expect((await ruleOut({ seen: "2026-12-01T00:00:00.000Z" })).status).toBe(409);
    for (const status of ["confirmed", "withdrawn", "ruled_out"]) {
      row().status = status;
      expect((await ruleOut()).status).toBe(409);
    }
    expect(h.audit).not.toHaveBeenCalled();
  });

  it("can reopen it, and has to before changing or confirming it", async () => {
    await ruleOut();
    expect((await post("edit_finding", { changes: { severity: "low" } })).status).toBe(409);
    expect((await post("edit_finding", { status: "confirmed" })).status).toBe(409);
    expect((await post("reopen_finding")).status).toBe(200);
    expect(row()).toMatchObject({ status: "draft", rule_out_reason: null, rule_out_note: "", rule_out_by: null, rule_out_at: null });
    expect(h.audit.mock.calls.at(-1)![1]).toMatchObject({ action: "engagement_finding.reopened", metadata: { finding_id: FID } });
    expect((await post("edit_finding", { status: "confirmed" })).status).toBe(200);
  });

  it("can't reopen one that was never ruled out, or change any once the report is published", async () => {
    expect((await post("reopen_finding")).status).toBe(409);
    db.tables.engagement_reports = [{ engagement_id: EID, status: "published" }];
    expect((await ruleOut()).status).toBe(409);
    expect((await post("reopen_finding")).status).toBe(409);
  });
});

describe("a tester", () => {
  beforeEach(() => as("tess", true));

  it("can suggest it, and the finding stays a draft until an admin decides", async () => {
    expect(TESTER_MAY["engagement-progress"]).toContain("rule_out_finding");
    expect(TESTER_MAY["engagement-progress"]).not.toContain("agree_rule_out");
    expect(TESTER_MAY["engagement-progress"]).not.toContain("reopen_finding");
    expect(await ruleOut()).toMatchObject({ status: 200, json: { stage: "suggested" } });
    expect(row()).toMatchObject({ status: "draft", rule_out_suggested_by: "tess", rule_out_by: null });
    as("admin-1");
    expect((await shown()).rule_out).toMatchObject({ stage: "suggested", reason: "false_alarm", suggestedBy: "tess@example.test" });

    // Names that can't be read are said to be unknown, and it is on our record why.
    const logged = vi.spyOn(console, "error").mockImplementation(() => undefined);
    db.failing.users = { message: "users is down" };
    expect((await shown()).rule_out).toMatchObject({ stage: "suggested", suggestedBy: "an unknown account" });
    expect(logged).toHaveBeenCalledWith(expect.stringContaining("engagement-progress"), "users is down");
    await ruleOut({ reason: "not_reproduced" });
    expect(row()).toMatchObject({ status: "ruled_out", rule_out_reason: "not_reproduced", rule_out_suggested_by: "tess", rule_out_by: "admin-1" });
  });

  it("is never told who on our side decided", async () => {
    as("admin-1");
    await ruleOut();
    as("tess", true);
    const got = await send("GET");
    expect(got.json.findings[0].rule_out).toMatchObject({ stage: "done", by: null });
    expect(JSON.stringify(got.json)).not.toMatch(/admin-1|one@example/);
  });

  it("can't overwrite a decision that is waiting for a second admin", async () => {
    Object.assign(row(), { rule_out_reason: "duplicate", rule_out_by: "admin-1", rule_out_at: SEEN });
    expect((await ruleOut()).status).toBe(409);
  });
});

it("drops a suggestion when the finding is changed, because it was about what it said before", async () => {
  as("tess", true);
  await ruleOut();
  expect((await post("edit_finding", { changes: { title: "Older server" } })).status).toBe(200);
  expect(row()).toMatchObject({ rule_out_reason: null, rule_out_note: "", rule_out_suggested_by: null, rule_out_at: null });
});

describe("when two people are needed", () => {
  const agree = () => post("agree_rule_out", { seen: row().updated_at });
  beforeEach(() => vi.stubEnv("EXPLOIT_SECOND_APPROVER", "true"));

  it("a serious one waits for a different admin", async () => {
    expect(await ruleOut()).toMatchObject({ status: 200, json: { stage: "waiting" } });
    expect(row()).toMatchObject({ status: "draft", rule_out_by: "admin-1" });
    expect((await shown()).rule_out).toMatchObject({ stage: "waiting", by: "one@example.test", mine: true });
    expect((await agree()).status).toBe(409);
    expect((await ruleOut()).status).toBe(200); // the same admin may reword it, and it still waits
    expect(row().status).toBe("draft");
    as("admin-2");
    expect(await agree()).toMatchObject({ status: 200, json: { stage: "done" } });
    expect(row()).toMatchObject({ status: "ruled_out", rule_out_by: "admin-1", rule_out_agreed_by: "admin-2" });
    expect(h.audit.mock.calls.at(-1)![1]).toMatchObject({ action: "engagement_finding.ruled_out", metadata: { second_person: true } });
  });

  it("isn't got round by marking it lower first", async () => {
    Object.assign(row(), { severity: "low", worst_severity: "critical" });
    expect(await ruleOut()).toMatchObject({ json: { stage: "waiting" } });
  });

  it("needs one admin for anything less, and nothing to agree to when none was decided", async () => {
    expect((await agree()).status).toBe(409);
    Object.assign(row(), { severity: "medium", worst_severity: "medium" });
    expect(await ruleOut()).toMatchObject({ json: { stage: "done" } });
  });

  it("won't count a tester's suggestion as one of the two", async () => {
    as("tess", true);
    await ruleOut();
    as("admin-1");
    expect((await agree()).status).toBe(409);
    expect(await ruleOut()).toMatchObject({ json: { stage: "waiting" } });
  });
});
