import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { FakeCall, FakeResult } from "@/lib/phishing/testFixtures";
import { COURSES } from "@/lib/phishing/courses";
import { signAssignmentToken, tokenHash } from "@/lib/phishing/links";
import { STARTERS } from "@/lib/phishing/starters";
import { checkTemplate } from "@/lib/phishing/templateChecks";

const { authMock, gateMock, auditMock, sendMock, limitMock, pdfMock, state } = vi.hoisted(() => ({
  authMock: vi.fn(),
  gateMock: vi.fn(),
  auditMock: vi.fn(),
  sendMock: vi.fn(),
  limitMock: vi.fn(),
  pdfMock: vi.fn(),
  state: { respond: (() => ({})) as (c: FakeCall) => FakeResult, calls: [] as FakeCall[] },
}));

const { fakeDb } = vi.hoisted(() => ({
  fakeDb: async () => {
    const { fakeSupabase } = await import("@/lib/phishing/testFixtures");
    return {
      from: (t: string) =>
        fakeSupabase((c) => {
          state.calls.push(c);
          return state.respond(c);
        }).client.from(t),
    };
  },
}));
vi.mock("@/lib/apiAuth", async () => ({ authenticateApiRequest: authMock, supabaseAdmin: await fakeDb() }));
vi.mock("@/lib/supabaseAdmin", async () => ({ supabaseAdmin: await fakeDb() }));
vi.mock("@/lib/planAccess", () => ({ planGate: gateMock }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: auditMock }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: limitMock, getClientIp: () => "203.0.113.9" }));
vi.mock("@/lib/htmlPdf", () => ({ renderHtmlPdf: pdfMock }));
vi.mock("@/lib/email", async (orig) => ({ ...(await orig<typeof import("@/lib/email")>()), sendEmail: sendMock }));

import overview from "@/pages/api/awareness/index";
import templates from "@/pages/api/awareness/templates/index";
import templateItem from "@/pages/api/awareness/templates/[id]";
import rules from "@/pages/api/awareness/rules";
import assignmentItem from "@/pages/api/awareness/assignments/[id]";
import exportRoute from "@/pages/api/awareness/export";
import campaignItem from "@/pages/api/awareness/campaigns/[id]";
import complete from "@/pages/api/training/complete";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;
type Handler = (req: NextApiRequest, res: NextApiResponse) => unknown;
const call = async (h: Handler, method: RequestMethod, opts: { body?: unknown; query?: Record<string, string> } = {}) => {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: opts.body as never, query: opts.query });
  await h(req, res);
  return res;
};
const actions = () => auditMock.mock.calls.map((c) => (c[1] as { action: string }).action);

const OWNER = "owner-1";
const TPL_ID = "11111111-1111-4111-8111-111111111111";
const CAMP_ID = "33333333-3333-4333-8333-333333333333";
const ASG_ID = "55555555-5555-4555-8555-555555555555";
const SECRET = "s".repeat(40);
const s = STARTERS[0];
const FIELDS = { name: s.name, subject: s.subject, senderName: s.sender_name, senderLocalPart: s.sender_local_part, bodyHtml: s.body_html, lessonClues: s.lesson_clues, difficulty: s.difficulty, landing: "lesson" };
const checked = checkTemplate({ ...FIELDS }, { hostedImageBase: "https://www.example.co.uk/phishing-assets/", companyName: null, now: new Date() });
const TEMPLATE = { id: TPL_ID, owner: OWNER, family_id: "f", version: 1, name: s.name, subject: s.subject, sender_name: s.sender_name, sender_local_part: s.sender_local_part, body_html: checked.bodyHtml, body_text: checked.bodyText, lesson_clues: checked.lessonClues, difficulty: s.difficulty, landing: "lesson", status: "draft", check_results: checked.results, created_by: OWNER, approved_by: null, sole_approver: false, reviewed_by: null };
const ASSIGNMENT = { id: ASG_ID, owner: OWNER, recipient_email: "ann@acme.example", recipient_name: "Ann", course_id: "spotting-phishing", rule_id: null, campaign_id: null, required: true, assigned_by: null, assigned_at: "2026-11-20T00:00:00Z", due_at: "2026-12-30T00:00:00Z", completed_at: null, score: null, reminder_count: 0, last_reminded_at: null, escalated_at: null, waived_by: null, waived_at: null, waived_reason: null };
const RULE = { trigger: "clicked", course_id: "practice-email-refresher", required: true, due_days: 14, reminder_days: [3, 7], skip_if_reported: true, escalate_to_name: "Sam", escalate_to_email: "sam@acme.example", enabled: true };

/** The owner's world; `over` answers first. */
function serve(over: (c: FakeCall) => FakeResult | undefined = () => undefined) {
  state.respond = (c) => {
    const x = over(c);
    if (x) return x;
    if (c.table === "users" && c.columns === "email") return { data: { email: "owner@acme.example" } };
    if (c.table === "users" && c.columns === "company_name") return { data: { company_name: "Acme" } };
    if (c.table === "users" && c.options) return { count: 2 };
    if (c.table === "team_members") return { data: [] };
    if (c.table === "phishing_templates" && c.op === "select" && c.filters.some((f) => f[1] === "id")) return { data: TEMPLATE };
    if (c.table === "phishing_templates" && c.op === "select" && c.options) return { count: 1 };
    if (c.table === "phishing_templates" && c.op === "select") return { data: [TEMPLATE] };
    if (c.table === "phishing_campaigns") return { data: [] };
    if (c.table === "training_rules" && c.op === "select" && c.options) return { count: 1 };
    if (c.table === "training_rules" && c.op === "select") return { data: [] };
    if (c.table === "training_assignments" && c.op === "select" && c.filters.some((f) => f[1] === "id")) return { data: ASSIGNMENT };
    if (c.table === "training_assignments" && c.op === "select") return { data: [ASSIGNMENT] };
    if (c.op === "insert" || c.op === "update" || c.op === "delete") return { data: { id: "new-id", ...(c.values as object) } };
    return {};
  };
}

beforeEach(() => {
  authMock.mockReset();
  authMock.mockResolvedValue({ ownerId: OWNER, via: "session" });
  gateMock.mockReset();
  gateMock.mockResolvedValue("ok");
  auditMock.mockReset();
  sendMock.mockReset();
  sendMock.mockResolvedValue({ ok: true });
  limitMock.mockReset();
  limitMock.mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  pdfMock.mockReset();
  pdfMock.mockResolvedValue(Buffer.from("%PDF"));
  state.calls = [];
  serve();
  vi.stubEnv("PHISHING_TOKEN_SECRET", SECRET);
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("the awareness front door", () => {
  it("needs a signed-in session on Pro or above", async () => {
    authMock.mockResolvedValueOnce(null);
    expect((await call(overview, "GET"))._getStatusCode()).toBe(401);
    authMock.mockResolvedValueOnce({ ownerId: OWNER, via: "key" });
    expect((await call(overview, "GET"))._getStatusCode()).toBe(403);
    gateMock.mockResolvedValueOnce("denied");
    const denied = await call(overview, "GET");
    expect(denied._getStatusCode()).toBe(403);
    expect(json(denied).code).toBe("plan_required");
    vi.spyOn(console, "error").mockImplementation(() => {});
    gateMock.mockResolvedValueOnce("error");
    expect((await call(overview, "GET"))._getStatusCode()).toBe(500);
  });

  it("refuses an account the caller isn't on", async () => {
    expect((await call(overview, "GET", { query: { account: "someone-else" } }))._getStatusCode()).toBe(404);
  });

  it("lets a team member read results but not templates or training", async () => {
    authMock.mockResolvedValue({ ownerId: "member-1", via: "session" });
    serve((c) => {
      if (c.table === "team_members") return { data: [{ team_id: "t1", role: "member" }] };
      if (c.table === "teams") return { data: [{ id: "t1", owner_id: OWNER }] };
      if (c.table === "users" && c.columns === "id, email") return { data: [{ id: OWNER, email: "owner@acme.example" }] };
      return undefined;
    });
    const res = await call(overview, "GET", { query: { account: OWNER } });
    expect(res._getStatusCode()).toBe(200);
    expect(json(res)).toMatchObject({ account: { isOwner: false, role: "member" }, templates: [], assignments: [], stats: null });
    expect(gateMock).toHaveBeenCalledWith(expect.anything(), OWNER, "pro");
    expect((await call(templates, "POST", { query: { account: OWNER }, body: FIELDS }))._getStatusCode()).toBe(403);
    expect((await call(rules, "POST", { query: { account: OWNER }, body: RULE }))._getStatusCode()).toBe(403);
    expect((await call(exportRoute, "GET", { query: { account: OWNER } }))._getStatusCode()).toBe(403);
  });
});

describe("GET /api/awareness", () => {
  it("gives the owner everything, with the research beside the rules", async () => {
    const res = await call(overview, "GET");
    expect(res._getStatusCode()).toBe(200);
    const body = json(res);
    expect(body).toMatchObject({ liveSending: false, account: { isOwner: true, can: { editRules: true } }, templates: [{ id: TPL_ID }], assignments: [{ id: ASG_ID }], stats: { assigned: 1 } });
    expect(body.researchNote).toMatch(/\w/);
    expect(body.courses).toHaveLength(COURSES.length);
    expect(JSON.stringify(body.courses)).not.toContain("answer");
  });

  it("explains a missing migration", async () => {
    serve((c) => (c.table === "phishing_templates" ? { error: { code: "42P01", message: "missing" } } : undefined));
    expect((await call(overview, "GET"))._getStatusCode()).toBe(503);
    serve((c) => (c.table === "training_rules" ? { error: { code: "42P01", message: "missing" } } : undefined));
    expect((await call(overview, "GET"))._getStatusCode()).toBe(503);
    vi.spyOn(console, "error").mockImplementation(() => {});
    serve((c) => (c.table === "phishing_campaigns" ? { error: { message: "secret table detail" } } : undefined));
    const res = await call(overview, "GET");
    expect(res._getStatusCode()).toBe(500);
    expect(JSON.stringify(json(res))).not.toContain("secret table detail");
    expect((await call(overview, "POST"))._getStatusCode()).toBe(405);
  });
});

describe("customer templates", () => {
  it("creates a checked draft on the account and audits it", async () => {
    const res = await call(templates, "POST", { body: FIELDS });
    expect(res._getStatusCode()).toBe(201);
    expect(state.calls.find((c) => c.op === "insert")?.values).toMatchObject({ owner: OWNER, created_by: OWNER, status: "draft" });
    expect(actions()).toEqual(["phishing_template.created"]);
  });

  it("limits saves and the number of templates", async () => {
    limitMock.mockResolvedValueOnce({ allowed: false, retryAfterSeconds: 30 });
    expect((await call(templates, "POST", { body: FIELDS }))._getStatusCode()).toBe(429);
    serve((c) => (c.table === "phishing_templates" && c.options ? { count: 100 } : undefined));
    expect((await call(templates, "POST", { body: FIELDS }))._getStatusCode()).toBe(400);
    expect((await call(templates, "POST", { body: { ...FIELDS, senderLocalPart: "-x-" } }))._getStatusCode()).toBe(400);
    expect((await call(templates, "GET"))._getStatusCode()).toBe(405);
  });

  it("shows, edits and retires only the account's own templates", async () => {
    expect(json(await call(templateItem, "GET", { query: { id: TPL_ID } })).previewHtml).toContain("#lesson-link");
    expect((await call(templateItem, "PATCH", { query: { id: TPL_ID }, body: FIELDS }))._getStatusCode()).toBe(200);
    expect((await call(templateItem, "POST", { query: { id: TPL_ID }, body: { action: "retire" } }))._getStatusCode()).toBe(200);
    expect(actions()).toEqual(["phishing_template.updated", "phishing_template.retired"]);
    serve((c) => (c.table === "phishing_templates" && c.filters.some((f) => f[1] === "id") ? { data: { ...TEMPLATE, owner: null } } : undefined));
    expect((await call(templateItem, "GET", { query: { id: TPL_ID } }))._getStatusCode()).toBe(404);
    expect((await call(templateItem, "GET", { query: { id: "nope" } }))._getStatusCode()).toBe(400);
    expect((await call(templateItem, "DELETE", { query: { id: TPL_ID } }))._getStatusCode()).toBe(405);
  });

  it("approves as the only person on the account, which sends it to our engineer", async () => {
    const res = await call(templateItem, "POST", { query: { id: TPL_ID }, body: { action: "approve" } });
    expect(res._getStatusCode()).toBe(200);
    expect(state.calls.find((c) => c.op === "update")?.values).toMatchObject({ status: "in_review" });
    expect(actions()).toEqual(["phishing_template.approved"]);
  });

  it("sends a test only to the signed-in person", async () => {
    const res = await call(templateItem, "POST", { query: { id: TPL_ID }, body: { action: "test" } });
    expect(json(res)).toEqual({ sentTo: "owner@acme.example" });
    expect(sendMock.mock.calls[0][0]).toMatchObject({ to: "owner@acme.example" });
    limitMock.mockResolvedValueOnce({ allowed: false, retryAfterSeconds: 30 });
    expect((await call(templateItem, "POST", { query: { id: TPL_ID }, body: { action: "test" } }))._getStatusCode()).toBe(429);
    vi.spyOn(console, "error").mockImplementation(() => {});
    sendMock.mockResolvedValueOnce({ ok: false, error: "provider detail" });
    const failed = await call(templateItem, "POST", { query: { id: TPL_ID }, body: { action: "test" } });
    expect(failed._getStatusCode()).toBe(502);
    expect(JSON.stringify(json(failed))).not.toContain("provider detail");
  });
});

describe("training rules", () => {
  it("creates, updates and deletes rules, with audit", async () => {
    expect((await call(rules, "POST", { body: RULE }))._getStatusCode()).toBe(201);
    expect((await call(rules, "PATCH", { body: { ...RULE, id: TPL_ID } }))._getStatusCode()).toBe(200);
    expect((await call(rules, "DELETE", { body: { id: TPL_ID } }))._getStatusCode()).toBe(200);
    expect(actions()).toEqual(["training_rule.created", "training_rule.updated", "training_rule.deleted"]);
  });

  it("says what's wrong with a rule", async () => {
    const res = await call(rules, "POST", { body: { ...RULE, escalate_to_email: null } });
    expect(res._getStatusCode()).toBe(400);
    expect(json(res).error).toMatch(/compliance contact/);
    serve((c) => (c.table === "training_rules" && c.op !== "select" ? { data: null } : undefined));
    expect((await call(rules, "DELETE", { body: { id: TPL_ID } }))._getStatusCode()).toBe(404);
    expect((await call(rules, "GET"))._getStatusCode()).toBe(405);
  });
});

describe("waivers and exports", () => {
  it("waives with a reason and audits it", async () => {
    const res = await call(assignmentItem, "POST", { query: { id: ASG_ID }, body: { action: "waive", reason: "Long-term leave" } });
    expect(res._getStatusCode()).toBe(200);
    expect(actions()).toEqual(["training_assignment.waived"]);
    expect((await call(assignmentItem, "POST", { query: { id: ASG_ID }, body: { action: "waive", reason: "no" } }))._getStatusCode()).toBe(409);
    expect((await call(assignmentItem, "POST", { query: { id: "x" }, body: { action: "waive", reason: "Long-term leave" } }))._getStatusCode()).toBe(400);
    expect((await call(assignmentItem, "GET", { query: { id: ASG_ID } }))._getStatusCode()).toBe(405);
  });

  it("exports CSV, HTML and PDF", async () => {
    const csv = await call(exportRoute, "GET", { query: { format: "csv" } });
    expect(csv.getHeader("Content-Type")).toMatch(/text\/csv/);
    expect(String(csv._getData())).toContain("ann@acme.example");
    expect(String((await call(exportRoute, "GET", { query: { format: "html" } }))._getData())).toContain("Phishing awareness training");
    const pdf = await call(exportRoute, "GET", { query: { format: "pdf" } });
    expect(pdf.getHeader("Content-Type")).toBe("application/pdf");
    expect(pdfMock).toHaveBeenCalledTimes(1);
    expect(actions()).toEqual(["training_assignment.exported", "training_assignment.exported", "training_assignment.exported"]);
    expect((await call(exportRoute, "GET", { query: { format: "xls" } }))._getStatusCode()).toBe(400);
    limitMock.mockResolvedValueOnce({ allowed: false, retryAfterSeconds: 10 });
    expect((await call(exportRoute, "GET"))._getStatusCode()).toBe(429);
    vi.spyOn(console, "error").mockImplementation(() => {});
    pdfMock.mockRejectedValueOnce(new Error("font"));
    expect((await call(exportRoute, "GET", { query: { format: "pdf" } }))._getStatusCode()).toBe(500);
  });
});

describe("campaign results for the customer", () => {
  it("gives totals without anyone's name", async () => {
    serve((c) => {
      if (c.table === "phishing_campaigns" && c.filters.some((f) => f[1] === "id")) return { data: { id: CAMP_ID, owner: OWNER, status: "done", window_start: "2026-11-01T00:00:00Z", summary: null, name: "Nov" } };
      if (c.table === "phishing_recipients") return { data: [{ id: "r1", email: "ann@acme.example", first_name: "Ann", last_name: null, department: null, delivery_status: "sent", sent_at: null }] };
      if (c.table === "phishing_events") return { data: [{ id: "e1", recipient_id: "r1", type: "reported" }] };
      return undefined;
    });
    const res = await call(campaignItem, "GET", { query: { id: CAMP_ID } });
    expect(json(res).results.people).toEqual([]);
    expect(json(res).results.summary.reportRate).toBe(100);
    expect(JSON.stringify(json(res))).not.toContain("ann@acme.example");
  });

  it("hides drafts and other accounts' campaigns", async () => {
    serve((c) => (c.table === "phishing_campaigns" ? { data: { id: CAMP_ID, owner: OWNER, status: "draft" } } : undefined));
    expect((await call(campaignItem, "GET", { query: { id: CAMP_ID } }))._getStatusCode()).toBe(404);
    serve((c) => (c.table === "phishing_campaigns" ? { data: null } : undefined));
    expect((await call(campaignItem, "GET", { query: { id: CAMP_ID } }))._getStatusCode()).toBe(404);
    expect((await call(campaignItem, "GET", { query: { id: "x" } }))._getStatusCode()).toBe(400);
  });
});

describe("POST /api/training/complete", () => {
  const token = signAssignmentToken(SECRET, ASG_ID);
  const right = COURSES.find((c) => c.id === "spotting-phishing")?.quiz.map((q) => q.answer) ?? [];
  const withToken = () => serve((c) => (c.table === "training_assignments" && c.op === "select" ? { data: { ...ASSIGNMENT, token_hash: tokenHash(token) } } : undefined));

  it("marks the course done when passed, and audits it once", async () => {
    withToken();
    const res = await call(complete, "POST", { body: { token, answers: right } });
    expect(json(res)).toMatchObject({ passed: true, completed: true, score: 100 });
    expect(actions()).toEqual(["training_assignment.completed"]);
  });

  it("lets someone try again without recording anything", async () => {
    withToken();
    const res = await call(complete, "POST", { body: { token, answers: right.map(() => null) } });
    expect(json(res)).toMatchObject({ passed: false, completed: false });
    expect(state.calls.filter((c) => c.op === "update")).toHaveLength(0);
    expect(auditMock).not.toHaveBeenCalled();
  });

  it("refuses a bad link and bad input, and is rate-limited", async () => {
    serve((c) => (c.table === "training_assignments" ? { data: null } : undefined));
    expect((await call(complete, "POST", { body: { token, answers: right } }))._getStatusCode()).toBe(404);
    expect((await call(complete, "POST", { body: { token: "x" } }))._getStatusCode()).toBe(400);
    limitMock.mockResolvedValueOnce({ allowed: false, retryAfterSeconds: 10 });
    expect((await call(complete, "POST", { body: { token, answers: right } }))._getStatusCode()).toBe(429);
    expect((await call(complete, "GET"))._getStatusCode()).toBe(405);
  });
});
