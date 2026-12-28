import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { FakeCall, FakeResult } from "@/lib/phishing/testFixtures";
import { STARTERS } from "@/lib/phishing/starters";
import { checkTemplate } from "@/lib/phishing/templateChecks";

const { adminMock, auditMock, sendMock, lookupMock, state } = vi.hoisted(() => ({
  adminMock: vi.fn(),
  auditMock: vi.fn(),
  sendMock: vi.fn(),
  lookupMock: vi.fn(),
  state: { respond: (() => ({})) as (c: FakeCall) => FakeResult, calls: [] as FakeCall[] },
}));

vi.mock("@/lib/adminAuth", async () => {
  const { fakeSupabase } = await import("@/lib/phishing/testFixtures");
  return {
    requireAdmin: adminMock,
    supabaseAdmin: {
      from: (t: string) =>
        fakeSupabase((c) => {
          state.calls.push(c);
          return state.respond(c);
        }).client.from(t),
    },
  };
});
vi.mock("@/lib/audit", () => ({ logAuditEvent: auditMock }));
vi.mock("@/lib/lookoutCustomer", () => ({ resolveLookoutCustomer: lookupMock }));
vi.mock("@/lib/email", async (orig) => ({ ...(await orig<typeof import("@/lib/email")>()), sendEmail: sendMock }));

import overview from "@/pages/api/admin/phishing/index";
import templates from "@/pages/api/admin/phishing/templates/index";
import templateItem from "@/pages/api/admin/phishing/templates/[id]";
import authorizations from "@/pages/api/admin/phishing/authorizations";
import campaigns from "@/pages/api/admin/phishing/campaigns/index";
import campaignItem from "@/pages/api/admin/phishing/campaigns/[id]";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;
type Handler = (req: NextApiRequest, res: NextApiResponse) => unknown;
const call = async (h: Handler, method: RequestMethod, opts: { body?: unknown; query?: Record<string, string> } = {}) => {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: opts.body as never, query: opts.query });
  await h(req, res);
  return res;
};
const actions = () => auditMock.mock.calls.map((c) => (c[1] as { action: string }).action);

const TPL_ID = "11111111-1111-4111-8111-111111111111";
const CAMP_ID = "33333333-3333-4333-8333-333333333333";
const AUTH_ID = "22222222-2222-4222-8222-222222222222";
const REC_ID = "44444444-4444-4444-8444-444444444444";
const s = STARTERS[0];
const FIELDS = { name: s.name, subject: s.subject, senderName: s.sender_name, senderLocalPart: s.sender_local_part, bodyHtml: s.body_html, lessonClues: s.lesson_clues, difficulty: s.difficulty, landing: "lesson" };
const checked = checkTemplate({ ...FIELDS }, { hostedImageBase: "https://www.example.co.uk/phishing-assets/", companyName: null, now: new Date() });
const TEMPLATE = {
  id: TPL_ID, owner: null, family_id: "f", version: 1, name: s.name, subject: s.subject, sender_name: s.sender_name, sender_local_part: s.sender_local_part,
  body_html: checked.bodyHtml, body_text: checked.bodyText, lesson_clues: checked.lessonClues, difficulty: s.difficulty, landing: "lesson", status: "draft",
  check_results: checked.results, created_by: "eng-1", approved_by: null, sole_approver: false, reviewed_by: null,
};
const day = 86_400_000;
const AUTH = {
  id: AUTH_ID, owner: "owner-1", authorised_by_name: "Pat", authorised_by_email: "pat@acme.example", domains: ["acme.example"], scope: "listed",
  window_start: new Date(Date.now() - day).toISOString(), window_end: new Date(Date.now() + 30 * day).toISOString(), signed_at: new Date(Date.now() - 2 * day).toISOString(), expires_at: new Date(Date.now() + 60 * day).toISOString(), revoked_at: null,
};
const CAMPAIGN = { id: CAMP_ID, owner: "owner-1", authorization_id: AUTH_ID, template_id: TPL_ID, status: "draft", window_start: AUTH.window_start, window_end: AUTH.window_end, summary: null, name: "Dec" };

const echo = (c: FakeCall): FakeResult => (c.op === "insert" || c.op === "update" ? { data: { id: "new-id", ...(Array.isArray(c.values) ? {} : (c.values as object)) } } : {});

beforeEach(() => {
  adminMock.mockReset();
  adminMock.mockResolvedValue("eng-2");
  auditMock.mockReset();
  sendMock.mockReset();
  sendMock.mockResolvedValue({ ok: true });
  lookupMock.mockReset();
  lookupMock.mockResolvedValue({ ok: true, customer: { id: "owner-1", email: "owner@acme.example" } });
  state.calls = [];
  state.respond = echo;
  vi.stubEnv("PHISHING_TOKEN_SECRET", "s".repeat(40));
  vi.stubEnv("PHISHING_ENABLED", "");
  vi.stubEnv("PHISHING_SIMULATION_DOMAINS", "");
});
afterEach(() => {
  vi.unstubAllEnvs();
});

describe("admin phishing routes are admin-only", () => {
  it.each([
    ["overview", overview, "GET"],
    ["templates", templates, "POST"],
    ["template", templateItem, "GET"],
    ["authorizations", authorizations, "POST"],
    ["campaigns", campaigns, "POST"],
    ["campaign", campaignItem, "GET"],
  ] as const)("%s", async (_n, h, m) => {
    adminMock.mockResolvedValueOnce(null);
    expect((await call(h as Handler, m, { query: { id: TPL_ID } }))._getStatusCode()).toBe(403);
    expect(state.calls).toEqual([]);
  });
});

describe("GET /api/admin/phishing", () => {
  it("shows the library and says live sending is off", async () => {
    state.respond = (c) => (c.table === "phishing_templates" ? { data: [TEMPLATE] } : {});
    const res = await call(overview, "GET");
    expect(res._getStatusCode()).toBe(200);
    expect(json(res)).toMatchObject({ config: { enabled: false, liveSending: false, linkSigning: true }, library: [{ id: TPL_ID }], customer: null, templates: [] });
    expect(json(res).starters.length).toBeGreaterThan(0);
  });

  it("loads a customer's templates, authorisations and campaigns", async () => {
    state.respond = (c) => ({ data: c.table === "phishing_authorizations" ? [AUTH] : c.table === "phishing_campaigns" ? [CAMPAIGN] : [] });
    const res = await call(overview, "GET", { query: { customer: "owner@acme.example" } });
    expect(json(res)).toMatchObject({ customer: { id: "owner-1" }, authorizations: [{ id: AUTH_ID }], campaigns: [{ id: CAMP_ID }] });
    lookupMock.mockResolvedValueOnce({ ok: false, status: 404, error: "No such customer" });
    expect((await call(overview, "GET", { query: { customer: "x@y.example" } }))._getStatusCode()).toBe(404);
  });

  it("explains a missing migration and refuses other methods", async () => {
    state.respond = () => ({ error: { code: "42P01", message: 'relation "phishing_templates" does not exist' } });
    expect((await call(overview, "GET"))._getStatusCode()).toBe(503);
    state.respond = () => ({ error: { message: "other" } });
    expect((await call(overview, "GET"))._getStatusCode()).toBe(500);
    expect((await call(overview, "POST"))._getStatusCode()).toBe(405);
  });
});

describe("/api/admin/phishing/templates", () => {
  it("creates a library template and audits it", async () => {
    const res = await call(templates, "POST", { body: FIELDS });
    expect(res._getStatusCode()).toBe(201);
    expect(state.calls.find((c) => c.op === "insert")?.values).toMatchObject({ owner: null, status: "draft" });
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "phishing_template.created", metadata: expect.objectContaining({ library: true }) }));
  });

  it("creates a customer's template, and refuses bad input", async () => {
    expect((await call(templates, "POST", { body: { ...FIELDS, customer: "owner@acme.example" } }))._getStatusCode()).toBe(201);
    expect(state.calls.find((c) => c.op === "insert")?.values).toMatchObject({ owner: "owner-1" });
    expect((await call(templates, "POST", { body: { ...FIELDS, senderLocalPart: "-x-" } }))._getStatusCode()).toBe(400);
    expect((await call(templates, "POST", { body: { name: "" } }))._getStatusCode()).toBe(400);
    lookupMock.mockResolvedValueOnce({ ok: false, status: 404, error: "none" });
    expect((await call(templates, "POST", { body: { ...FIELDS, customer: "nobody" } }))._getStatusCode()).toBe(404);
    expect((await call(templates, "GET"))._getStatusCode()).toBe(405);
  });
});

describe("/api/admin/phishing/templates/[id]", () => {
  const serve = (over: Record<string, unknown> = {}) => {
    state.respond = (c) => {
      if (c.table === "phishing_templates" && c.op === "select" && c.filters.some((f) => f[1] === "id")) return { data: { ...TEMPLATE, ...over } };
      if (c.table === "users" && c.columns === "email") return { data: { email: "eng2@example.com" } };
      if (c.table === "users" && c.options) return { count: 2 };
      if (c.table === "users") return { data: { company_name: null } };
      return echo(c);
    };
  };

  it("validates the id and finds the template", async () => {
    expect((await call(templateItem, "GET", { query: { id: "nope" } }))._getStatusCode()).toBe(400);
    state.respond = () => ({ data: null });
    expect((await call(templateItem, "GET", { query: { id: TPL_ID } }))._getStatusCode()).toBe(404);
    state.respond = () => ({ error: { message: "db" } });
    expect((await call(templateItem, "GET", { query: { id: TPL_ID } }))._getStatusCode()).toBe(500);
  });

  it("returns the template with a sample preview", async () => {
    serve();
    const res = await call(templateItem, "GET", { query: { id: TPL_ID } });
    expect(json(res).template.id).toBe(TPL_ID);
    expect(json(res).previewHtml).toContain("#lesson-link");
  });

  it("saves an edit and audits it", async () => {
    serve();
    const res = await call(templateItem, "PATCH", { query: { id: TPL_ID }, body: FIELDS });
    expect(res._getStatusCode()).toBe(200);
    expect(json(res).newVersion).toBe(false);
    expect(actions()).toEqual(["phishing_template.updated"]);
    expect((await call(templateItem, "PATCH", { query: { id: TPL_ID }, body: { ...FIELDS, senderLocalPart: "a b" } }))._getStatusCode()).toBe(400);
  });

  it("approves as a second engineer, retires, and audits both", async () => {
    serve();
    expect((await call(templateItem, "POST", { query: { id: TPL_ID }, body: { action: "approve" } }))._getStatusCode()).toBe(200);
    serve({ status: "approved" });
    expect((await call(templateItem, "POST", { query: { id: TPL_ID }, body: { action: "retire" } }))._getStatusCode()).toBe(200);
    expect(actions()).toEqual(["phishing_template.approved", "phishing_template.retired"]);
    serve({ status: "retired" });
    expect((await call(templateItem, "POST", { query: { id: TPL_ID }, body: { action: "retire" } }))._getStatusCode()).toBe(409);
    adminMock.mockResolvedValue("eng-1");
    serve();
    state.respond = ((prev) => (c: FakeCall) => (c.table === "users" && c.options ? { count: 2 } : prev(c)))(state.respond);
    expect((await call(templateItem, "POST", { query: { id: TPL_ID }, body: { action: "approve" } }))._getStatusCode()).toBe(409);
  });

  it("sends a test only to the signed-in engineer", async () => {
    serve();
    const res = await call(templateItem, "POST", { query: { id: TPL_ID }, body: { action: "test" } });
    expect(json(res)).toEqual({ sentTo: "eng2@example.com" });
    expect(sendMock).toHaveBeenCalledTimes(1);
    expect(sendMock.mock.calls[0][0]).toMatchObject({ to: "eng2@example.com" });
    expect(actions()).toEqual(["phishing_template.test_sent"]);
    vi.stubEnv("PHISHING_TOKEN_SECRET", "");
    expect((await call(templateItem, "POST", { query: { id: TPL_ID }, body: { action: "test" } }))._getStatusCode()).toBe(503);
    expect((await call(templateItem, "DELETE", { query: { id: TPL_ID } }))._getStatusCode()).toBe(405);
  });
});

describe("/api/admin/phishing/authorizations", () => {
  const body = { customer: "owner@acme.example", authorisedByName: "Pat", authorisedByEmail: "pat@acme.example", domains: ["acme.example"], scope: "listed", signedAt: AUTH.signed_at, windowStart: AUTH.window_start, windowEnd: AUTH.window_end, expiresAt: AUTH.expires_at };

  it("records a signed authorisation and audits it", async () => {
    const res = await call(authorizations, "POST", { body });
    expect(res._getStatusCode()).toBe(201);
    expect(actions()).toEqual(["phishing_authorization.recorded"]);
    expect((await call(authorizations, "POST", { body: { ...body, domains: ["hebridescyber.co.uk"] } }))._getStatusCode()).toBe(400);
    lookupMock.mockResolvedValueOnce({ ok: false, status: 404, error: "none" });
    expect((await call(authorizations, "POST", { body }))._getStatusCode()).toBe(404);
    expect((await call(authorizations, "GET"))._getStatusCode()).toBe(405);
  });

  it("revokes one with a reason", async () => {
    state.respond = (c) => (c.table === "phishing_authorizations" && c.op === "select" ? { data: AUTH } : echo(c));
    expect((await call(authorizations, "POST", { body: { action: "revoke", id: AUTH_ID, reason: "Contract ended" } }))._getStatusCode()).toBe(200);
    expect(actions()).toEqual(["phishing_authorization.revoked"]);
    expect((await call(authorizations, "POST", { body: { action: "revoke", id: AUTH_ID } }))._getStatusCode()).toBe(400);
    state.respond = () => ({ data: null });
    expect((await call(authorizations, "POST", { body: { action: "revoke", id: AUTH_ID, reason: "Contract ended" } }))._getStatusCode()).toBe(404);
    state.respond = () => ({ error: { message: "db" } });
    expect((await call(authorizations, "POST", { body: { action: "revoke", id: AUTH_ID, reason: "Contract ended" } }))._getStatusCode()).toBe(500);
  });
});

describe("/api/admin/phishing/campaigns", () => {
  const body = { customer: "owner@acme.example", authorizationId: AUTH_ID, templateId: TPL_ID, name: "December", windowStart: AUTH.window_start, windowEnd: new Date(Date.now() + 5 * day).toISOString(), recipients: "ann@acme.example,Ann\nbob@other.example" };

  it("builds a draft campaign and audits it", async () => {
    state.respond = (c) => {
      if (c.table === "phishing_authorizations") return { data: AUTH };
      if (c.table === "phishing_templates") return { data: { ...TEMPLATE, status: "approved" } };
      if (c.table === "phishing_campaigns" && c.op === "insert") return { data: { ...CAMPAIGN, id: CAMP_ID } };
      return {};
    };
    const res = await call(campaigns, "POST", { body });
    expect(res._getStatusCode()).toBe(201);
    expect(json(res)).toMatchObject({ recipients: 1, rejected: [{ text: "bob@other.example" }] });
    expect(actions()).toEqual(["phishing_campaign.created"]);
  });

  it("refuses an unapproved template and bad input", async () => {
    state.respond = (c) => (c.table === "phishing_authorizations" ? { data: AUTH } : c.table === "phishing_templates" ? { data: TEMPLATE } : {});
    expect((await call(campaigns, "POST", { body }))._getStatusCode()).toBe(409);
    expect((await call(campaigns, "POST", { body: { ...body, templateId: "x" } }))._getStatusCode()).toBe(400);
    lookupMock.mockResolvedValueOnce({ ok: false, status: 404, error: "none" });
    expect((await call(campaigns, "POST", { body }))._getStatusCode()).toBe(404);
    expect((await call(campaigns, "GET"))._getStatusCode()).toBe(405);
    expect(auditMock).not.toHaveBeenCalled();
  });
});

describe("/api/admin/phishing/campaigns/[id]", () => {
  const serve = (over: Record<string, unknown> = {}) => {
    state.respond = (c) => {
      if (c.table === "phishing_campaigns" && c.op === "select" && c.filters.some((f) => f[0] === "eq" && f[1] === "id")) return { data: { ...CAMPAIGN, ...over } };
      if (c.table === "phishing_recipients" && c.filters.some((f) => f[0] === "eq" && f[1] === "id")) return { data: { id: REC_ID, campaign_id: CAMP_ID, owner: "owner-1", email: "ann@acme.example" } };
      if (c.table === "phishing_recipients") return { data: [{ id: REC_ID, email: "ann@acme.example", first_name: "Ann", last_name: null, department: null, delivery_status: "sent", sent_at: null }] };
      if (c.table === "phishing_events" && c.op === "select") return { data: [] };
      if (c.table === "phishing_campaigns" && c.op === "select") return { data: [] };
      return echo(c);
    };
  };

  it("validates the id and finds the campaign", async () => {
    expect((await call(campaignItem, "GET", { query: { id: "x" } }))._getStatusCode()).toBe(400);
    state.respond = () => ({ data: null });
    expect((await call(campaignItem, "GET", { query: { id: CAMP_ID } }))._getStatusCode()).toBe(404);
    state.respond = () => ({ error: { message: "db" } });
    expect((await call(campaignItem, "GET", { query: { id: CAMP_ID } }))._getStatusCode()).toBe(500);
  });

  it("returns results with each person", async () => {
    serve();
    const res = await call(campaignItem, "GET", { query: { id: CAMP_ID } });
    expect(json(res).results.people).toEqual([expect.objectContaining({ id: REC_ID, name: "Ann" })]);
  });

  it("can't schedule while live sending is off, but can cancel", async () => {
    serve();
    const res = await call(campaignItem, "POST", { query: { id: CAMP_ID }, body: { action: "schedule" } });
    expect(res._getStatusCode()).toBe(409);
    expect(json(res).error).toMatch(/off/i);
    expect((await call(campaignItem, "POST", { query: { id: CAMP_ID }, body: { action: "cancel" } }))._getStatusCode()).toBe(200);
    expect(actions()).toEqual(["phishing_campaign.cancelled"]);
    expect((await call(campaignItem, "PUT", { query: { id: CAMP_ID } }))._getStatusCode()).toBe(405);
  });

  it("schedules when live sending is configured", async () => {
    vi.stubEnv("PHISHING_ENABLED", "true");
    vi.stubEnv("PHISHING_SIMULATION_DOMAINS", "practice-mail.example");
    serve();
    state.respond = ((prev) => (c: FakeCall) => (c.table === "phishing_authorizations" ? { data: AUTH } : prev(c)))(state.respond);
    expect((await call(campaignItem, "POST", { query: { id: CAMP_ID }, body: { action: "schedule" } }))._getStatusCode()).toBe(200);
    expect(actions()).toEqual(["phishing_campaign.scheduled"]);
  });

  it("records a report on someone's behalf, only for this campaign's people", async () => {
    serve();
    const res = await call(campaignItem, "POST", { query: { id: CAMP_ID }, body: { action: "mark_reported", recipientId: REC_ID } });
    expect(json(res)).toEqual({ status: "recorded", thanked: false });
    expect(actions()).toEqual(["phishing_event.reported"]);
    expect(sendMock).not.toHaveBeenCalled();
    serve({ id: CAMP_ID });
    state.respond = ((prev) => (c: FakeCall) => (c.table === "phishing_recipients" && c.filters.some((f) => f[1] === "id") ? { data: { id: REC_ID, campaign_id: "other" } } : prev(c)))(state.respond);
    expect((await call(campaignItem, "POST", { query: { id: CAMP_ID }, body: { action: "mark_reported", recipientId: REC_ID } }))._getStatusCode()).toBe(404);
  });
});
