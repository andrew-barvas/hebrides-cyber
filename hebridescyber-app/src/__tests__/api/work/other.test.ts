import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";

const m = vi.hoisted(() => ({ auth: vi.fn(), rate: vi.fn(), find: vi.fn(), save: vi.fn(), people: vi.fn(), audit: vi.fn(), email: vi.fn(), notice: vi.fn(), integration: vi.fn(), create: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.auth, supabaseAdmin: {} }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.rate }));
vi.mock("@/lib/otherWork", async (o) => ({ ...(await o<typeof import("@/lib/otherWork")>()), findOtherWork: m.find, saveOtherWork: m.save }));
vi.mock("@/lib/findingAssignments", () => ({ loadAssignees: m.people }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: m.audit }));
vi.mock("@/lib/email", async (o) => ({ ...(await o<typeof import("@/lib/email")>()), sendEmail: m.email }));
const { keepMock } = vi.hoisted(() => ({ keepMock: vi.fn() }));
vi.mock("@/lib/emailWaiting", () => ({
  sendEmailOrKeep: (_db: unknown, to: { email: string }, mail: object) => (keepMock(to), m.email({ to: to.email, ...mail })),
}));
vi.mock("@/lib/notices", () => ({ recordNotice: m.notice }));
vi.mock("@/lib/ticketLinks", () => ({ findTicketIntegration: m.integration, buildProviderClient: () => ({ provider: "jira", createIssue: m.create }) }));

import other from "@/pages/api/work/other";
import otherTicket from "@/pages/api/work/other-ticket";

const ME = "44444444-4444-4444-8444-444444444444";
const SAM = "22222222-2222-4222-8222-222222222222";
const item = { kind: "software", subject: '["l1","npm","left-pad","1.0.0"]', severity: "high", title: "left-pad <1.0.0> has known flaws", host: "Web shop", advice: "Update to 1.0.1.", href: "/dashboard/threats/software", work: null };
const at = { kind: item.kind, subject: item.subject };

async function call(handler: NextApiHandler, method: RequestMethod, body?: unknown) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as never });
  await handler(req, res);
  return { status: res._getStatusCode(), body: (res._getData() ? res._getJSONData() : null) as Record<string, unknown> };
}

beforeEach(() => {
  for (const f of Object.values(m)) f.mockReset();
  keepMock.mockReset();
  m.auth.mockResolvedValue({ ownerId: ME, via: "session" });
  m.rate.mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  m.people.mockResolvedValue({ ok: true, assignees: [{ id: ME, email: "me@example.test" }, { id: SAM, email: "sam@example.test" }] });
  m.find.mockResolvedValue(item);
  m.save.mockResolvedValue({ ok: true });
  m.email.mockResolvedValue({ ok: true });
  m.integration.mockResolvedValue({ provider: "jira" });
  m.create.mockResolvedValue({ ok: true, issueKey: "SEC-9", url: "https://j.test/SEC-9" });
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("PATCH /api/work/other", () => {
  it("needs a signed-in session, and changes nothing that isn't on the caller's list", async () => {
    m.auth.mockResolvedValue(null);
    expect((await call(other, "PATCH", { ...at, status: "fixed" })).status).toBe(401);
    m.auth.mockResolvedValue({ ownerId: ME, via: "session" });
    m.find.mockResolvedValue(null);
    expect((await call(other, "PATCH", { ...at, status: "fixed" })).status).toBe(404);
    expect(m.find).toHaveBeenCalledWith({}, ME, item.kind, item.subject);
    expect(m.save).not.toHaveBeenCalled();
  });

  it("saves it, tells the person once, and records it", async () => {
    expect((await call(other, "PATCH", { ...at, assignee: SAM, dueOn: "2027-02-01" })).status).toBe(200);
    expect(m.save).toHaveBeenCalledWith({}, { owner: ME, ...at, by: ME, change: { assignee: SAM, due_on: "2027-02-01" } });
    expect(m.email.mock.calls[0][0]).toMatchObject({ to: "sam@example.test", html: expect.stringContaining("left-pad &lt;1.0.0&gt;") });
    expect(keepMock).toHaveBeenCalledExactlyOnceWith({ owner: ME, person: SAM, email: "sam@example.test" });
    expect(m.notice).toHaveBeenCalledWith({}, expect.objectContaining({ people: [SAM], kind: "assigned" }));
    expect(m.audit).toHaveBeenCalledWith({}, expect.objectContaining({ action: "work_item.updated", ownerId: ME }));
    m.find.mockResolvedValue({ ...item, work: { assignee: SAM } });
    await call(other, "PATCH", { ...at, assignee: SAM });
    expect(m.email).toHaveBeenCalledTimes(1);
  });

  it("gives work only to people on the account", async () => {
    expect((await call(other, "PATCH", { ...at, assignee: "33333333-3333-4333-8333-333333333333" })).status).toBe(400);
    expect(m.save).not.toHaveBeenCalled();
  });

  it("won't set where a lookalike stands: its own page does that", async () => {
    expect((await call(other, "PATCH", { kind: "lookalike", subject: "exmple.test", status: "fixed" })).status).toBe(400);
    expect((await call(other, "PATCH", at)).status).toBe(400);
    expect(m.save).not.toHaveBeenCalled();
  });
});

describe("POST /api/work/other-ticket", () => {
  it("opens one ticket and keeps its link", async () => {
    const made = await call(otherTicket, "POST", at);
    expect(made).toMatchObject({ status: 201, body: { created: true, issueKey: "SEC-9" } });
    expect(m.create.mock.calls[0][0]).toMatchObject({ title: `[HIGH] ${item.title}`, body: expect.stringContaining("Update to 1.0.1.") });
    expect(m.save).toHaveBeenCalledWith({}, expect.objectContaining({ change: { issue_key: "SEC-9", issue_url: "https://j.test/SEC-9" } }));
  });

  it("says to look first when the tracker never answered: it may have made the ticket", async () => {
    m.create.mockResolvedValueOnce({ ok: false, error: "timed out", maybeMade: true });
    expect(await call(otherTicket, "POST", at)).toMatchObject({ status: 502, body: { error: expect.stringMatching(/may have made the ticket.*timed out/) } });
    m.create.mockResolvedValueOnce({ ok: false, error: "no such project" });
    expect(await call(otherTicket, "POST", at)).toMatchObject({ status: 502, body: { error: "no such project" } });
    expect(m.save).not.toHaveBeenCalled();
  });

  it("answers with the one it has, and says when no tracker is connected", async () => {
    m.find.mockResolvedValue({ ...item, work: { issue_key: "SEC-1", issue_url: "https://j.test/SEC-1" } });
    expect((await call(otherTicket, "POST", at)).body).toMatchObject({ created: false, issueKey: "SEC-1" });
    m.find.mockResolvedValue(item);
    m.integration.mockResolvedValue(null);
    expect((await call(otherTicket, "POST", at)).status).toBe(409);
    expect(m.create).not.toHaveBeenCalled();
  });
});
