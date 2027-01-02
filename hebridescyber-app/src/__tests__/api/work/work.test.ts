import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";

const m = vi.hoisted(() => ({ auth: vi.fn(), rate: vi.fn(), list: vi.fn(), found: vi.fn(), save: vi.fn(), people: vi.fn(), audit: vi.fn(), email: vi.fn(), integration: vi.fn(), client: vi.fn(), make: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.auth, supabaseAdmin: {} }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.rate }));
vi.mock("@/lib/workList", async (o) => ({ ...(await o<typeof import("@/lib/workList")>()), loadWorkList: m.list, loadTestFindings: m.found, saveTestWork: m.save }));
vi.mock("@/lib/findingAssignments", () => ({ loadAssignees: m.people }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: m.audit }));
vi.mock("@/lib/email", async (o) => ({ ...(await o<typeof import("@/lib/email")>()), sendEmail: m.email }));
vi.mock("@/lib/ticketLinks", () => ({ findTicketIntegration: m.integration, buildProviderClient: m.client }));

vi.mock("@/lib/engagementTickets", () => ({ makeTestTicket: m.make }));

import list from "@/pages/api/work";
import finding from "@/pages/api/work/test-finding";
import ticket from "@/pages/api/work/ticket";

const ID = "11111111-1111-4111-8111-111111111111";
const SAM = "22222222-2222-4222-8222-222222222222";
const ME = "44444444-4444-4444-8444-444444444444";
const row = { id: ID, engagementId: "g1", reference: "HC-1", host: "app.example", check_id: "manual:1", severity: "high", title: "Broken <access> control", remediation: "Check the owner", business_impact: "Others' orders", retest: "not_retested", retestedAt: null, work: null };

type Answer = { items: Array<{ key: string }>; error: string };

async function call(handler: NextApiHandler, method: RequestMethod, body?: unknown, query: Record<string, string> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body: body as never });
  await handler(req, res);
  // Typed here: CI's type check sees _getJSONData() as `unknown`.
  const answer = (res._getData() ? res._getJSONData() : null) as Answer;
  return { status: res._getStatusCode(), body: answer, res };
}

beforeEach(() => {
  for (const f of Object.values(m)) f.mockReset();
  m.auth.mockResolvedValue({ ownerId: ME, via: "session" });
  m.rate.mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  m.people.mockResolvedValue({ ok: true, assignees: [{ id: ME, email: "me@example.test", role: "owner" }, { id: SAM, email: "sam@example.test", role: "developer" }] });
  m.found.mockResolvedValue([row]);
  m.save.mockResolvedValue({ ok: true });
  m.email.mockResolvedValue({ ok: true });
  m.integration.mockResolvedValue({ provider: "jira" });
  m.make.mockResolvedValue({ outcome: "made", issueKey: "SEC-9", issueUrl: "https://j.test/SEC-9" });
  m.client.mockReturnValue({ provider: "jira" });
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("all three routes", () => {
  it.each([["the list", list, "GET"], ["a finding", finding, "PATCH"], ["a ticket", ticket, "POST"]] as const)("%s needs its method, a session and room under the limit", async (_n, handler, method) => {
    expect((await call(handler, "DELETE")).status).toBe(405);
    m.rate.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 });
    expect((await call(handler, method, { id: ID, status: "open" })).status).toBe(429);
    m.auth.mockResolvedValue({ ownerId: ME, via: "api_key" });
    expect((await call(handler, method, { id: ID })).status).toBe(403);
    m.auth.mockResolvedValue(null);
    expect((await call(handler, method, { id: ID })).status).toBe(401);
    expect(m.save).not.toHaveBeenCalled();
    expect(m.make).not.toHaveBeenCalled();
  });
});

describe("GET /api/work", () => {
  const item = (n: number, over = {}) => ({ key: `k${n}`, product: "scan", state: "open", assignee: null, ...over });
  it("answers for the caller's own account, one page at a time, with counts of everything", async () => {
    m.list.mockResolvedValue({ items: [...Array.from({ length: 60 }, (_, n) => item(n)), item(99, { product: "test", state: "fixed_unchecked" })], people: [], complete: false, couldNotCheck: ["threat"] });
    const first = await call(list, "GET", undefined, { account: "someone-else" });
    expect(m.list).toHaveBeenCalledWith({}, ME);
    expect(first.body).toMatchObject({ me: ME, matching: 60, page: 1, pages: 2, complete: false, couldNotCheck: ["threat"], counts: { total: 61, todo: 60, waiting: 1 } });
    expect(first.body.items).toHaveLength(50);
    expect((await call(list, "GET", undefined, { page: "2" })).body.items).toHaveLength(10);
    expect((await call(list, "GET", undefined, { view: "waiting", product: "test" })).body.items.map((i) => i.key)).toEqual(["k99"]);
    expect((await call(list, "GET", undefined, { view: "nonsense" })).status).toBe(400);
    expect(first.res.getHeader("Cache-Control")).toBe("private, no-store");
  });
});

describe("PATCH /api/work/test-finding", () => {
  it("saves who, when and how far, tells the person, and records it", async () => {
    const saved = await call(finding, "PATCH", { id: ID, assignee: SAM, dueOn: "2027-01-05", status: "in_progress" });
    expect(saved.status).toBe(200);
    expect(m.save).toHaveBeenCalledWith({}, { owner: ME, engagementId: "g1", host: "app.example", checkId: "manual:1", by: ME, change: { assignee: SAM, due_on: "2027-01-05", status: "in_progress" } });
    expect(m.audit).toHaveBeenCalledWith({}, expect.objectContaining({ action: "engagement_finding.updated", resourceId: "g1" }));
    const mail = m.email.mock.calls[0][0];
    expect(mail.to).toBe("sam@example.test");
    expect(mail.html).toContain("Broken &lt;access&gt; control");
    expect(mail.html).not.toContain("Others' orders");
  });

  it("doesn't email you about yourself, or when only the date changes", async () => {
    await call(finding, "PATCH", { id: ID, assignee: ME });
    await call(finding, "PATCH", { id: ID, dueOn: null });
    expect(m.save.mock.calls.at(-1)![1].change).toEqual({ due_on: null });
    expect(m.email).not.toHaveBeenCalled();
  });

  it("lets the person fixing it see how, and only them", async () => {
    const shared = (who: string | null, to: string | null) => m.found.mockResolvedValue([{ ...row, work: { assignee: who, details_shared_with: to } }]);
    const change = () => m.save.mock.calls.at(-1)![1].change;

    // Nobody to show it to: not given out, or given to the owner.
    expect((await call(finding, "PATCH", { id: ID, share: true })).status).toBe(400);
    expect((await call(finding, "PATCH", { id: ID, assignee: ME, share: true })).status).toBe(400);
    expect(m.save).not.toHaveBeenCalled();

    shared(SAM, null);
    expect((await call(finding, "PATCH", { id: ID, share: true })).status).toBe(200);
    expect(change()).toEqual({ details_shared_with: SAM });
    expect(m.email).toHaveBeenCalledTimes(1);
    expect(m.email.mock.calls[0][0].html).toContain("/dashboard/work");
    expect(m.email.mock.calls[0][0].html).not.toContain("Check the owner");

    // Told once. A new date, or ticking it again, says nothing more and changes nobody.
    shared(SAM, SAM);
    await call(finding, "PATCH", { id: ID, share: true });
    await call(finding, "PATCH", { id: ID, dueOn: "2027-01-05" });
    expect(change()).toEqual({ due_on: "2027-01-05" });
    await call(finding, "PATCH", { id: ID, share: false });
    expect(change()).toEqual({ details_shared_with: null });
    expect(m.email).toHaveBeenCalledTimes(1);

    // Given to somebody else, or taken back: it ends.
    for (const assignee of [ME, null]) {
      await call(finding, "PATCH", { id: ID, assignee });
      expect(change()).toEqual({ assignee, details_shared_with: null });
    }
  });

  it("won't show it to somebody who has left the team", async () => {
    m.found.mockResolvedValue([{ ...row, work: { assignee: "33333333-3333-4333-8333-333333333333", details_shared_with: null } }]);
    expect((await call(finding, "PATCH", { id: ID, share: true })).status).toBe(400);
    expect(m.save).not.toHaveBeenCalled();
  });

  it("refuses someone else's finding, a stranger, a bad date and an empty change, and never takes 'confirmed fixed'", async () => {
    m.found.mockResolvedValueOnce([]);
    expect((await call(finding, "PATCH", { id: ID, status: "open" })).status).toBe(404);
    expect((await call(finding, "PATCH", { id: ID, assignee: "33333333-3333-4333-8333-333333333333" })).status).toBe(400);
    for (const body of [{ id: ID }, { id: ID, dueOn: "2027-02-31" }, { id: ID, dueOn: "soon" }, { id: ID, status: "confirmed_fixed" }, { id: ID, status: "open", retest_status: "fixed" }]) {
      expect((await call(finding, "PATCH", body)).status).toBe(400);
    }
    expect(m.save).not.toHaveBeenCalled();
  });

  it("won't reopen a fix we have confirmed", async () => {
    m.found.mockResolvedValue([{ ...row, retest: "fixed" }]);
    expect((await call(finding, "PATCH", { id: ID, status: "open" })).status).toBe(409);
    // Unless a scan has seen it again since.
    m.found.mockResolvedValue([{ ...row, retest: "fixed", returned: { at: "2026-12-20T00:00:00Z", seenAt: "2026-12-21T00:00:00Z" } }]);
    expect((await call(finding, "PATCH", { id: ID, status: "in_progress" })).status).toBe(200);
    expect((await call(ticket, "POST", { id: ID })).status).toBe(201);
  });

  it("says when it isn't switched on yet, and keeps database wording out of a failure", async () => {
    m.save.mockResolvedValueOnce({ ok: false, error: { code: "42P01", message: 'relation "x" does not exist' } });
    expect((await call(finding, "PATCH", { id: ID, status: "open" })).status).toBe(503);
    m.found.mockRejectedValue(new Error("relation secret_table"));
    const failed = await call(finding, "PATCH", { id: ID, status: "open" });
    expect(failed.status).toBe(500);
    expect(JSON.stringify(failed.body)).not.toContain("secret_table");
  });
});

describe("POST /api/work/ticket", () => {
  // What the ticket says, and that there is only ever one, is tested in engagementTickets.test.ts.
  it("opens one ticket as the person who asked, and gives the same one back next time", async () => {
    expect(await call(ticket, "POST", { id: ID })).toMatchObject({ status: 201, body: { created: true, issueUrl: "https://j.test/SEC-9" } });
    expect(m.make).toHaveBeenCalledWith({}, { provider: "jira" }, ME, row, { by: ME });
    m.found.mockResolvedValue([{ ...row, work: { issue_key: "SEC-9", issue_url: "https://j.test/SEC-9" } }]);
    expect(await call(ticket, "POST", { id: ID })).toMatchObject({ status: 200, body: { created: false, issueKey: "SEC-9" } });
    expect(m.make).toHaveBeenCalledTimes(1);
    m.found.mockResolvedValue([row]);
    m.make.mockResolvedValueOnce({ outcome: "has", issueKey: "SEC-9", issueUrl: "https://j.test/SEC-9" });
    expect(await call(ticket, "POST", { id: ID })).toMatchObject({ status: 200, body: { created: false } });
    m.make.mockResolvedValueOnce({ outcome: "busy" });
    expect((await call(ticket, "POST", { id: ID })).status).toBe(409);
  });

  it("says what is missing or refused, and gives the link even if we couldn't save it", async () => {
    m.found.mockResolvedValueOnce([]);
    expect((await call(ticket, "POST", { id: ID })).status).toBe(404);
    m.found.mockResolvedValueOnce([{ ...row, retest: "fixed" }]);
    expect((await call(ticket, "POST", { id: ID })).status).toBe(409);
    m.integration.mockResolvedValueOnce(null);
    expect((await call(ticket, "POST", { id: ID })).status).toBe(409);
    m.make.mockResolvedValueOnce({ outcome: "failed", error: "Jira said no" });
    expect(await call(ticket, "POST", { id: ID })).toMatchObject({ status: 502, body: { error: "Jira said no" } });
    m.make.mockResolvedValueOnce({ outcome: "unsure", error: "timed out" });
    expect((await call(ticket, "POST", { id: ID })).body.error).toContain("Look there before you try again");
    m.make.mockResolvedValueOnce({ outcome: "error", error: { message: "relation x" } });
    expect((await call(ticket, "POST", { id: ID })).body.error).toBe("Could not create the ticket.");
    m.make.mockResolvedValueOnce({ outcome: "error", error: { message: "down" }, issueUrl: "https://j.test/SEC-9" });
    const unsaved = await call(ticket, "POST", { id: ID });
    expect(unsaved.status).toBe(500);
    expect(unsaved.body.error).toContain("https://j.test/SEC-9");
  });
});
