import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { auth, limit, insert, send, rows } = vi.hoisted(() => ({
  auth: vi.fn(), limit: vi.fn(), insert: vi.fn(), send: vi.fn(),
  rows: {} as Record<string, { data: unknown; error: unknown }>,
}));

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: auth,
  supabaseAdmin: { from: (table: string) => ({ insert, select: () => ({ eq: () => ({ maybeSingle: async () => rows[table] }) }) }) },
}));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: limit }));
vi.mock("@/lib/email", async (original) => ({ ...(await original<object>()), sendEmail: send }));

import handler from "@/pages/api/account/support";
import { supportReference } from "@/lib/support";

const message = "My scan <stopped> half way.\nWhat now?";
async function call(body: Record<string, unknown> = { message }, method: RequestMethod = "POST") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body });
  await handler(req, res);
  return res;
}

describe("POST /api/account/support", () => {
  beforeEach(() => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    rows.users = { data: { email: "sam@example.com", company_name: "Acme Ltd" }, error: null };
    rows.subscriptions = { data: { plan: "pro", status: "active" }, error: null };
    auth.mockReset().mockResolvedValue({ ownerId: "u1", via: "session" });
    limit.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
    insert.mockReset().mockResolvedValue({ error: null });
    send.mockReset().mockResolvedValue({ ok: true });
  });

  it("saves the message under the account's own address, whatever the request says, and gives its reference", async () => {
    const res = await call({ message, url: "https://example.com/a", email: "someone@else.test" });
    expect(res._getStatusCode()).toBe(200);
    const saved = insert.mock.calls[0][0];
    expect(saved).toMatchObject({ email: "sam@example.com", company: "Acme Ltd", url: "https://example.com/a" });
    expect(saved.message).toContain(message);
    const { reference } = res._getJSONData() as { reference: string };
    expect(reference).toBe(supportReference(saved.id));
    const mail = send.mock.calls[0][0];
    expect(mail.subject).toBe(`Support request ${reference}`);
    expect(mail.html).toContain("Pro (active)");
    expect(mail.html).toContain("&lt;stopped&gt; half way.<br>");
  });

  it("marks Agency and above as priority only while the plan is active, and says when the plan couldn't be read", async () => {
    rows.subscriptions = { data: { plan: "agency", status: "active" }, error: null };
    await call();
    rows.subscriptions = { data: { plan: "agency", status: "cancelled" }, error: null };
    await call();
    rows.subscriptions = { data: null, error: { message: "down" } };
    await call();
    expect(send.mock.calls.map((c) => c[0].subject.split(" request ")[0])).toEqual(["Priority support", "Support", "Support"]);
    expect(send.mock.calls[2][0].html).toContain("couldn't be read");
  });

  it.each([
    ["signed out", 401, () => auth.mockResolvedValue(null)],
    ["an API key", 403, () => auth.mockResolvedValue({ ownerId: "u1", via: "key" })],
    ["too many", 429, () => limit.mockResolvedValue({ allowed: false, retryAfterSeconds: 60 })],
    ["no profile", 404, () => { rows.users = { data: null, error: null }; }],
    ["a failed profile read", 500, () => { rows.users = { data: null, error: { message: "secret table" } }; }],
  ])("refuses %s with %i and saves nothing", async (_name, status, arrange) => {
    arrange();
    const res = await call();
    expect(res._getStatusCode()).toBe(status);
    expect(res._getData()).not.toContain("secret table");
    expect(insert).not.toHaveBeenCalled();
    expect(send).not.toHaveBeenCalled();
  });

  it.each([{ message: "short" }, { message: "x".repeat(5001) }, { message, url: "not a url" }])("refuses a bad message", async (body) => {
    expect((await call(body))._getStatusCode()).toBe(400);
    expect(insert).not.toHaveBeenCalled();
  });

  it("only takes POST", async () => expect((await call({}, "GET"))._getStatusCode()).toBe(405));

  it("gives no reference for a message that wasn't saved, and one for a saved message we weren't emailed about", async () => {
    insert.mockResolvedValueOnce({ error: { message: "secret table" } });
    const failed = await call();
    expect(failed._getStatusCode()).toBe(500);
    expect(failed._getData()).not.toMatch(/HC-|secret table/);
    expect(send).not.toHaveBeenCalled();
    send.mockResolvedValue({ ok: false, error: "down" });
    expect(((await call())._getJSONData() as { reference: string }).reference).toMatch(/^HC-[0-9A-F]{8}$/);
  });
});
