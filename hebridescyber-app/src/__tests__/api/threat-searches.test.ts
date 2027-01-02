// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const h = vi.hoisted(() => ({ auth: vi.fn(), open: vi.fn(), load: vi.fn(), db: { current: null as unknown } }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: new Proxy({}, { get: (_t, k) => (h.db.current as Record<PropertyKey, unknown>)[k] }) }));
vi.mock("@/lib/threatWatch/publicItems", async (original) => ({ ...(await original<object>()), loadPublicItems: h.load }));

import one from "@/pages/api/threat-searches/[id]";
import all from "@/pages/api/threat-searches/index";

const ID = "e1000000-0000-4000-8000-000000000001";
let db: MemoryDb;
beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h.load.mockReset().mockResolvedValue({ ok: true, value: [] });
  h.db.current = (db = memoryDb({ threat_searches: [{ id: ID, owner: "ann", query: "?q=exchange", seen: ["CVE-2026-1"], emailed_at: null, send_to: "email", created_at: "2026-12-01T00:00:00Z" }], audit_logs: [], webhooks: [], users: [], subscriptions: [{ owner: "ann", plan: "pro", status: "active", slack_webhook_url: "https://hooks.slack.com/services/T/B/x", ms_teams_webhook_url: null }] })).client;
});
async function call(handler: typeof all, method: RequestMethod, who: string | null, input: { body?: object; query?: Record<string, string> } = {}, via = "session") {
  h.auth.mockResolvedValue(who ? { ownerId: who, via } : null);
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: input.body as Record<string, unknown>, query: input.query ?? {} });
  await handler(req, res);
  return { status: res._getStatusCode(), json: JSON.parse(res._getData() || "{}") };
}

describe("saved threat searches", () => {
  it("lists only your own, without what each has already sent", async () => {
    expect((await call(all, "GET", "ann")).json).toEqual({ searches: [{ id: ID, query: "?q=exchange", send_to: "email" }], channels: { pro: true, slack: true, teams: false, webhooks: false } });
    expect((await call(all, "GET", "bob")).json).toEqual({ searches: [], channels: { pro: false, slack: false, teams: false, webhooks: false } });
  });
  it("saves one, and says why when it can't", async () => {
    expect(await call(all, "POST", "ann", { body: { query: "?status=exploited&days=7" } })).toMatchObject({ status: 201, json: { search: { query: "?status=exploited" } } });
    expect((await call(all, "POST", "ann", { body: { query: "?days=7" } })).status).toBe(400);
    expect((await call(all, "POST", "ann", { body: { query: "?q=exchange" } })).status).toBe(409);
    h.load.mockResolvedValue({ ok: true, value: null });
    expect((await call(all, "POST", "ann", { body: { query: "?q=new" } })).status).toBe(503);
    h.load.mockResolvedValue({ ok: false, error: "secret" });
    const failed = await call(all, "POST", "ann", { body: { query: "?q=new" } });
    expect(failed.status).toBe(500);
    expect(JSON.stringify(failed.json)).not.toContain("secret");
  });
  it("deletes your own and no one else's", async () => {
    expect((await call(one, "DELETE", "bob", { query: { id: ID } })).status).toBe(404);
    expect(db.rows("threat_searches")).toHaveLength(1);
    expect((await call(one, "DELETE", "ann", { query: { id: ID } })).status).toBe(200);
    expect(db.rows("threat_searches")).toEqual([]);
  });
  it("changes where yours is sent, and says why when it can't", async () => {
    const patch = (who: string, send_to: string) => call(one, "PATCH", who, { query: { id: ID }, body: { send_to } });
    expect(await patch("ann", "slack")).toMatchObject({ status: 200, json: { search: { id: ID, send_to: "slack" } } });
    expect(db.rows("threat_searches")[0].send_to).toBe("slack");
    expect(db.rows("audit_logs")[0]).toMatchObject({ action: "threat_search.sent_to" });
    expect(await patch("ann", "teams")).toMatchObject({ status: 409, json: { error: expect.stringContaining("Connect Teams") } });
    expect((await patch("ann", "sms")).status).toBe(400);
    expect((await patch("bob", "email")).status).toBe(404);
    db.tables.subscriptions[0].plan = "basic";
    expect(await patch("ann", "slack")).toMatchObject({ status: 403, json: { code: "plan_required" } });
  });
  it("needs a signed-in person, not an API key", async () => {
    for (const [handler, method] of [[all, "GET"], [all, "POST"], [one, "DELETE"], [one, "PATCH"]] as const) {
      expect((await call(handler, method, null, { query: { id: ID } })).status).toBe(401);
      expect((await call(handler, method, "ann", { query: { id: ID } }, "api_key")).status).toBe(403);
    }
  });
});
