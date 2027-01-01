// /api/threats/alert-routes (docs/THREAT-WATCH.md §8.2, §8.4): the account's
// alert routing, over an in-memory database.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";
import { DEFAULT_ROUTING } from "@/lib/threatWatch/alertRouting";

const { holder, authMock } = vi.hoisted(() => ({ holder: { db: null as MemoryDb | null }, authMock: vi.fn() }));

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: new Proxy({}, { get: (_t, prop) => (holder.db!.client as unknown as Record<string | symbol, unknown>)[prop] }),
}));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));

import handler from "@/pages/api/threats/alert-routes";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;

const OWNER = "11111111-1111-4111-8111-111111111111";
const MEMBER = "33333333-3333-4333-8333-333333333333";
const STRANGER = "44444444-4444-4444-8444-444444444444";

function seed(plan: string) {
  holder.db = memoryDb({
    subscriptions: [{ owner: OWNER, plan, status: "active" }],
    users: [{ id: OWNER, email: "o@example.test", is_admin: false }, { id: MEMBER, email: "sam@example.test", is_admin: false }],
    teams: [{ id: "team-1", owner_id: OWNER }],
    team_members: [{ team_id: "team-1", user_id: MEMBER, role: "admin" }],
    threat_alert_routes: [],
    audit_logs: [],
  });
}

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  seed("pro");
  authMock.mockResolvedValue({ ownerId: OWNER, via: "session" });
});
afterEach(() => {
  vi.unstubAllEnvs();
});

async function call(method: RequestMethod, body?: unknown) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as Record<string, unknown> });
  await handler(req, res);
  return res;
}

describe("/api/threats/alert-routes", () => {
  it("returns the defaults, the team and the plan's channels when nothing is saved", async () => {
    const res = await call("GET");
    expect(res._getStatusCode()).toBe(200);
    expect(json(res)).toEqual({
      routing: DEFAULT_ROUTING,
      defaults: DEFAULT_ROUTING,
      extra_recipients: [],
      escalate_first_hours: 24,
      escalate_second_hours: 168,
      change_alerts: true,
      email_responsible: false,
      team: [{ user_id: MEMBER, email: "sam@example.test", role: "admin" }],
      plan: { email: true, chat: true, webhooks: true, siem: false, escalation: true },
    });
  });

  it("saves overrides, recipients and timings, and audits the change", async () => {
    const res = await call("PUT", { channels: { possibly: { slack: false } }, extra_recipients: [MEMBER, MEMBER], escalate_first_hours: 12, escalate_second_hours: 48 });
    expect(res._getStatusCode()).toBe(200);
    const body = json(res);
    expect(body.routing.possibly.slack).toBe(false);
    expect(body.routing.urgent).toEqual(DEFAULT_ROUTING.urgent);
    expect(body).toMatchObject({ extra_recipients: [MEMBER], escalate_first_hours: 12, escalate_second_hours: 48 });
    expect(holder.db!.rows("audit_logs")).toEqual([expect.objectContaining({ action: "threat_alert_route.updated", owner: OWNER })]);

    // A later change keeps what it doesn't mention.
    await call("PUT", { change_alerts: false, email_responsible: true });
    const again = await call("PUT", { escalate_second_hours: 72 });
    expect(json(again)).toMatchObject({ extra_recipients: [MEMBER], escalate_first_hours: 12, escalate_second_hours: 72, change_alerts: false, email_responsible: true });
    expect(json(again).routing.possibly.slack).toBe(false);
  });

  it("refuses recipients outside the team, and a second escalation before the first", async () => {
    const stranger = await call("PUT", { extra_recipients: [STRANGER] });
    expect([stranger._getStatusCode(), json(stranger).code]).toEqual([400, "invalid_recipient"]);
    const order = await call("PUT", { escalate_first_hours: 48, escalate_second_hours: 24 });
    expect(order._getStatusCode()).toBe(400);
    const bad = await call("PUT", { channels: { urgent: { pager: true } } });
    expect(bad._getStatusCode()).toBe(400);
    expect(holder.db!.rows("threat_alert_routes")).toEqual([]);
  });

  it("shows Basic its email-only channels", async () => {
    seed("basic");
    const res = await call("GET");
    expect(json(res).plan).toEqual({ email: true, chat: false, webhooks: false, siem: false, escalation: false });
  });

  it("is closed to accounts without a plan, API keys, strangers and other methods, and hidden while off", async () => {
    seed("none");
    holder.db = memoryDb({ subscriptions: [], users: [{ id: OWNER, is_admin: false }] });
    expect(json((await call("GET"))).code).toBe("plan_required");

    authMock.mockResolvedValue({ ownerId: OWNER, via: "key" });
    expect((await call("GET"))._getStatusCode()).toBe(403);
    authMock.mockResolvedValue(null);
    expect((await call("GET"))._getStatusCode()).toBe(401);
    expect((await call("DELETE"))._getStatusCode()).toBe(405);

    vi.stubEnv("THREAT_WATCH_ENABLED", "false");
    expect((await call("GET"))._getStatusCode()).toBe(404);
  });

  it("answers 503 before the migration, and a fixed 500 on other read errors", async () => {
    holder.db!.fail({ table: "threat_alert_routes", op: "select", message: 'relation "public.threat_alert_routes" does not exist', code: "42P01" });
    expect((await call("GET"))._getStatusCode()).toBe(503);
    seed("pro");
    holder.db!.fail({ table: "threat_alert_routes", op: "select", message: "boom" });
    const res = await call("PUT", { escalate_first_hours: 2 });
    expect(res._getStatusCode()).toBe(500);
    expect(JSON.stringify(json(res))).not.toContain("boom");
  });
});
