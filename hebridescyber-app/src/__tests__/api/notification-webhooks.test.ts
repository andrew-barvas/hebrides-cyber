import { describe, it, expect, vi, beforeEach } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { authenticateApiRequestMock, clearMock } = vi.hoisted(() => ({
  clearMock: vi.fn(),
  authenticateApiRequestMock: vi.fn(),
}));

type QueueMap = Record<string, unknown[]>;
let queues: QueueMap = {};

function makeBuilder(table: string) {
  const next = () => Promise.resolve(queues[table]?.shift() ?? { data: null, error: null });
  const builder: Record<string, unknown> = {
    select: () => builder,
    eq: () => builder,
    gt: () => builder,
    insert: next,
    update: () => builder,
    maybeSingle: next,
    then: (resolve: (v: unknown) => void) => next().then(resolve),
  };
  return builder;
}

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authenticateApiRequestMock,
  supabaseAdmin: { from: (table: string) => makeBuilder(table) },
}));

vi.mock("@/lib/chatAlertHealth", () => ({ clearChatFailure: clearMock }));
const { dropMock } = vi.hoisted(() => ({ dropMock: vi.fn() }));
vi.mock("@/lib/chatWaiting", () => ({ dropChatAlerts: dropMock }));

import handler from "@/pages/api/account/notification-webhooks";

const OWNER_ID = "22222222-2222-2222-2222-222222222222";

function mockReqRes(method: RequestMethod, body: Record<string, unknown> = {}) {
  return createMocks<NextApiRequest, NextApiResponse>({ method, body });
}

describe("POST /api/account/notification-webhooks", () => {
  beforeEach(() => {
    queues = {};
    clearMock.mockReset().mockResolvedValue(undefined);
    dropMock.mockReset().mockResolvedValue(null);
    authenticateApiRequestMock.mockReset().mockResolvedValue({ ownerId: OWNER_ID, via: "session" });
  });

  it("rejects a non-https webhook URL", async () => {
    const { req, res } = mockReqRes("POST", { slackWebhookUrl: "http://not-secure.example.com" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(400);
  });

  // Regression guard for the real vulnerability: a bare "starts with
  // https://" check (the previous validation) is satisfied by any
  // attacker-controlled endpoint, turning this field into a free SSRF/
  // exfiltration proxy that fires on every scan completion.
  it("rejects an https URL that isn't a real Slack webhook host", async () => {
    const { req, res } = mockReqRes("POST", { slackWebhookUrl: "https://attacker.example.com/collect" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(400);
  });

  it("rejects an https URL that isn't a real Teams webhook host", async () => {
    const { req, res } = mockReqRes("POST", { msTeamsWebhookUrl: "https://attacker.example.com/collect" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(400);
  });

  it("explains that a retired Teams link needs replacing", async () => {
    const { req, res } = mockReqRes("POST", { msTeamsWebhookUrl: "https://outlook.office.com/webhook/x" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(400);
    expect(JSON.parse(res._getData()).error).toContain("switched off this kind of Teams link");
  });

  it("rejects a caller authenticated via API key rather than a session", async () => {
    authenticateApiRequestMock.mockResolvedValue({ ownerId: OWNER_ID, via: "key" });
    const { req, res } = mockReqRes("POST", { slackWebhookUrl: "https://hooks.slack.com/services/x" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(403);
  });

  it("updates an existing subscription's webhook column without touching plan/status", async () => {
    queues.users = [{ data: { is_admin: false }, error: null }];
    queues.subscriptions = [{ data: { owner: OWNER_ID }, error: null }, { data: null, error: null }];
    const { req, res } = mockReqRes("POST", { slackWebhookUrl: "https://hooks.slack.com/services/x" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(200);
  });

  it("starts afresh for the channel whose link was saved, and only that one", async () => {
    queues.users = [{ data: { is_admin: false }, error: null }];
    queues.subscriptions = [{ data: { owner: OWNER_ID }, error: null }, { data: null, error: null }];
    const { req, res } = mockReqRes("POST", { slackWebhookUrl: null });
    await handler(req, res);
    expect(clearMock.mock.calls.map((c) => c.slice(1))).toEqual([[OWNER_ID, "slack"]]);
  });

  it("lists the channels whose last alert failed", async () => {
    const failures = [{ channel: "slack", last_failed_at: "2026-12-25T10:00:00Z" }];
    queues.chat_alert_failures = [{ data: failures, error: null }];
    queues.chat_waiting = [{ data: [{ channel: "slack" }, { channel: "slack" }], error: null }];
    const { req, res } = mockReqRes("GET");
    await handler(req, res);
    expect(res._getStatusCode()).toBe(200);
    expect(JSON.parse(res._getData())).toEqual({ failures, waiting: { slack: 2, teams: 0 } });
  });

  it("answers 500 when what is waiting can't be read", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    queues.chat_waiting = [{ data: null, error: { message: "db" } }];
    const { req, res } = mockReqRes("GET");
    await handler(req, res);
    expect(res._getStatusCode()).toBe(500);
  });

  it("drops what waits for a channel that is removed, and keeps it for a new link", async () => {
    const save = async (body: Record<string, unknown>) => {
      queues.users = [{ data: { is_admin: false }, error: null }];
      queues.subscriptions = [{ data: { owner: OWNER_ID }, error: null }, { data: null, error: null }];
      const { req, res } = mockReqRes("POST", body);
      await handler(req, res);
      return res._getStatusCode();
    };
    expect(await save({ slackWebhookUrl: "https://hooks.slack.com/services/new" })).toBe(200);
    expect(dropMock).not.toHaveBeenCalled();
    expect(await save({ msTeamsWebhookUrl: null })).toBe(200);
    expect(dropMock.mock.calls.map((c) => c.slice(1))).toEqual([[OWNER_ID, "teams"]]);
  });

  it("answers 500, not an empty list, when failures can't be read", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    queues.chat_alert_failures = [{ data: null, error: { message: "db" } }];
    const { req, res } = mockReqRes("GET");
    await handler(req, res);
    expect(res._getStatusCode()).toBe(500);
  });

  it("rejects a non-admin caller with no existing subscription, rather than silently no-op'ing", async () => {
    queues.users = [{ data: { is_admin: false }, error: null }];
    queues.subscriptions = [{ data: null, error: null }];
    const { req, res } = mockReqRes("POST", { slackWebhookUrl: "https://hooks.slack.com/services/x" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(409);
  });

  it.each(["users", "subscriptions"])("doesn't tell a paying customer they have no subscription when %s can't be read", async (table) => {
    queues[table] = [{ data: null, error: { message: "timeout" } }];
    const { req, res } = mockReqRes("POST", { slackWebhookUrl: "https://hooks.slack.com/services/x" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(500);
  });

  it("bootstraps a subscriptions row for an admin with none, defaulting to agency/active", async () => {
    queues.users = [{ data: { is_admin: true }, error: null }];
    queues.subscriptions = [{ data: null, error: null }];
    queues.subscriptions.push({ data: null, error: null }); // the insert() call
    const { req, res } = mockReqRes("POST", { msTeamsWebhookUrl: "https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(200);
  });

  it("rejects an unsupported HTTP method", async () => {
    const { req, res } = mockReqRes("DELETE");
    await handler(req, res);
    expect(res._getStatusCode()).toBe(405);
  });
});
