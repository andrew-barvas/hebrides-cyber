import { describe, it, expect, vi, beforeEach } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { authenticateApiRequestMock, resolve4Mock, resolve6Mock } = vi.hoisted(() => ({
  authenticateApiRequestMock: vi.fn(),
  resolve4Mock: vi.fn(),
  resolve6Mock: vi.fn(),
}));

// See src/lib/webhooks.test.ts for why this exact shape (static factory +
// `default` export) is required for the mock to actually intercept the
// node:dns/promises instance src/lib/ownership.ts imports.
vi.mock("node:dns/promises", () => {
  const exports = { resolve4: resolve4Mock, resolve6: resolve6Mock };
  return { ...exports, default: exports };
});

type QueueMap = Record<string, unknown[]>;
let queues: QueueMap = {};

function makeBuilder(table: string) {
  const next = () => Promise.resolve(queues[table]?.shift() ?? { data: null, error: null });
  const builder: Record<string, unknown> = {
    select: () => builder,
    eq: () => builder,
    order: () => builder,
    limit: () => builder,
    insert: () => builder,
    delete: () => builder,
    single: next,
    then: (resolve: (v: unknown) => void) => next().then(resolve),
  };
  return builder;
}

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authenticateApiRequestMock,
  supabaseAdmin: { from: (table: string) => makeBuilder(table) },
}));

vi.mock("@/lib/audit", () => ({
  logAuditEvent: vi.fn().mockResolvedValue(undefined),
}));

const { planGateMock } = vi.hoisted(() => ({ planGateMock: vi.fn() }));
vi.mock("@/lib/planAccess", () => ({ planGate: planGateMock }));

import { logAuditEvent } from "@/lib/audit";
import handler from "@/pages/api/webhooks";

const OWNER_ID = "33333333-3333-3333-3333-333333333333";

function mockReqRes(method: RequestMethod, body: Record<string, unknown> = {}) {
  return createMocks<NextApiRequest, NextApiResponse>({ method, body });
}

describe("POST /api/webhooks", () => {
  beforeEach(() => {
    queues = {};
    authenticateApiRequestMock.mockReset().mockResolvedValue({ ownerId: OWNER_ID, via: "session" });
    resolve4Mock.mockReset();
    resolve6Mock.mockReset();
    planGateMock.mockReset().mockResolvedValue("allowed");
  });

  it("rejects a non-https URL", async () => {
    const { req, res } = mockReqRes("POST", { url: "http://example.com/hook" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(400);
  });

  // Regression guard: the real SSRF fix. A webhook URL here is genuinely
  // arbitrary owner-controlled infrastructure (unlike the Slack/Teams
  // vendor fields), so the check is validateNoSsrf's private-IP/
  // metadata-endpoint block rather than a fixed allowlist.
  it("rejects a URL that resolves to a private IP", async () => {
    resolve4Mock.mockResolvedValue(["10.0.0.5"]);
    resolve6Mock.mockRejectedValue(new Error("ENODATA"));
    const { req, res } = mockReqRes("POST", { url: "https://internal.example.com/hook" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(400);
  });

  it("rejects a bare metadata-endpoint IP with no DNS lookup needed", async () => {
    const { req, res } = mockReqRes("POST", { url: "https://169.254.169.254/latest/meta-data/" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(400);
    expect(resolve4Mock).not.toHaveBeenCalled();
  });

  it("creates a webhook for a URL that resolves to a public address", async () => {
    resolve4Mock.mockResolvedValue(["93.184.216.34"]);
    resolve6Mock.mockRejectedValue(new Error("ENODATA"));
    queues.webhooks = [
      { data: [], error: null }, // the >=20 existing-webhooks count check
      { data: { id: "wh-1", name: null, url: "https://example.com/hook", created_at: "2026-01-01T00:00:00Z" }, error: null }, // the insert().select().single()
    ];
    const { req, res } = mockReqRes("POST", { url: "https://example.com/hook" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(201);
  });

  it("refuses a Teams link Microsoft has switched off", async () => {
    const { req, res } = mockReqRes("POST", { url: "https://tenant.webhook.office.com/webhookb2/abc" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(400);
    expect(res._getJSONData()).toMatchObject({ error: expect.stringMatching(/switched off/) });
  });

  it("asks for Pro before adding a chat channel, as the other chat alerts do", async () => {
    planGateMock.mockResolvedValue("denied");
    const { req, res } = mockReqRes("POST", { url: "https://hooks.slack.com/services/T/B/x" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(403);
  });

  it("never sends back, or records, the key inside a link", async () => {
    resolve4Mock.mockResolvedValue(["93.184.216.34"]);
    resolve6Mock.mockRejectedValue(new Error("ENODATA"));
    const url = "https://hooks.slack.com/services/T/B/s3cret";
    const row = { id: "wh-1", name: null, url, events: ["scan.completed"], created_at: "2026-01-01T00:00:00Z" };
    queues.webhooks = [{ data: [], error: null }, { data: row, error: null }, { data: [row], error: null }];
    const created = mockReqRes("POST", { url });
    await handler(created.req, created.res);
    expect(created.res._getJSONData()).toMatchObject({ kind: "slack" });
    const listed = mockReqRes("GET");
    await handler(listed.req, listed.res);
    expect(listed.res._getJSONData()).toMatchObject({ webhooks: [{ kind: "slack" }] });
    expect(created.res._getData() + listed.res._getData() + JSON.stringify(vi.mocked(logAuditEvent).mock.calls.map((c) => c[1]))).not.toContain("s3cret");
  });

  it("removes one named in the address, and says when there was nothing to remove", async () => {
    queues.webhooks = [{ data: [{ id: "wh-1" }], error: null }, { data: [], error: null }];
    const query = createMocks<NextApiRequest, NextApiResponse>({ method: "DELETE", query: { id: "wh-1" } });
    await handler(query.req, query.res);
    expect(query.res._getStatusCode()).toBe(200);
    const again = mockReqRes("DELETE", { id: "wh-1" });
    await handler(again.req, again.res);
    expect(again.res._getStatusCode()).toBe(404);
  });

  it("rejects an unsupported HTTP method", async () => {
    const { req, res } = mockReqRes("PUT");
    await handler(req, res);
    expect(res._getStatusCode()).toBe(405);
  });
});
