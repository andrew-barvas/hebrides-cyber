import { describe, it, expect, vi, beforeEach } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { clearMock, authMock, gateMock, limitMock, rowMock, slackMock, teamsMock } = vi.hoisted(() => ({
  clearMock: vi.fn(),
  authMock: vi.fn(),
  gateMock: vi.fn(),
  limitMock: vi.fn(),
  rowMock: vi.fn(),
  slackMock: vi.fn(),
  teamsMock: vi.fn(),
}));

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: { from: () => ({ select: () => ({ eq: () => ({ maybeSingle: rowMock }) }) }) },
}));
vi.mock("@/lib/chatAlertHealth", () => ({ clearChatFailure: clearMock, CHAT_CHANNEL_NAMES: { slack: "Slack", teams: "Microsoft Teams" } }));
vi.mock("@/lib/planAccess", () => ({ planGate: gateMock }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: limitMock }));
vi.mock("@/lib/slack", () => ({ sendSlackNotice: slackMock }));
vi.mock("@/lib/msTeams", () => ({ sendTeamsNotice: teamsMock }));

import handler from "@/pages/api/account/notification-test";

const TEAMS = "https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x";
const SLACK = "https://hooks.slack.com/services/T/B/x";

async function call(body: Record<string, unknown>, method: RequestMethod = "POST") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body });
  await handler(req, res);
  return res;
}

describe("POST /api/account/notification-test", () => {
  beforeEach(() => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    authMock.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
    clearMock.mockReset().mockResolvedValue(undefined);
    gateMock.mockReset().mockResolvedValue("ok");
    limitMock.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
    rowMock.mockReset().mockResolvedValue({ data: { slack_webhook_url: SLACK, ms_teams_webhook_url: TEAMS }, error: null });
    slackMock.mockReset().mockResolvedValue(undefined);
    teamsMock.mockReset().mockResolvedValue(undefined);
  });

  it("sends to the saved link, never one in the request", async () => {
    const res = await call({ provider: "teams", url: "https://attacker.example.com" });
    expect(res._getStatusCode()).toBe(200);
    expect(teamsMock).toHaveBeenCalledWith(TEAMS, expect.any(String), expect.any(Array), expect.stringContaining("/dashboard/integrations"));
    expect(slackMock).not.toHaveBeenCalled();
    expect(clearMock).toHaveBeenCalledWith(expect.anything(), "o1", "teams");
  });

  it("sends a Slack test", async () => {
    expect((await call({ provider: "slack" }))._getStatusCode()).toBe(200);
    expect(slackMock.mock.calls[0][0]).toBe(SLACK);
  });

  it("answers 502 without the raw error when the send fails", async () => {
    teamsMock.mockRejectedValue(new Error("Teams responded 401"));
    const res = await call({ provider: "teams" });
    expect(res._getStatusCode()).toBe(502);
    expect(res._getData()).not.toContain("401");
    expect(clearMock).not.toHaveBeenCalled();
  });

  it("answers 409 when nothing is saved, or the saved link is retired", async () => {
    rowMock.mockResolvedValueOnce({ data: null, error: null });
    expect((await call({ provider: "slack" }))._getStatusCode()).toBe(409);
    rowMock.mockResolvedValueOnce({ data: { ms_teams_webhook_url: "https://outlook.office.com/webhook/x" }, error: null });
    expect((await call({ provider: "teams" }))._getStatusCode()).toBe(409);
    expect(teamsMock).not.toHaveBeenCalled();
  });

  it.each([
    ["signed out", () => authMock.mockResolvedValue(null), 401],
    ["using an API key", () => authMock.mockResolvedValue({ ownerId: "o1", via: "key" }), 403],
    ["on a plan without chat alerts", () => gateMock.mockResolvedValue("denied"), 403],
    ["when the plan can't be read", () => gateMock.mockResolvedValue("error"), 500],
    ["over the limit", () => limitMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 }), 429],
    ["when settings can't be read", () => rowMock.mockResolvedValue({ data: null, error: { message: "db" } }), 500],
  ])("sends nothing https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x", async (_name, arrange, status) => {
    arrange();
    expect((await call({ provider: "teams" }))._getStatusCode()).toBe(status);
    expect(teamsMock).not.toHaveBeenCalled();
  });

  it("refuses other methods and providers", async () => {
    expect((await call({}, "GET"))._getStatusCode()).toBe(405);
    expect((await call({ provider: "email" }))._getStatusCode()).toBe(400);
  });
});
