// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";

const { authMock, rpcMock, gateMock } = vi.hoisted(() => ({ authMock: vi.fn(), rpcMock: vi.fn(), gateMock: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: authMock, supabaseAdmin: { rpc: rpcMock } }));
vi.mock("@/lib/deviceAgent/access", () => ({ deviceAgentGate: gateMock }));
import handler from "@/pages/api/agent/history";

const row = (day: string, over = {}) => ({ day, passes: 1, at_risk: 0, fails: 0, no_evidence: 0, overdue: 0, ...over });
async function call(query: Record<string, string> = {}, method: "GET" | "POST" = "GET") {
  const { req, res } = createMocks({ method, query });
  await handler(req as never, res as never);
  return { status: res._getStatusCode(), body: res._getJSONData() };
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"], now: new Date("2026-12-27T10:00:00Z") });
  authMock.mockReset().mockResolvedValue({ via: "session", ownerId: "owner-1" });
  gateMock.mockReset().mockResolvedValue("ok");
  rpcMock.mockReset().mockResolvedValue({ data: [row("2026-12-26", { fails: "2" }), row("2026-12-27")], error: null });
});

describe("GET /api/agent/history", () => {
  it("asks for the caller's own 30 days, today included, and answers in numbers", async () => {
    const r = await call();
    expect(rpcMock).toHaveBeenCalledWith("agent_device_history", { p_owner: "owner-1", p_from: "2026-11-28", p_to: "2026-12-27" });
    expect(r).toEqual({ status: 200, body: { days: [row("2026-12-26", { fails: 2 }), row("2026-12-27")] } });
  });

  it("takes 90 days and no other length", async () => {
    await call({ days: "90" });
    expect(rpcMock).toHaveBeenLastCalledWith("agent_device_history", expect.objectContaining({ p_from: "2026-09-29" }));
    expect((await call({ days: "5000" })).status).toBe(400);
  });

  it("refuses other methods, no sign-in, API keys and plans without the agent", async () => {
    expect((await call({}, "POST")).status).toBe(405);
    gateMock.mockResolvedValue("denied");
    expect((await call()).status).toBe(403);
    authMock.mockResolvedValue({ via: "api_key", ownerId: "owner-1" });
    expect((await call()).status).toBe(403);
    authMock.mockResolvedValue(null);
    expect((await call()).status).toBe(401);
    expect(rpcMock).not.toHaveBeenCalled();
  });

  it("has no history before migration 157, and says when it couldn't read it", async () => {
    rpcMock.mockResolvedValue({ data: null, error: { code: "PGRST202", message: "no function" } });
    expect(await call()).toEqual({ status: 200, body: { days: [] } });
    rpcMock.mockResolvedValue({ data: null, error: { code: "08006", message: "down" } });
    expect((await call()).status).toBe(500);
  });
});
