// PATCH /api/team: the owner asks everyone on the team to use two-step sign-in.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { auth, rpc, audit, limit, email, state } = vi.hoisted(() => ({
  auth: vi.fn(), rpc: vi.fn(), audit: vi.fn(), limit: vi.fn(), email: vi.fn(),
  state: { rows: {} as Record<string, unknown>, updates: [] as unknown[], updateError: null as unknown },
}));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: auth,
  supabaseAdmin: {
    rpc,
    from: (table: string) => {
      let writing = false;
      const answer = () => Promise.resolve(writing ? { data: null, error: state.updateError } : { data: state.rows[table] ?? null, error: null });
      const b: Record<string, unknown> = {
        select: () => b, eq: () => b, in: () => b, order: () => b,
        update: (v: unknown) => ((writing = true), state.updates.push(v), b),
        maybeSingle: answer,
        then: (ok: (v: unknown) => unknown) => answer().then(ok),
      };
      return b;
    },
  },
}));
vi.mock("@/lib/audit", () => ({ logAuditEvent: audit }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: limit }));
vi.mock("@/lib/plainEmail", () => ({ sendPlainEmail: email }));
import handler from "@/pages/api/team";

const OWNER = "owner-1";
const DAY = 86_400_000;
async function call(method: RequestMethod, body: object = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body });
  await handler(req, res);
  return { status: res._getStatusCode(), body: res._getJSONData() as Record<string, never> };
}

beforeEach(() => {
  auth.mockReset().mockResolvedValue({ ownerId: OWNER, via: "session" });
  rpc.mockReset().mockImplementation(async (name: string) => ({ data: name === "has_two_step" ? true : ["m1"], error: null }));
  audit.mockReset();
  email.mockReset().mockResolvedValue(true);
  limit.mockReset().mockResolvedValue({ allowed: true });
  state.rows = { teams: { id: "t1", name: "Harbour", owner_id: OWNER, created_at: "c", two_step_required_from: null }, users: [{ id: "m1", email: "sam@example.test" }] };
  state.updates = [];
  state.updateError = null;
});

describe("asking a team for two-step sign-in", () => {
  it("sets the date, tells those who still need it, and records it", async () => {
    const { status, body } = await call("PATCH", { two_step_days: 14 });
    expect(status).toBe(200);
    const from = (state.updates[0] as { two_step_required_from: string }).two_step_required_from;
    expect(Math.abs(Date.parse(from) - Date.now() - 14 * DAY)).toBeLessThan(5_000);
    expect(body).toEqual({ two_step_required_from: from, told: 1, waiting: 1 });
    expect(email).toHaveBeenCalledTimes(1);
    const [to, subject, text] = email.mock.calls[0];
    expect(to).toBe("sam@example.test");
    expect(subject).toContain("Harbour");
    expect(text).toContain("/account");
    expect(audit).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "team.two_step_required", ownerId: OWNER, metadata: { from } }));
  });

  it("turns it off, and emails nobody", async () => {
    expect((await call("PATCH", { two_step_days: null })).body).toEqual({ two_step_required_from: null, told: 0, waiting: 0 });
    expect(state.updates).toEqual([{ two_step_required_from: null }]);
    expect(email).not.toHaveBeenCalled();
    expect(audit).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "team.two_step_not_required" }));
  });

  it("needs the owner to use it first", async () => {
    rpc.mockResolvedValue({ data: false, error: null });
    const { status, body } = await call("PATCH", { two_step_days: 0 });
    expect(status).toBe(409);
    expect(body.error).toMatch(/your own account first/);
    expect(state.updates).toEqual([]);
  });

  it("still counts as set when an email fails, and says how many were told", async () => {
    email.mockResolvedValue(false);
    expect((await call("PATCH", { two_step_days: 7 })).body).toMatchObject({ told: 0, waiting: 1 });
  });

  it("refuses other lengths, people without a team, and floods", async () => {
    for (const bad of [{}, { two_step_days: 3 }, { two_step_days: -1 }]) expect((await call("PATCH", bad)).status).toBe(400);
    state.rows.teams = null;
    expect((await call("PATCH", { two_step_days: 7 })).status).toBe(404);
    limit.mockResolvedValue({ allowed: false, retryAfterSeconds: 5 });
    expect((await call("PATCH", { two_step_days: 7 })).status).toBe(429);
    expect(state.updates).toEqual([]);
  });

  it("says so when it can't check or save", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    state.updateError = { message: "down" };
    expect((await call("PATCH", { two_step_days: 7 })).status).toBe(500);
    rpc.mockResolvedValue({ data: null, error: { message: "down" } });
    expect((await call("PATCH", { two_step_days: 7 })).status).toBe(500);
    expect(audit).not.toHaveBeenCalled();
  });

  it("shows the owner who has it, and a member what's asked of them", async () => {
    state.rows.team_members = [{ team_id: "t2", user_id: "m1", role: "member", joined_at: "j", teams: { name: "Harbour", owner_id: "o2", two_step_required_from: "2026-01-01T00:00:00Z" } }];
    rpc.mockImplementation(async (name: string) => ({ data: name === "has_two_step" ? false : ["m1"], error: null }));
    const { body } = await call("GET");
    expect(body.owned_team).toMatchObject({ two_step_required_from: null, members: [{ user_id: "m1", two_step: false }] });
    expect(body.memberships).toMatchObject([{ two_step_required_from: "2026-01-01T00:00:00Z", two_step_ready: false }]);
  });
});
