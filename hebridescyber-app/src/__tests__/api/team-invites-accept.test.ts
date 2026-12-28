import { describe, it, expect, vi, beforeEach } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { authenticateApiRequestMock, planGateMock, state } = vi.hoisted(() => ({
  authenticateApiRequestMock: vi.fn(),
  planGateMock: vi.fn(),
  state: { tables: {} as Record<string, unknown[]>, upserts: [] as unknown[], joinError: null as { message: string } | null, updates: [] as unknown[], deletes: [] as string[], hasTwoStep: { data: false, error: null } as unknown },
}));

function builder(table: string) {
  const next = () => Promise.resolve((state.tables[table] ?? []).shift() ?? { data: null, error: null });
  const b: Record<string, unknown> = {
    select: () => b,
    eq: () => b,
    is: () => b,
    delete: () => (state.deletes.push(table), b),
    maybeSingle: next,
    upsert: (row: unknown) => (state.upserts.push(row), Promise.resolve({ error: state.joinError })),
    update: (row: unknown) => (state.updates.push(row), b),
    then: (r: (v: unknown) => void) => next().then(r),
  };
  return b;
}

vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: authenticateApiRequestMock, supabaseAdmin: { from: (t: string) => builder(t), rpc: async () => state.hasTwoStep } }));
const { logAuditEventMock } = vi.hoisted(() => ({ logAuditEventMock: vi.fn() }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: logAuditEventMock }));
vi.mock("@/lib/planAccess", () => ({ planGate: planGateMock }));

import handler from "@/pages/api/team/invites/accept";
import { newInviteToken } from "@/lib/teamInvites";

const { token } = newInviteToken();
const INVITE = { id: "inv-1", team_id: "team-1", email: "sam@example.com", role: "developer", expires_at: "2099-01-01T00:00:00Z", accepted_at: null };

async function accept(body: Record<string, unknown> = { token }) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "POST", body });
  await handler(req, res);
  return res;
}

describe("POST /api/team/invites/accept", () => {
  beforeEach(() => {
    authenticateApiRequestMock.mockReset().mockResolvedValue({ ownerId: "user-sam", via: "session" });
    planGateMock.mockReset().mockResolvedValue("ok");
    state.tables = {
      team_invites: [{ data: INVITE, error: null }, { data: { id: "inv-1" }, error: null }],
      users: [{ data: { email: "Sam@Example.com" }, error: null }],
      teams: [{ data: { id: "team-1", name: "Harbour Digital", owner_id: "owner-1" }, error: null }],
    };
    state.upserts = [];
    state.joinError = null;
    state.updates = [];
    state.deletes = [];
    logAuditEventMock.mockReset();
  });

  it("joins the team with the invited role and marks the invite used", async () => {
    const res = await accept();
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toEqual({ joined: true, teamName: "Harbour Digital", role: "developer" });
    expect(state.upserts).toEqual([{ team_id: "team-1", user_id: "user-sam", role: "developer" }]);
    expect(state.updates).toHaveLength(1);
  });

  it("makes someone an admin only when the owner invited them", async () => {
    state.tables.team_invites = [{ data: { ...INVITE, role: "admin", invited_by: "another-admin" }, error: null }];
    expect((await accept())._getStatusCode()).toBe(403);
    expect(state.upserts).toEqual([]);
    state.tables = { ...state.tables, team_invites: [{ data: { ...INVITE, role: "admin", invited_by: "owner-1" }, error: null }, { data: { id: "inv-1" }, error: null }], users: [{ data: { email: "sam@example.com" }, error: null }], teams: [{ data: { id: "team-1", name: "Harbour Digital", owner_id: "owner-1" }, error: null }] };
    expect((await accept())._getStatusCode()).toBe(200);
  });

  it("adds nobody when the invite can't be marked used, or someone else just used it", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    state.tables.team_invites = [{ data: INVITE, error: null }, { data: null, error: { message: "timeout" } }];
    expect((await accept())._getStatusCode()).toBe(500);
    state.tables.team_invites = [{ data: INVITE, error: null }, { data: null, error: null }];
    state.tables.users = [{ data: { email: "sam@example.com" }, error: null }];
    state.tables.teams = [{ data: { id: "team-1", name: "Harbour Digital", owner_id: "owner-1" }, error: null }];
    expect((await accept())._getStatusCode()).toBe(403);
    expect(state.upserts).toEqual([]);
  });

  it("gives the invite back when joining fails", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    state.joinError = { message: "timeout" };
    expect((await accept())._getStatusCode()).toBe(500);
    expect(state.updates.at(-1)).toEqual({ accepted_at: null });
  });

  it.each(["users", "teams"])("is a 500, not a refusal, when %s can't be read", async (table) => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    state.tables[table] = [{ data: null, error: { message: "timeout" } }];
    expect((await accept())._getStatusCode()).toBe(500);
    expect(state.upserts).toEqual([]);
  });

  it("refuses someone signed in with a different address", async () => {
    state.tables.users = [{ data: { email: "mallory@example.com" }, error: null }];
    const res = await accept();
    expect(res._getStatusCode()).toBe(403);
    expect(state.upserts).toEqual([]);
  });

  it("refuses a malformed or unknown token without looking further", async () => {
    expect((await accept({ token: "nope" }))._getStatusCode()).toBe(404);
    state.tables.team_invites = [{ data: null, error: null }];
    expect((await accept())._getStatusCode()).toBe(404);
    expect(state.upserts).toEqual([]);
  });

  it("refuses when the team owner is no longer on Agency", async () => {
    planGateMock.mockResolvedValue("denied");
    expect((await accept())._getStatusCode()).toBe(403);
    expect(state.upserts).toEqual([]);
  });

  const people = (n: number) => ({ data: Array.from({ length: n }, (_, i) => ({ user_id: `m${i}` })), error: null });

  it("refuses to take a team past 25 members", async () => {
    state.tables.team_members = [people(25)];
    const res = await accept();
    expect(res._getStatusCode()).toBe(409);
    expect((res._getJSONData() as { error: string }).error).toMatch(/full/);
    expect(state.upserts).toEqual([]);
    expect(state.updates).toEqual([]);
  });

  it("takes the 25th member", async () => {
    state.tables.team_members = [people(24)];
    expect((await accept())._getStatusCode()).toBe(200);
  });

  it("doesn't join when the members couldn't be counted", async () => {
    state.tables.team_members = [{ data: null, error: { message: "connection reset" } }];
    expect((await accept())._getStatusCode()).toBe(500);
    expect(state.upserts).toEqual([]);
  });

  it("only shows the invitation when asked to view it", async () => {
    const res = await accept({ token, action: "view" });
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toEqual({ teamName: "Harbour Digital", role: "developer" });
    expect([state.upserts, state.updates, state.deletes]).toEqual([[], [], []]);
  });

  it("declines without joining, and the link stops working", async () => {
    const res = await accept({ token, action: "decline" });
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toEqual({ declined: true, teamName: "Harbour Digital" });
    expect(state.upserts).toEqual([]);
    expect(state.deletes).toEqual(["team_invites"]);
    expect(logAuditEventMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "team.invite_declined", ownerId: "owner-1", resourceId: "team-1" }));
  });

  it("can be declined after the team's plan has lapsed", async () => {
    planGateMock.mockResolvedValue("denied");
    expect((await accept({ token, action: "decline" }))._getStatusCode()).toBe(200);
  });

  it.each(["view", "decline"])("won't let the wrong person %s it, or anyone once it has expired", async (action) => {
    state.tables.users = [{ data: { email: "mallory@example.com" }, error: null }];
    expect((await accept({ token, action }))._getStatusCode()).toBe(403);
    state.tables.team_invites = [{ data: { ...INVITE, expires_at: "2020-01-01T00:00:00Z" }, error: null }];
    state.tables.users = [{ data: { email: "sam@example.com" }, error: null }];
    const res = await accept({ token, action });
    expect(res._getStatusCode()).toBe(403);
    expect((res._getJSONData() as { error: string }).error).toMatch(/expired/);
    expect(state.deletes).toEqual([]);
  });

  it("needs a signed-in session", async () => {
    authenticateApiRequestMock.mockResolvedValue(null);
    expect((await accept())._getStatusCode()).toBe(401);
    authenticateApiRequestMock.mockResolvedValue({ ownerId: "user-sam", via: "api_key" });
    expect((await accept())._getStatusCode()).toBe(403);
  });

  it("says when the team requires two-factor sign-in and this person doesn't have it", async () => {
    const asks = (from: string | null) => [{ data: { id: "team-1", name: "Harbour Digital", owner_id: "owner-1", two_step_required_from: from }, error: null }];
    const answer = async (action: string, from: string | null) => {
      state.tables = { team_invites: [{ data: INVITE, error: null }, { data: { id: "inv-1" }, error: null }], users: [{ data: { email: "sam@example.com" }, error: null }], teams: asks(from) };
      return (await accept({ token, action }))._getJSONData() as { needsTwoStep?: boolean };
    };
    const from = "2026-01-01T00:00:00Z";
    state.hasTwoStep = { data: false, error: null };
    expect((await answer("view", from)).needsTwoStep).toBe(true);
    expect((await answer("accept", from)).needsTwoStep).toBe(true);
    expect((await answer("view", null)).needsTwoStep).toBeUndefined();
    state.hasTwoStep = { data: null, error: { message: "down" } };
    expect((await answer("view", from)).needsTwoStep).toBe(true);
    state.hasTwoStep = { data: true, error: null };
    expect((await answer("view", from)).needsTwoStep).toBeUndefined();
  });
});
