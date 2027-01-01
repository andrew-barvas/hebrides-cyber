import { describe, it, expect, vi, beforeEach } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { authenticateApiRequestMock, logAuditEventMock } = vi.hoisted(() => ({
  authenticateApiRequestMock: vi.fn(),
  logAuditEventMock: vi.fn(),
}));

type QueueMap = Record<string, unknown[]>;
let queues: QueueMap = {};
let hasTwoStep = true;
let inserts: Array<{ table: string; row: unknown }> = [];

function makeBuilder(table: string) {
  const next = () => Promise.resolve(queues[table]?.shift() ?? { data: null, error: null });
  const builder: Record<string, unknown> = {
    select: () => builder,
    eq: () => builder,
    ilike: () => builder,
    is: () => builder,
    insert: (row: unknown) => (inserts.push({ table, row }), builder),
    delete: () => builder,
    update: () => builder,
    maybeSingle: next,
    single: next,
    then: (resolve: (v: unknown) => void) => next().then(resolve),
  };
  return builder;
}

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authenticateApiRequestMock,
  supabaseAdmin: { from: (table: string) => makeBuilder(table), rpc: async () => ({ data: hasTwoStep, error: null }) },
}));

vi.mock("@/lib/audit", () => ({ logAuditEvent: logAuditEventMock }));

import handler from "@/pages/api/team/members";

const TEAM_ID = "33333333-3333-3333-3333-333333333333";
const OWNER_ID = "22222222-2222-2222-2222-222222222222";
const INVITEE_ID = "44444444-4444-4444-4444-444444444444";

function mockReqRes(method: RequestMethod, body: Record<string, unknown> = {}) {
  return createMocks<NextApiRequest, NextApiResponse>({ method, body });
}

describe("POST /api/team/members (invite) — E-02 plan gate", () => {
  beforeEach(() => {
    queues = {};
    inserts = [];
    authenticateApiRequestMock.mockReset().mockResolvedValue({ ownerId: OWNER_ID, via: "session" });
    logAuditEventMock.mockReset().mockResolvedValue(undefined);
  });

  it("rejects an invite when the team owner has since downgraded off Agency, even though the caller IS the owner", async () => {
    queues.teams = [{ data: { id: TEAM_ID, owner_id: OWNER_ID }, error: null }];
    queues.subscriptions = [{ data: { plan: "pro", status: "active" }, error: null }];

    const { req, res } = mockReqRes("POST", { team_id: TEAM_ID, email: "new@example.com" });
    await handler(req, res);

    expect(res._getStatusCode()).toBe(403);
    expect(JSON.parse(res._getData()).error).toMatch(/Agency/);
  });

  it("invites only people at the domains the team takes, whoever is asking", async () => {
    const invite = async (email: string) => {
      queues = {
        teams: [{ data: { id: TEAM_ID, owner_id: OWNER_ID }, error: null }, { data: { invite_domains: ["example.com", "example.org"] }, error: null }],
        subscriptions: [{ data: { plan: "agency", status: "active" }, error: null }],
        users: [{ data: { is_admin: false }, error: null }, { data: null, error: null }],
        team_members: [{ data: [], error: null }],
        team_invites: [{ data: null, error: null }, { data: { id: "inv-1", expires_at: "2026-11-28T00:00:00Z" }, error: null }],
      };
      const { req, res } = mockReqRes("POST", { team_id: TEAM_ID, email });
      await handler(req, res);
      return { status: res._getStatusCode(), error: JSON.parse(res._getData()).error };
    };
    expect(await invite("sam@elsewhere.test")).toEqual({ status: 400, error: "This team only takes people with an email address at example.com or example.org." });
    expect(inserts).toEqual([]);
    expect((await invite("Sam@Example.org")).status).toBe(201);
  });

  it("lets only the owner invite an admin", async () => {
    const as = async (caller: string) => {
      queues = {
        teams: [{ data: { id: TEAM_ID, owner_id: OWNER_ID }, error: null }],
        subscriptions: [{ data: { plan: "agency", status: "active" }, error: null }],
        users: [{ data: { is_admin: false }, error: null }, { data: null, error: null }],
        team_members: caller === OWNER_ID ? [{ data: [], error: null }] : [{ data: { role: "admin" }, error: null }, { data: [], error: null }],
        team_invites: [{ data: null, error: null }, { data: { id: "inv-1", expires_at: "2026-11-28T00:00:00Z" }, error: null }],
      };
      authenticateApiRequestMock.mockResolvedValue({ ownerId: caller, via: "session" });
      const { req, res } = mockReqRes("POST", { team_id: TEAM_ID, email: "new@example.com", role: "admin" });
      await handler(req, res);
      return res._getStatusCode();
    };
    expect(await as("admin-1")).toBe(403);
    expect(inserts).toEqual([]);
    expect(await as(OWNER_ID)).toBe(201);
  });

  it("rejects an invite when the owner's Agency subscription is cancelled (plan unchanged, status not active)", async () => {
    queues.teams = [{ data: { id: TEAM_ID, owner_id: OWNER_ID }, error: null }];
    queues.subscriptions = [{ data: { plan: "agency", status: "cancelled" }, error: null }];

    const { req, res } = mockReqRes("POST", { team_id: TEAM_ID, email: "new@example.com" });
    await handler(req, res);

    expect(res._getStatusCode()).toBe(403);
  });

  it("invites someone who already has an account instead of adding them", async () => {
    queues.teams = [{ data: { id: TEAM_ID, owner_id: OWNER_ID }, error: null }];
    queues.subscriptions = [{ data: { plan: "agency", status: "active" }, error: null }];
    queues.users = [
      { data: { is_admin: false }, error: null }, // planGate's admin check
      { data: { id: INVITEE_ID, email: "new@example.com" }, error: null },
    ];
    queues.team_members = [
      { data: null, error: null }, // existing-membership check
      { data: [], error: null }, // current member count
    ];
    queues.team_invites = [
      { data: null, error: null }, // clear any earlier pending invite
      { data: { id: "inv-1", expires_at: "2026-11-28T00:00:00Z" }, error: null }, // the insert
    ];

    const { req, res } = mockReqRes("POST", { team_id: TEAM_ID, email: "new@example.com" });
    await handler(req, res);

    expect(res._getStatusCode()).toBe(201);
    expect(inserts.map((i) => i.table)).toEqual(["team_invites"]);
    // The same answer as for an address with no account (next test): nothing here says which it is.
    const body = JSON.parse(res._getData());
    expect(body).toEqual({ invited: "pending", email: "new@example.com", role: "member", inviteUrl: expect.stringMatching(/\/join\/[A-Za-z0-9_-]{43}$/), expiresAt: "2026-11-28T00:00:00Z" });
    expect(logAuditEventMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "team.invite_created", ownerId: OWNER_ID, metadata: { email: "new@example.com", role: "member" } }));
  });

  it("refuses a full team the same way whether or not the address has an account", async () => {
    const full = { data: Array.from({ length: 25 }, (_, n) => ({ user_id: `m${n}` })), error: null };
    for (const account of [null, { id: INVITEE_ID, email: "new@example.com" }]) {
      queues = {
        teams: [{ data: { id: TEAM_ID, owner_id: OWNER_ID }, error: null }],
        subscriptions: [{ data: { plan: "agency", status: "active" }, error: null }],
        users: [{ data: { is_admin: false }, error: null }, { data: account, error: null }],
        team_members: account ? [{ data: null, error: null }, full] : [full],
      };
      const { req, res } = mockReqRes("POST", { team_id: TEAM_ID, email: "new@example.com" });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(400);
      expect(JSON.parse(res._getData()).error).toMatch(/limit reached \(25\)/);
    }
    expect(inserts).toEqual([]);
  });

  it("creates a pending invitation with a one-time link when the address has no account", async () => {
    queues.teams = [{ data: { id: TEAM_ID, owner_id: OWNER_ID }, error: null }];
    queues.subscriptions = [{ data: { plan: "agency", status: "active" }, error: null }];
    queues.users = [
      { data: { is_admin: false }, error: null }, // planGate's admin check
      { data: null, error: null }, // no account for this address
    ];
    queues.team_invites = [
      { data: null, error: null }, // clear any earlier pending invite
      { data: { id: "inv-1", expires_at: "2026-11-28T00:00:00Z" }, error: null }, // the insert
    ];

    const { req, res } = mockReqRes("POST", { team_id: TEAM_ID, email: "New@Example.com", role: "auditor" });
    await handler(req, res);

    expect(res._getStatusCode()).toBe(201);
    const body = JSON.parse(res._getData());
    expect(body).toMatchObject({ invited: "pending", email: "new@example.com", role: "auditor", expiresAt: "2026-11-28T00:00:00Z" });
    expect(body.inviteUrl).toMatch(/\/join\/[A-Za-z0-9_-]{43}$/);
    expect(logAuditEventMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "team.invite_created" }));
  });
});

describe("changing and removing members", () => {
  const down = { data: null, error: { message: "connection reset" } };
  const team = { data: { id: TEAM_ID, owner_id: OWNER_ID }, error: null };
  const call = async (method: RequestMethod, body: Record<string, unknown>) => {
    const { req, res } = mockReqRes(method, { team_id: TEAM_ID, ...body });
    await handler(req, res);
    return { status: res._getStatusCode(), body: res._isEndCalled() ? JSON.parse(res._getData()) : null };
  };
  const member = (role: string) => ({ data: { team_id: TEAM_ID, user_id: INVITEE_ID, role }, error: null });
  const as = (id: string) => authenticateApiRequestMock.mockResolvedValue({ ownerId: id, via: "session" });

  beforeEach(() => {
    queues = { teams: [team] };
    authenticateApiRequestMock.mockReset().mockResolvedValue({ ownerId: OWNER_ID, via: "session" });
    logAuditEventMock.mockReset().mockResolvedValue(undefined);
  });

  it("changes a member's role and records it", async () => {
    queues.team_members = [member("auditor"), { data: [{ user_id: INVITEE_ID }], error: null }];
    queues.users = [{ data: { email: "m@example.test" }, error: null }];
    expect(await call("PATCH", { user_id: INVITEE_ID, role: "admin" })).toEqual({ status: 200, body: { ok: true } });
    expect(logAuditEventMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "team_member.role_changed", ownerId: OWNER_ID, metadata: { target_user_id: INVITEE_ID, email: "m@example.test", from: "auditor", new_role: "admin" } }));
  });

  it("doesn't claim to change, or record, the role of someone who isn't on the team", async () => {
    queues.team_members = [{ data: null, error: null }, { data: [], error: null }];
    expect((await call("PATCH", { user_id: INVITEE_ID, role: "admin" })).status).toBe(404);
    expect(logAuditEventMock).not.toHaveBeenCalled();
  });

  it("lets only the owner change a role", async () => {
    as("someone-else");
    expect((await call("PATCH", { user_id: INVITEE_ID, role: "admin" })).status).toBe(403);
  });

  it.each([
    ["the owner removes anyone", OWNER_ID, INVITEE_ID, [member("admin"), { error: null }], 200],
    ["a member leaves", INVITEE_ID, INVITEE_ID, [member("member"), member("member"), { error: null }], 200],
    ["an admin removes a member", "admin-1", INVITEE_ID, [member("admin"), member("member"), { error: null }], 200],
    ["an admin can't remove another admin", "admin-1", INVITEE_ID, [member("admin"), member("admin")], 403],
    ["a member can't remove someone else", "member-1", INVITEE_ID, [member("member"), member("member")], 403],
    ["nobody removes someone who isn't on the team", OWNER_ID, INVITEE_ID, [{ data: null, error: null }], 404],
  ])("%s", async (_what, caller, target, reads, expected) => {
    as(caller);
    queues.team_members = reads;
    expect((await call("DELETE", { user_id: target })).status).toBe(expected);
    expect(logAuditEventMock).toHaveBeenCalledTimes(expected === 200 ? 1 : 0);
  });

  it("answers 500, never 'not found', when the team or membership can't be read", async () => {
    queues.teams = [down];
    expect((await call("PATCH", { user_id: INVITEE_ID, role: "admin" })).status).toBe(500);
    queues = { teams: [team], team_members: [down] };
    expect((await call("DELETE", { user_id: INVITEE_ID })).status).toBe(500);
  });

  it("creates no invite link for an existing user because their account couldn't be read", async () => {
    queues.subscriptions = [{ data: { plan: "agency", status: "active" }, error: null }];
    queues.users = [{ data: { is_admin: false }, error: null }, down, down];
    queues.team_invites = [{ data: null, error: null }, { data: { id: "inv-1", expires_at: "2026-11-28T00:00:00Z" }, error: null }];
    expect((await call("POST", { email: "ann@example.com" })).status).toBe(500);
    expect(logAuditEventMock).not.toHaveBeenCalled();
  });

  it("doesn't add past the limit because the members couldn't be counted", async () => {
    queues.subscriptions = [{ data: { plan: "agency", status: "active" }, error: null }];
    queues.users = [{ data: { is_admin: false }, error: null }, { data: { id: INVITEE_ID, email: "ann@example.com" }, error: null }];
    queues.team_members = [{ data: null, error: null }, down, { data: null, error: null }];
    expect((await call("POST", { email: "ann@example.com" })).status).toBe(500);
  });
});

describe("an admin of a team that requires two-factor sign-in", () => {
  const ADMIN = "55555555-5555-5555-5555-555555555555";
  const as = (role: string) => ({ data: { team_id: TEAM_ID, user_id: ADMIN, role }, error: null });
  const team = { data: { id: TEAM_ID, owner_id: OWNER_ID, two_step_required_from: "2026-01-01T00:00:00Z" }, error: null };
  const run = async (method: RequestMethod, body: Record<string, unknown>, members: unknown[]) => {
    authenticateApiRequestMock.mockReset().mockResolvedValue({ ownerId: ADMIN, via: "session" });
    queues = { teams: [team], team_members: members };
    const { req, res } = mockReqRes(method, { team_id: TEAM_ID, ...body });
    await handler(req, res);
    return res._getStatusCode();
  };

  it("can't manage it without their own, but can still leave", async () => {
    hasTwoStep = false;
    expect(await run("POST", { email: "new@example.com" }, [as("admin")])).toBe(403);
    expect(await run("DELETE", { user_id: INVITEE_ID }, [as("admin"), as("member")])).toBe(403);
    expect(await run("DELETE", { user_id: ADMIN }, [as("admin"), as("admin"), { data: null, error: null }])).toBe(200);
    hasTwoStep = true;
    expect(await run("DELETE", { user_id: INVITEE_ID }, [as("admin"), as("member"), { data: null, error: null }])).toBe(200);
  });
});
