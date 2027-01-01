// Which email domains a team takes people from: set by the owner, and checked
// both when someone is invited and when they accept.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const { holder, auth, audit } = vi.hoisted(() => ({ holder: { db: null as MemoryDb | null }, auth: vi.fn(), audit: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: auth,
  supabaseAdmin: new Proxy({}, { get: (_t, prop) => (holder.db!.client as unknown as Record<string | symbol, unknown>)[prop] }),
}));
vi.mock("@/lib/audit", () => ({ logAuditEvent: audit }));
vi.mock("@/lib/planAccess", () => ({ planGate: async () => "ok" }));
import settings from "@/pages/api/team/invite-domains";
import accept from "@/pages/api/team/invites/accept";
import { hashInviteToken, newInviteToken } from "@/lib/teamInvites";

const OWNER = "owner-1";
const { token } = newInviteToken();
beforeEach(() => {
  holder.db = memoryDb({
    teams: [{ id: "t1", name: "Harbour", owner_id: OWNER, two_step_required_from: null, invite_domains: [] }, { id: "t2", name: "Pier", owner_id: "owner-2", two_step_required_from: null, invite_domains: [] }],
    team_members: [],
    team_invites: [{ id: "i1", team_id: "t1", email: "sam@old.example", role: "member", token_hash: hashInviteToken(token), expires_at: "2099-01-01T00:00:00Z", accepted_at: null, invited_by: OWNER }],
    users: [{ id: "u1", email: "sam@old.example" }],
  });
  auth.mockReset().mockResolvedValue({ ownerId: OWNER, via: "session" });
  audit.mockReset();
});
async function call(handler: NextApiHandler, method: RequestMethod, body: Record<string, unknown> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body });
  await handler(req, res);
  return { status: res._getStatusCode(), body: res._getJSONData() as Record<string, unknown> };
}
const domains = (id = "t1") => holder.db!.tables.teams.find((t) => t.id === id)!.invite_domains;

describe("choosing the email domains", () => {
  it("saves them tidied, for the owner's own team only", async () => {
    expect(await call(settings, "PUT", { domains: ["@Example.com", " example.org ", "example.com"] })).toEqual({ status: 200, body: { domains: ["example.com", "example.org"] } });
    expect([domains(), domains("t2")]).toEqual([["example.com", "example.org"], []]);
    expect((await call(settings, "GET")).body).toEqual({ domains: ["example.com", "example.org"] });
    expect(audit).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "team.invite_domains_changed", ownerId: OWNER, resourceId: "t1", metadata: { domains: ["example.com", "example.org"] } }));
    expect((await call(settings, "PUT", { domains: [] })).body).toEqual({ domains: [] });
    expect(audit.mock.calls[1][1].metadata).toEqual({ domains: "any" });
  });

  it("names one that isn't a domain, and saves nothing", async () => {
    const { status, body } = await call(settings, "PUT", { domains: ["example.com", "sam@example.com"] });
    expect([status, body.error]).toEqual([400, '"sam@example.com" isn\'t a domain. Enter one like example.com.']);
    expect((await call(settings, "PUT", { domains: Array.from({ length: 11 }, (_, i) => `d${i}.example`) })).status).toBe(400);
    expect(domains()).toEqual([]);
  });

  it("is for the signed-in owner", async () => {
    auth.mockResolvedValue({ ownerId: "u1", via: "session" });
    for (const m of ["GET", "PUT"] as const) expect((await call(settings, m, { domains: [] })).status).toBe(404);
    auth.mockResolvedValue({ ownerId: OWNER, via: "key" });
    expect((await call(settings, "GET")).status).toBe(403);
    auth.mockResolvedValue(null);
    expect((await call(settings, "GET")).status).toBe(401);
    auth.mockResolvedValue({ ownerId: OWNER, via: "session" });
    expect((await call(settings, "POST")).status).toBe(405);
    holder.db!.fail({ table: "teams", op: "select", message: "no such column", code: "42703" });
    expect((await call(settings, "GET")).status).toBe(503);
  });
});

describe("accepting an invitation sent before the domains were chosen", () => {
  beforeEach(() => auth.mockResolvedValue({ ownerId: "u1", via: "session" }));
  const restrict = (list: string[]) => (holder.db!.tables.teams[0].invite_domains = list);

  it("is refused for another domain, before and after looking at it, but can be declined", async () => {
    restrict(["example.com"]);
    for (const action of ["view", "accept"]) expect(await call(accept, "POST", { token, action })).toEqual({ status: 403, body: { error: "This team only takes people with certain email addresses, and yours isn't one. Ask the person who invited you." } });
    expect(holder.db!.tables.team_members).toEqual([]);
    expect(holder.db!.tables.team_invites[0].accepted_at).toBeNull();
    expect((await call(accept, "POST", { token, action: "decline" })).status).toBe(200);
  });

  it("works for a listed domain, or when none is chosen", async () => {
    restrict(["old.example"]);
    expect((await call(accept, "POST", { token, action: "view" })).status).toBe(200);
    restrict([]);
    expect((await call(accept, "POST", { token })).body).toMatchObject({ joined: true });
  });
});
