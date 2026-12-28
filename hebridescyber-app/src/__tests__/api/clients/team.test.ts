// An agency's clients, opened by people on its team, and choosing a site's
// client from the Assets page (/api/clients/sites).
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ auth: vi.fn(), db: null as unknown }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: m.auth,
  supabaseAdmin: { from: (table: string) => (m.db as MemoryDb).client.from(table) },
}));
vi.mock("@sentry/nextjs", () => ({ captureException: vi.fn(), captureMessage: vi.fn() }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: async () => ({ allowed: true, retryAfterSeconds: 0 }) }));

import list from "@/pages/api/clients/index";
import one from "@/pages/api/clients/[id]";
import report from "@/pages/api/clients/[id]/report";
import sites from "@/pages/api/clients/sites";
import portfolio from "@/pages/api/portfolio-report";
import accounts from "@/pages/api/findings/accounts";

const AGENCY = "00000000-0000-4000-8000-0000000000a1";
const OTHER = "00000000-0000-4000-8000-0000000000a2";
const STAFF = "00000000-0000-4000-8000-0000000000b1";
const BAKERY = "00000000-0000-4000-8000-000000000001";
const GARAGE = "00000000-0000-4000-8000-000000000002";
const THEIRS = "00000000-0000-4000-8000-000000000003";
const now = new Date().toISOString();

let db: MemoryDb;
const as = (ownerId: string, via = "session") => m.auth.mockResolvedValue({ ownerId, via });
const role = (r: string) => (db.rows("team_members")[0].role = r);
async function call(handler: NextApiHandler, method: RequestMethod, query: Record<string, string> = {}, body?: Record<string, unknown>) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body });
  await handler(req, res);
  const text = String(res._getData());
  return { status: res._getStatusCode(), text, body: (text.startsWith("{") ? JSON.parse(text) : null) as any }; // eslint-disable-line @typescript-eslint/no-explicit-any
}
const linked = () => Object.fromEntries(db.rows("client_sites").map((s) => [`${s.owner === AGENCY ? "agency" : "other"}:${s.host}`, s.client_id]));

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  m.auth.mockReset();
  as(STAFF);
  db = memoryDb({
    users: [AGENCY, OTHER, STAFF].map((id, i) => ({ id, email: `u${i}@example.test`, is_admin: false })),
    subscriptions: [{ id: "s1", owner: AGENCY, plan: "agency", status: "active" }, { id: "s2", owner: OTHER, plan: "agency", status: "active" }],
    teams: [{ id: "team", owner_id: AGENCY, two_step_required_from: null }],
    team_members: [{ id: "tm", team_id: "team", user_id: STAFF, role: "developer" }],
    ticket_integrations: [],
    audit_logs: [],
    scheduled_reports: [],
    finding_triage: [],
    scans: [{ id: "scan1", owner: AGENCY, status: "completed", target_url: "https://bakery.test/", created_at: now }],
    scan_results: [{ id: "r1", scan_id: "scan1", score: 90, results: { findings: [] } }],
    monitored_targets: [
      { id: "t1", owner: AGENCY, target_url: "https://bakery.test/" },
      { id: "t2", owner: AGENCY, target_url: "https://spare.test/" },
      { id: "t9", owner: OTHER, target_url: "https://other.test/" },
    ],
    clients: [
      { id: BAKERY, owner: AGENCY, name: "Bakery", archived_at: null, created_at: now },
      { id: GARAGE, owner: AGENCY, name: "Garage", archived_at: null, created_at: now },
      { id: THEIRS, owner: OTHER, name: "Not yours", archived_at: null, created_at: now },
    ],
    client_sites: [
      { id: "l1", owner: AGENCY, host: "bakery.test", client_id: BAKERY },
      { id: "l9", owner: OTHER, host: "other.test", client_id: THEIRS },
    ],
  });
  m.db = db;
});
const account = AGENCY;

describe("someone on an agency's team", () => {
  it.each(["admin", "developer"])("works with its clients as %s, under their own name in the log", async (r) => {
    role(r);
    const { status, body } = await call(list, "GET", { account });
    expect(status).toBe(200);
    expect(body.clients.map((c: { name: string }) => c.name).sort()).toEqual(["Bakery", "Garage"]);
    expect((await call(list, "POST", { account }, { name: "Florist" })).status).toBe(201);
    expect(db.rows("clients").find((c) => c.name === "Florist")).toMatchObject({ owner: AGENCY });
    expect((await call(one, "PATCH", { account, id: GARAGE }, { hosts: ["spare.test"] })).status).toBe(200);
    expect(linked()["agency:spare.test"]).toBe(GARAGE);
    expect(db.rows("audit_logs")).toMatchObject([{ action: "client.created", owner: AGENCY, actor: STAFF }, { action: "client.updated", owner: AGENCY, actor: STAFF }]);
    const pdf = await call(portfolio, "GET", { account, client: BAKERY, format: "html" });
    expect([pdf.status, pdf.text.includes("Prepared for Bakery")]).toEqual([200, true]);
  });

  // An agency's client may be on its team with a read-only role, and mustn't learn who the others are.
  it.each(["auditor", "member"])("learns nothing about them as %s", async (r) => {
    role(r);
    for (const answer of [
      await call(list, "GET", { account }),
      await call(list, "POST", { account }, { name: "New" }),
      await call(one, "PATCH", { account, id: BAKERY }, { name: "New" }),
      await call(portfolio, "GET", { account, client: BAKERY, format: "html" }),
      await call(portfolio, "GET", { account, format: "html" }),
    ]) {
      expect(answer.status).toBe(403);
      expect(answer.text).not.toMatch(/Bakery|Garage/);
    }
    expect(db.rows("clients")).toHaveLength(3);
  });

  it("can't delete one or email a report to people outside, which are the owner's", async () => {
    role("admin");
    db.rows("scheduled_reports").push({ id: "sr", owner: AGENCY, kind: "client", client_id: BAKERY, frequency: "weekly", recipients: ["ann@bakery.test"] });
    expect((await call(one, "DELETE", { account, id: BAKERY })).status).toBe(403);
    expect((await call(report, "PUT", { account, id: GARAGE }, { frequency: "weekly", recipients: ["x@example.test"] })).status).toBe(403);
    expect((await call(report, "DELETE", { account, id: BAKERY })).status).toBe(403);
    expect(db.rows("clients")).toHaveLength(3);
    expect(db.rows("scheduled_reports")).toHaveLength(1);
  });

  it("can't open an account whose team they aren't on, or use an API key for one", async () => {
    expect((await call(list, "GET", { account: OTHER })).status).toBe(404);
    expect((await call(one, "PATCH", { account: OTHER, id: THEIRS }, { name: "Mine" })).status).toBe(404);
    expect((await call(portfolio, "GET", { account: OTHER, client: THEIRS, format: "html" })).status).toBe(404);
    expect((await call(list, "GET", { account: "not-an-id" })).status).toBe(404);
    as(STAFF, "key");
    expect((await call(portfolio, "GET", { account, client: BAKERY, format: "html" })).status).toBe(403);
    expect((await call(list, "GET", { account })).status).toBe(403);
  });

  it("is let in only while the agency has the plan, and never on a failed lookup", async () => {
    db.fail({ table: "team_members", op: "select", message: "down", once: true });
    expect((await call(list, "GET", { account })).status).toBe(500);
    db.rows("subscriptions")[0].plan = "pro";
    expect((await call(list, "GET", { account })).status).toBe(403);
  });

  it("is told which of their teams have clients they can open", async () => {
    const has = async () => (await call(accounts, "GET")).body.accounts.find((a: { ownerId: string }) => a.ownerId === AGENCY).clients;
    expect(await has()).toBe(true);
    role("auditor");
    expect(await has()).toBeUndefined();
    role("admin");
    db.rows("subscriptions")[0].plan = "pro";
    expect(await has()).toBeUndefined();
  });
});

describe("choosing whose a site is", () => {
  beforeEach(() => void as(AGENCY));

  it("lists the names to choose from and who has what", async () => {
    db.rows("clients")[1].archived_at = now;
    const { status, body } = await call(sites, "GET");
    expect(status).toBe(200);
    // An archived client can't be chosen, though a site may still be theirs.
    expect(body).toEqual({ clients: [{ id: BAKERY, name: "Bakery", archived: false }, { id: GARAGE, name: "Garage", archived: true }], clientOf: { "bakery.test": BAKERY } });
  });

  it("says another account's client doesn't exist, before anything about the sites", async () => {
    const { status, text } = await call(sites, "PUT", {}, { hosts: ["nobody.test"], clientId: "00000000-0000-4000-8000-0000000000ff" });
    expect(status).toBe(404);
    expect(text).not.toContain("nobody.test");
  });

  it("gives sites to a client, moves them, and takes them away", async () => {
    expect((await call(sites, "PUT", {}, { hosts: ["Spare.test", "bakery.test"], clientId: GARAGE })).status).toBe(200);
    expect(linked()).toEqual({ "agency:bakery.test": GARAGE, "agency:spare.test": GARAGE, "other:other.test": THEIRS });
    expect((await call(sites, "PUT", {}, { hosts: ["bakery.test"], clientId: null })).status).toBe(200);
    expect(linked()).toEqual({ "agency:spare.test": GARAGE, "other:other.test": THEIRS });
    expect(db.rows("audit_logs").map((l) => [l.action, l.resource_id])).toEqual([["client.sites_chosen", GARAGE], ["client.sites_chosen", null]]);
  });

  it.each([
    ["another account's client", { hosts: ["spare.test"], clientId: THEIRS }, 404],
    ["another account's site", { hosts: ["spare.test", "other.test"], clientId: BAKERY }, 400],
    ["taking another account's site from its client", { hosts: ["other.test"], clientId: null }, 400],
    ["no sites", { hosts: [], clientId: BAKERY }, 400],
    ["no answer to whose", { hosts: ["spare.test"] }, 400],
  ])("refuses %s, and changes nothing", async (_name, body, status) => {
    const before = linked();
    expect((await call(sites, "PUT", {}, body)).status).toBe(status);
    expect(linked()).toEqual(before);
  });

  it("refuses an archived client, a smaller plan and an API key", async () => {
    db.rows("clients")[1].archived_at = now;
    expect((await call(sites, "PUT", {}, { hosts: ["spare.test"], clientId: GARAGE })).status).toBe(409);
    as(AGENCY, "key");
    expect((await call(sites, "GET")).status).toBe(403);
    as(AGENCY);
    db.rows("subscriptions")[0].plan = "pro";
    expect((await call(sites, "GET")).status).toBe(403);
    expect((await call(sites, "PUT", {}, { hosts: ["spare.test"], clientId: BAKERY })).status).toBe(403);
  });

  it("says so when it can't be read or saved", async () => {
    db.fail({ table: "client_sites", op: "select", message: "down" });
    expect((await call(sites, "GET")).status).toBe(500);
    db.fail({ table: "client_sites", op: "upsert", message: "down" });
    expect((await call(sites, "PUT", {}, { hosts: ["spare.test"], clientId: BAKERY })).status).toBe(500);
  });
});
