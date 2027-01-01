// /api/clients: an agency's own list of clients and which sites are theirs.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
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
import portfolio from "@/pages/api/portfolio-report";

const BAKERY = "00000000-0000-4000-8000-000000000001";
const GARAGE = "00000000-0000-4000-8000-000000000002";
const THEIRS = "00000000-0000-4000-8000-000000000003";
const now = new Date().toISOString();
const finding = (severity: string, checkId: string, exploited = false) => ({ checkId, severity, title: checkId, detail: "d", ...(exploited ? { threatIntel: { knownExploited: true } } : {}) });

let db: MemoryDb;
async function send(method: RequestMethod, body?: Record<string, unknown>, id?: string) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body, query: id ? { id } : {} });
  await (id ? one : list)(req, res);
  return { status: res._getStatusCode(), body: (res._getData() ? res._getJSONData() : null) as any }; // eslint-disable-line @typescript-eslint/no-explicit-any
}
const linked = () => Object.fromEntries(db.rows("client_sites").map((s) => [`${s.owner}:${s.host}`, s.client_id]));

beforeEach(() => {
  m.auth.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
  db = memoryDb({
    users: [{ id: "o1", email: "o1@example.test", is_admin: false }],
    subscriptions: [{ id: "sub", owner: "o1", plan: "agency", status: "active", brand_name: null, brand_logo_url: null }],
    audit_logs: [],
    software_lists: [],
    software_flaw_statements: [],
    scheduled_reports: [],
    finding_triage: [],
    uptime_monitors: [],
    finding_lifecycle: [],
    sla_policies: [],
    monitored_targets: [
      { id: "t1", owner: "o1", target_url: "https://bakery.test/" },
      { id: "t2", owner: "o1", target_url: "https://garage.test/" },
      { id: "t3", owner: "o1", target_url: "https://spare.test/" },
      { id: "t4", owner: "o1", target_url: "https://new.test/" },
      { id: "t9", owner: "o2", target_url: "https://other.test/" },
    ],
    scans: [
      { id: "s1", owner: "o1", status: "completed", target_url: "https://bakery.test/", created_at: now },
      { id: "s2", owner: "o1", status: "completed", target_url: "https://garage.test/", created_at: now },
    ],
    scan_results: [
      { id: "r1", scan_id: "s1", score: 90, results: { findings: [finding("medium", "a")] } },
      { id: "r2", scan_id: "s2", score: 60, results: { findings: [finding("critical", "b", true), finding("high", "c")] } },
    ],
    clients: [
      { id: BAKERY, owner: "o1", name: "Bakery", archived_at: null, created_at: now },
      { id: GARAGE, owner: "o1", name: "Garage", archived_at: null, created_at: now },
      { id: THEIRS, owner: "o2", name: "Not yours", archived_at: null, created_at: now },
    ],
    client_sites: [
      { owner: "o1", host: "bakery.test", client_id: BAKERY },
      { owner: "o1", host: "new.test", client_id: BAKERY },
      { owner: "o1", host: "garage.test", client_id: GARAGE },
      { owner: "o2", host: "other.test", client_id: THEIRS },
    ],
  });
  m.db = db;
});

describe("GET /api/clients", () => {
  it("lists the clients who most need help first, and the sites nobody has", async () => {
    const { status, body } = await send("GET");
    expect(status).toBe(200);
    expect(body.clients.map((c: { name: string }) => c.name)).toEqual(["Garage", "Bakery"]);
    expect(body.clients[0]).toMatchObject({ score: 60, counts: { critical: 1, high: 1 }, exploited: 1, notScanned: 0, sites: [{ host: "garage.test", score: 60, scanId: "s2" }] });
    // The site with no scan is counted as such, not left to look clean.
    expect(body.clients[1]).toMatchObject({ score: 90, notScanned: 1 });
    expect(body.unassigned.map((s: { host: string }) => s.host)).toEqual(["spare.test"]);
    expect(JSON.stringify(body)).not.toMatch(/other\.test|Not yours/);
  });

  it("puts a client whose site is down above one with worse findings, and still lists everyone when that can't be read", async () => {
    db.rows("scan_results")[1].results = { findings: [finding("critical", "b")] };
    db.rows("uptime_monitors").push({ id: "u1", owner: "o1", target_url: "https://bakery.test", last_status: "down", last_checked_at: now });
    const { body } = await send("GET");
    expect(body.clients.map((c: { name: string; signals: { sitesDown: number } }) => [c.name, c.signals.sitesDown])).toEqual([["Bakery", 1], ["Garage", 0]]);
    expect(body.signalsUnread).toEqual([]);
    db.fail({ table: "uptime_monitors", op: "select", message: "down" });
    const failed = await send("GET");
    expect(failed.status).toBe(200);
    expect(failed.body).toMatchObject({ signalsUnread: ["uptime"], clients: [{ name: "Garage", signals: { sitesDown: null } }, { name: "Bakery" }] });
  });

  it("puts a client with a site we haven't scanned above one with only high findings", async () => {
    db.rows("scan_results")[1].results = { findings: [finding("high", "c")] };
    const { body } = await send("GET");
    expect(body.clients.map((c: { name: string; notScanned: number }) => [c.name, c.notScanned])).toEqual([["Bakery", 1], ["Garage", 0]]);
  });

  it("counts the software parts lists kept for each, and says when they can't be read", async () => {
    const skipped = { unidentified: 0, noVersion: 0, unsupported: 0, overLimit: 0 };
    const row = { owner: "o1", format: "spdx", total_parts: 1, skipped, result: null, checked_at: null, check_failed_at: now };
    db.rows("software_lists").push({ ...row, id: "l1", name: "Till", client_id: BAKERY }, { ...row, id: "l2", name: "Ours", client_id: null });
    const { body } = await send("GET");
    expect(body).toMatchObject({ softwareKnown: true, clients: [{ name: "Garage", software: null }, { name: "Bakery", software: { lists: 1, notChecked: 1, openParts: 0, exploited: 0 } }] });
    db.fail({ table: "software_lists", op: "select", message: "down" });
    const failed = await send("GET");
    expect(failed.status).toBe(200);
    expect(failed.body).toMatchObject({ softwareKnown: false, clients: [{ software: null }, { software: null }] });
  });

  it("keeps archived clients apart, and their sites off the to-assign list", async () => {
    db.rows("clients")[1].archived_at = now;
    const { body } = await send("GET");
    expect(body.clients.map((c: { name: string }) => c.name)).toEqual(["Bakery"]);
    expect(body.archived).toEqual([{ id: GARAGE, name: "Garage", hosts: ["garage.test"] }]);
    expect(body.unassigned.map((s: { host: string }) => s.host)).toEqual(["spare.test"]);
  });

  it("is for signed-in people, not API keys", async () => {
    m.auth.mockResolvedValue({ ownerId: "o1", via: "key" });
    expect((await send("GET")).status).toBe(403);
    m.auth.mockResolvedValue(null);
    expect((await send("GET")).status).toBe(401);
  });

  it("says so when the list can't be read, rather than showing none", async () => {
    db.fail({ table: "client_sites", op: "select", message: "down" });
    expect((await send("GET")).status).toBe(500);
  });
});

describe("changing clients", () => {
  it("adds one, and refuses the same name twice whatever its case", async () => {
    const { status, body } = await send("POST", { name: "  Florist " });
    expect([status, body.client.name]).toEqual([201, "Florist"]);
    expect((await send("POST", { name: "florist" })).status).toBe(409);
    expect((await send("POST", { name: " " })).status).toBe(400);
    expect(db.rows("audit_logs")).toMatchObject([{ action: "client.created", resource_id: body.client.id, owner: "o1" }]);
  });

  it("sets which sites are a client's, moving one that was another's", async () => {
    expect((await send("PATCH", { hosts: ["bakery.test", "garage.test"] }, BAKERY)).status).toBe(200);
    expect(linked()).toEqual({ "o1:bakery.test": BAKERY, "o1:garage.test": BAKERY, "o2:other.test": THEIRS });
  });

  it("refuses a site that isn't monitored by this account, and changes nothing", async () => {
    const before = linked();
    expect((await send("PATCH", { name: "Renamed", hosts: ["bakery.test", "other.test"] }, BAKERY)).status).toBe(400);
    expect(linked()).toEqual(before);
    expect(db.rows("clients")[0].name).toBe("Bakery");
  });

  it("leaves alone a site that is not monitored just now, which the form cannot show", async () => {
    db.rows("client_sites").push({ id: "gone", owner: "o1", host: "gone.test", client_id: BAKERY });
    expect((await send("PATCH", { hosts: ["bakery.test"] }, BAKERY)).status).toBe(200);
    expect(linked()).toEqual({ "o1:bakery.test": BAKERY, "o1:gone.test": BAKERY, "o1:garage.test": GARAGE, "o2:other.test": THEIRS });
  });

  it("renames, archives and brings back", async () => {
    await send("PATCH", { name: "Bakery Ltd", archived: true }, BAKERY);
    expect(db.rows("clients")[0]).toMatchObject({ name: "Bakery Ltd", archived_at: expect.any(String) });
    await send("PATCH", { archived: false }, BAKERY);
    expect(db.rows("clients")[0].archived_at).toBeNull();
    expect((await send("PATCH", {}, BAKERY)).status).toBe(400);
  });

  it("deletes the client and leaves the sites and scans", async () => {
    expect((await send("DELETE", undefined, BAKERY)).status).toBe(200);
    expect(db.rows("clients").map((c) => c.name)).toEqual(["Garage", "Not yours"]);
    expect(db.rows("monitored_targets")).toHaveLength(5);
    expect(db.rows("scans")).toHaveLength(2);
  });

  it("can't touch another account's client", async () => {
    expect((await send("PATCH", { name: "Mine now" }, THEIRS)).status).toBe(404);
    expect((await send("PATCH", { hosts: ["bakery.test"] }, THEIRS)).status).toBe(404);
    expect((await send("DELETE", undefined, THEIRS)).status).toBe(404);
    expect((await send("DELETE", undefined, "not-an-id")).status).toBe(404);
    expect(db.rows("clients")[2].name).toBe("Not yours");
    expect(linked()["o1:bakery.test"]).toBe(BAKERY);
  });
});

describe("an account that has left the Agency plan", () => {
  beforeEach(() => {
    db.rows("subscriptions")[0].plan = "pro";
  });

  it("still sees which clients we hold, and nothing the plan pays for", async () => {
    const { status, body } = await send("GET");
    expect(status).toBe(200);
    expect(body).toEqual({ kept: [{ id: BAKERY, name: "Bakery", hosts: ["bakery.test", "new.test"] }, { id: GARAGE, name: "Garage", hosts: ["garage.test"] }] });
  });

  it("can delete its own, but not add, change or touch another account's", async () => {
    expect((await send("POST", { name: "New" })).status).toBe(403);
    expect((await send("PATCH", { name: "New" }, BAKERY)).status).toBe(403);
    expect((await send("DELETE", undefined, THEIRS)).status).toBe(404);
    expect((await send("DELETE", undefined, BAKERY)).status).toBe(200);
    expect(db.rows("clients").map((c) => c.id)).toEqual([GARAGE, THEIRS]);
  });
});

describe("a client's scheduled report", () => {
  async function schedule(method: RequestMethod, id: string, body?: Record<string, unknown>) {
    const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body, query: { id } });
    await report(req, res);
    return res._getStatusCode();
  }
  const GOOD = { frequency: "weekly", recipients: ["ann@bakery.test"] };
  const saved = () => db.rows("scheduled_reports");
  beforeEach(() => {
    db.tables.scheduled_reports = [];
  });

  it("is saved, shown with that client only, logged without the addresses, and stopped", async () => {
    expect(await schedule("PUT", BAKERY, GOOD)).toBe(200);
    const { body } = await send("GET");
    expect(body.clients.map((c: { name: string; report: unknown }) => [c.name, c.report])).toEqual([["Garage", null], ["Bakery", expect.objectContaining(GOOD)]]);
    expect(await schedule("DELETE", BAKERY)).toBe(200);
    expect(saved()).toEqual([]);
    expect(await schedule("DELETE", BAKERY)).toBe(404);
    expect(db.rows("audit_logs").map((l) => l.action)).toEqual(["client.report_scheduled", "client.report_stopped"]);
    expect(JSON.stringify(db.rows("audit_logs"))).not.toContain("ann@");
  });

  it.each([
    ["no one", { recipients: [] }],
    ["too many people", { recipients: Array.from({ length: 6 }, (_, i) => `p${i}@bakery.test`) }],
    ["something that isn't an address", { recipients: ["ann"] }],
    ["every day", { frequency: "daily" }],
  ])("refuses %s", async (_name, over) => {
    expect(await schedule("PUT", BAKERY, { ...GOOD, ...over })).toBe(400);
    expect(saved()).toEqual([]);
  });

  it("can't be set for another account's client, or by an API key", async () => {
    expect(await schedule("PUT", THEIRS, GOOD)).toBe(404);
    expect(await schedule("PUT", "not-an-id", GOOD)).toBe(404);
    m.auth.mockResolvedValue({ ownerId: "o1", via: "key" });
    expect(await schedule("PUT", BAKERY, GOOD)).toBe(403);
    expect(saved()).toEqual([]);
  });

  it("can be stopped, not changed, after leaving the Agency plan", async () => {
    await schedule("PUT", BAKERY, GOOD);
    db.rows("subscriptions")[0].plan = "pro";
    expect(await schedule("PUT", BAKERY, GOOD)).toBe(403);
    expect(await schedule("DELETE", BAKERY)).toBe(200);
  });

  it("says so when the schedules can't be read, rather than showing none", async () => {
    db.fail({ table: "scheduled_reports", op: "select", message: "down" });
    expect((await send("GET")).status).toBe(500);
  });
});

describe("one client's own report", () => {
  async function report(client: string) {
    const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET", query: { format: "html", client } });
    await portfolio(req, res);
    return { status: res._getStatusCode(), text: res._getData() as string };
  }

  it("holds that client's sites and name, and nobody else's", async () => {
    db.rows("clients")[0].name = "Bakery <& Sons>";
    const { status, text } = await report(BAKERY);
    expect(status).toBe(200);
    expect(text).toContain("Prepared for Bakery &lt;&amp; Sons&gt;");
    expect(text).toContain("bakery.test");
    expect(text).not.toMatch(/garage|spare\.test|other\.test/i);
  });

  it("is refused for a client with no sites, one that doesn't exist and another account's", async () => {
    for (const s of db.rows("client_sites")) if (s.client_id === GARAGE) s.client_id = BAKERY;
    expect((await report(GARAGE)).status).toBe(404);
    expect((await report("00000000-0000-4000-8000-00000000000f")).status).toBe(404);
    expect((await report(THEIRS)).status).toBe(404);
    expect((await report("")).status).toBe(404);
  });
});
