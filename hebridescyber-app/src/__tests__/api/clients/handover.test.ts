// /api/clients/:id/handover: a client's records to give them, and stopping work on their sites.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ auth: vi.fn(), limit: vi.fn(), sync: vi.fn(), db: null as unknown }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: m.auth,
  supabaseAdmin: { from: (table: string) => (m.db as MemoryDb).client.from(table) },
}));
vi.mock("@sentry/nextjs", () => ({ captureException: vi.fn(), captureMessage: vi.fn() }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.limit }));
vi.mock("@/lib/assetRegister/store", () => ({ syncMonitoredHosts: m.sync }));

import handover from "@/pages/api/clients/[id]/handover";

const BAKERY = "00000000-0000-4000-8000-000000000001";
const GARAGE = "00000000-0000-4000-8000-000000000002";
const THEIRS = "00000000-0000-4000-8000-000000000003";
const found = (over: Record<string, unknown>) => ({ owner: "o1", target_host: "bakery.test", severity: "high", source: "base", first_seen_at: "2026-10-01T09:00:00Z", last_seen_at: "2026-12-20T09:00:00Z", resolved_at: null, ...over });

let db: MemoryDb;
beforeEach(() => {
  m.auth.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
  m.limit.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  m.sync.mockReset().mockResolvedValue(true);
  db = memoryDb({
    users: [{ id: "o1", email: "o1@example.test", is_admin: false }],
    subscriptions: [{ id: "sub", owner: "o1", plan: "agency", status: "active" }],
    audit_logs: [],
    software_lists: [],
    software_flaw_statements: [],
    clients: [
      { id: BAKERY, owner: "o1", name: "Bakery", archived_at: null },
      { id: GARAGE, owner: "o1", name: "Garage", archived_at: null },
      { id: THEIRS, owner: "o2", name: "Not yours", archived_at: null },
    ],
    client_sites: [
      { owner: "o1", host: "bakery.test", client_id: BAKERY },
      { owner: "o1", host: "old.bakery.test", client_id: BAKERY },
      { owner: "o1", host: "garage.test", client_id: GARAGE },
      { owner: "o2", host: "other.test", client_id: THEIRS },
    ],
    monitored_targets: [
      { id: "t1", owner: "o1", target_url: "https://bakery.test/" },
      { id: "t2", owner: "o1", target_url: "http://bakery.test" },
      { id: "t3", owner: "o1", target_url: "https://garage.test/" },
      { id: "t4", owner: "o2", target_url: "https://bakery.test/" },
    ],
    finding_lifecycle: [
      found({ check_id: "a", title: "=HYPERLINK(1)" }),
      found({ check_id: "b", title: "Old, fixed", severity: "critical", resolved_at: "2026-11-02T09:00:00Z" }),
      found({ check_id: "c", title: "Accepted one", severity: "low" }),
      found({ check_id: "d", title: "On a site no longer monitored", target_host: "old.bakery.test", severity: "medium" }),
      found({ check_id: "e", title: "Garage's", target_host: "garage.test" }),
      found({ check_id: "f", title: "Someone else's", owner: "o2" }),
    ],
    finding_triage: [{ owner: "o1", target_host: "bakery.test", check_id: "c", state: "accepted_risk", reason: "Agreed with the owner", expires_at: null, created_by: "o1", created_at: "2026-11-01T00:00:00Z", updated_at: "2026-11-01T00:00:00Z" }],
    finding_work_status: [],
    scans: [
      { id: "s1", owner: "o1", status: "completed", target_url: "https://bakery.test/", created_at: "2026-10-01T09:00:00Z" },
      { id: "s2", owner: "o1", status: "completed", target_url: "https://bakery.test/", created_at: "2026-12-20T09:00:00Z" },
      { id: "s3", owner: "o1", status: "failed", target_url: "https://bakery.test/", created_at: "2026-12-21T09:00:00Z" },
      { id: "s4", owner: "o1", status: "completed", target_url: "https://garage.test/", created_at: "2026-12-20T09:00:00Z" },
      { id: "s5", owner: "o2", status: "completed", target_url: "https://bakery.test/", created_at: "2026-12-20T09:00:00Z" },
    ],
    scan_results: [
      { id: "r1", scan_id: "s1", score: 55 },
      { id: "r2", scan_id: "s2", score: null },
    ],
  });
  m.db = db;
});

async function send(method: RequestMethod, id: string, { query = {}, body }: { query?: Record<string, string>; body?: Record<string, unknown> } = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body, query: { id, ...query } });
  await handover(req, res);
  const text = String(res._getData());
  return { status: res._getStatusCode(), text, headers: res._getHeaders(), error: text.startsWith("{") ? (JSON.parse(text) as { error?: string }).error : undefined };
}
const file = (id: string, name: string) => send("GET", id, { query: { file: name } });
/** Starts with a byte order mark, or Excel garbles accents. */
const lines = (text: string) => (expect(text.startsWith("\uFEFF")).toBe(true), text.slice(1).trim()).split("\r\n");
const monitored = () => db.rows("monitored_targets").map((t) => t.id);
const audited = () => db.rows("audit_logs").map((a) => [a.action, a.metadata]);

describe("a client's records", () => {
  it("lists every finding we've tracked on their sites, fixed ones and sites no longer monitored included", async () => {
    const res = await file(BAKERY, "findings");
    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toContain("text/csv");
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.headers["content-disposition"]).toMatch(/^attachment; filename="findings-\d{4}-\d\d-\d\d\.csv"$/);
    expect(lines(res.text)).toEqual([
      "Site,Severity,Finding,Status,Reason given,First seen,Last seen,Fixed,Check",
      "bakery.test,critical,\"Old, fixed\",Fixed,,2026-10-01,2026-12-20,2026-11-02,b",
      "bakery.test,high,'=HYPERLINK(1),Open,,2026-10-01,2026-12-20,,a",
      "bakery.test,low,Accepted one,Accepted / authorised,Agreed with the owner,2026-10-01,2026-12-20,,c",
      "old.bakery.test,medium,On a site no longer monitored,Open,,2026-10-01,2026-12-20,,d",
    ]);
    expect(audited()).toEqual([["client.records_downloaded", { name: "Bakery", file: "findings", rows: 4 }]]);
  });

  it("lists every finished scan of their sites, newest first, and leaves a missing score blank", async () => {
    const res = await file(BAKERY, "scans");
    expect(lines(res.text)).toEqual(["Site,Address,Scanned,Score out of 100", "bakery.test,https://bakery.test/,2026-12-20,", "bakery.test,https://bakery.test/,2026-10-01,55"]);
  });

  it("lists the known flaws in software parts lists kept for them, and gives no file when they can't be read", async () => {
    const list = (id: string, client_id: string | null, name: string) => ({ id, owner: "o1", client_id, name, format: "spdx", total_parts: 3, skipped: {}, checked_at: "2026-12-30T10:00:00Z", check_failed_at: null, result: { checked: 2, affected: [{ e: "npm", n: "=a", v: "1", flaws: ["G"], fixed: "2" }], flaws: { G: { id: "G", cves: ["CVE-2026-1111"], severity: "high", exploited: true, summary: "" } }, exploitedKnown: true, withoutDetails: 0 } });
    db.rows("software_lists").push(list("l1", BAKERY, "Till"), list("l2", GARAGE, "Lift"), list("l3", null, "Ours"));
    const res = await file(BAKERY, "software");
    expect(lines(res.text)).toEqual([
      "Parts list,Part,Version,From,Flaw,Severity,Being exploited,Status,Reason given,Fixed in,Checked,Parts not checked",
      "Till,'=a,1,npm,CVE-2026-1111,high,Yes,Known flaw,,2,2026-12-30,1",
    ]);
    expect(audited()).toEqual([["client.records_downloaded", { name: "Bakery", file: "software", rows: 1 }]]);
    db.fail({ table: "software_lists", op: "select", message: "down" });
    expect((await file(BAKERY, "software")).status).toBe(500);
  });

  it("still works once the client is archived", async () => {
    db.rows("clients")[0].archived_at = "2026-12-01T00:00:00Z";
    expect((await file(BAKERY, "findings")).status).toBe(200);
  });

  it.each(["finding_lifecycle", "finding_triage", "finding_work_status", "client_sites"])("gives no file at all when %s can't be read", async (table) => {
    db.fail({ table, op: "select", message: "secret detail" });
    const res = await file(BAKERY, "findings");
    expect(res.status).toBe(500);
    expect(res.text).not.toContain("secret detail");
    expect(audited()).toEqual([]);
  });

  it.each(["scans", "scan_results"])("gives no list of scans when %s can't be read", async (table) => {
    db.fail({ table, op: "select", message: "down" });
    expect((await file(BAKERY, "scans")).status).toBe(500);
  });

  it("refuses an unknown file, another account's client, and too many downloads", async () => {
    expect((await file(BAKERY, "comments")).status).toBe(400);
    expect((await file(THEIRS, "findings")).status).toBe(404);
    m.limit.mockResolvedValue({ allowed: false, retryAfterSeconds: 60 });
    expect((await file(BAKERY, "findings")).status).toBe(429);
  });
});

describe("finishing with a client", () => {
  const finish = (id: string, hosts: string[]) => send("POST", id, { body: { hosts } });

  it("stops monitoring their sites, archives them, and keeps their records", async () => {
    expect((await finish(BAKERY, ["bakery.test"])).status).toBe(200);
    expect(monitored()).toEqual(["t3", "t4"]);
    expect(db.rows("clients").map((c) => c.archived_at !== null)).toEqual([true, false, false]);
    expect(db.rows("finding_lifecycle")).toHaveLength(6);
    expect(db.rows("client_sites")).toHaveLength(4);
    expect(m.sync).toHaveBeenCalledWith(expect.anything(), "o1", ["bakery.test"]);
    expect(audited()).toEqual([["client.finished", { name: "Bakery", sites: 1 }]]);
  });

  it("stops the sites of a client who was archived earlier, and keeps that date", async () => {
    db.rows("clients")[0].archived_at = "2026-12-01T00:00:00Z";
    expect((await finish(BAKERY, ["bakery.test"])).status).toBe(200);
    expect(monitored()).toEqual(["t3", "t4"]);
    expect(db.rows("clients")[0].archived_at).toBe("2026-12-01T00:00:00Z");
  });

  it("changes nothing when they have a site the person wasn't shown", async () => {
    const res = await finish(BAKERY, []);
    expect(res.status).toBe(409);
    expect(res.error).toMatch(/changed/);
    expect(monitored()).toHaveLength(4);
    expect(db.rows("clients")[0].archived_at).toBeNull();
  });

  it("doesn't archive them when their sites couldn't be stopped, so it can be tried again", async () => {
    db.fail({ table: "monitored_targets", op: "delete", message: "down" });
    expect((await finish(BAKERY, ["bakery.test"])).status).toBe(500);
    expect(db.rows("clients")[0].archived_at).toBeNull();
    expect(audited()).toEqual([]);
  });

  it("still finishes when the asset register can't be told: the daily job catches up", async () => {
    m.sync.mockRejectedValue(new Error("down"));
    expect((await finish(BAKERY, ["bakery.test"])).status).toBe(200);
  });

  it("refuses another account's client, a missing list and other methods", async () => {
    expect((await finish(THEIRS, ["other.test"])).status).toBe(404);
    expect((await send("POST", BAKERY, { body: {} })).status).toBe(400);
    expect((await send("DELETE", BAKERY)).status).toBe(405);
    expect(monitored()).toHaveLength(4);
  });
});

it("is the owner's alone, on the Agency plan, signed in", async () => {
  const both = async (query: Record<string, string> = {}) => [(await send("GET", BAKERY, { query: { file: "findings", ...query } })).status, (await send("POST", BAKERY, { query, body: { hosts: ["bakery.test"] } })).status];
  m.auth.mockResolvedValue({ ownerId: "o1", via: "api_key" });
  expect(await both()).toEqual([403, 403]);
  m.auth.mockResolvedValue(null);
  expect(await both()).toEqual([401, 401]);
  // An admin on the agency's team may see its clients, but not take their records or stop their sites.
  const O1 = "00000000-0000-4000-8000-0000000000a1";
  const HELPER = "00000000-0000-4000-8000-0000000000a2";
  for (const t of ["clients", "client_sites", "monitored_targets"]) for (const r of db.rows(t)) if (r.owner === "o1") r.owner = O1;
  db.rows("subscriptions")[0].owner = O1;
  db.rows("teams").push({ id: "team", owner_id: O1 });
  db.rows("team_members").push({ id: "tm", team_id: "team", user_id: HELPER, role: "admin" });
  m.auth.mockResolvedValue({ ownerId: HELPER, via: "session" });
  expect(await both({ account: O1 })).toEqual([403, 403]);
  m.auth.mockResolvedValue({ ownerId: O1, via: "session" });
  db.rows("subscriptions")[0].plan = "pro";
  expect(await both()).toEqual([403, 403]);
  expect(monitored()).toHaveLength(4);
});
