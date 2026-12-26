// SLA and drift figures on accounts with more findings than Supabase returns
// in one answer (1,000 rows). A plain read is cut short without an error, so
// the totals came out too low and nothing said so.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const { state, sendEmailMock } = vi.hoisted(() => ({ state: { db: null as unknown }, sendEmailMock: vi.fn() }));
vi.mock("./email", async (orig) => ({ ...(await orig<typeof import("./email")>()), sendEmail: sendEmailMock }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: async () => ({ ownerId: "o1", via: "session" }),
  get supabaseAdmin() {
    return (state.db as MemoryDb).client;
  },
}));

import slaHandler from "@/pages/api/account/sla";
import { loadEstateDrift } from "./estateDrift";
import { syncFindingLifecycle } from "./findingLifecycle";
import { loadTriageForOwner } from "./findingTriage";
import { sendSlaAlerts } from "./slaAlerts";

// Thousands of rows through an in-memory database: slow on a busy runner.
vi.setConfig({ testTimeout: 30_000 });

const NOW = new Date();
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();
const pad = (i: number) => String(i).padStart(5, "0");
const finding = (i: number, over: Record<string, unknown> = {}) => ({
  id: `f-${pad(i)}`, owner: "o1", target_host: "shop.example", check_id: `c.${pad(i)}`, severity: "critical", title: `Finding ${i}`, source: "base",
  first_seen_at: daysAgo(20), last_seen_at: daysAgo(0), last_scan_id: null, resolved_at: null, sla_warned_at: null, sla_breach_notified_at: null, ...over,
});
const triage = (i: number, state: string) => ({
  id: `tr-${pad(i)}`, owner: "o1", target_host: "shop.example", check_id: `c.${pad(i)}`, state, reason: "Reviewed", expires_at: null, created_by: "o1", created_at: daysAgo(1), updated_at: daysAgo(1),
});
const range = <T,>(n: number, f: (i: number) => T) => Array.from({ length: n }, (_, i) => f(i));

let db: MemoryDb;
function seed(tables: Record<string, Array<Record<string, unknown>>>) {
  db = memoryDb({
    subscriptions: [{ id: "sub1", owner: "o1", plan: "agency", status: "active" }],
    users: [{ id: "o1", is_admin: false, email: "owner@agency.example" }],
    sla_policies: [],
    ...tables,
  });
  db.maxRows = 1000;
  state.db = db;
}
const failSecondPage = (table: string) => db.fail({ table, op: "select", message: "statement timeout", code: "57014", after: 1 });

async function getSla() {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET" });
  await slaHandler(req, res);
  return { status: res._getStatusCode(), body: res._getJSONData() as { summary: { resolved: Record<string, unknown> } } };
}

beforeEach(() => {
  sendEmailMock.mockReset().mockResolvedValue({ ok: true });
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("GET /api/account/sla on a large account", () => {
  it("counts all 3,000 open findings, less the 1,200 triaged", async () => {
    seed({ finding_lifecycle: range(3000, (i) => finding(i)), finding_triage: range(1200, (i) => triage(i, "accepted_risk")) });
    const { status, body } = await getSla();
    expect(status).toBe(200);
    expect(body.summary).toMatchObject({ breached: 1800, triaged: 1200 });
  });

  it("measures time to fix over all 1,500 resolved findings", async () => {
    // The first 700 took 10 days and the last 800 took 40, so the median is 40;
    // over only the first 1,000 it would be 10.
    seed({ finding_lifecycle: range(1500, (i) => finding(i, { first_seen_at: daysAgo(i < 700 ? 15 : 45), resolved_at: daysAgo(5) })) });
    const { body } = await getSla();
    expect(body.summary.resolved.critical).toMatchObject({ count: 1500, medianDaysToFix: 40 });
  });

  it("answers 500 when a later page fails, never a partial total", async () => {
    seed({ finding_lifecycle: range(3000, (i) => finding(i)) });
    // The open and resolved reads each take one page first.
    db.fail({ table: "finding_lifecycle", op: "select", message: "statement timeout", code: "57014", after: 2 });
    expect((await getSla()).status).toBe(500);
  });

  it("answers 500 when a later page of triage fails", async () => {
    seed({ finding_lifecycle: [finding(1)], finding_triage: range(1200, (i) => triage(i, "accepted_risk")) });
    failSecondPage("finding_triage");
    expect((await getSla()).status).toBe(500);
  });
});

describe("sendSlaAlerts on a site with more findings than one answer", () => {
  it("alerts on and marks all 1,500 breached findings", async () => {
    seed({ finding_lifecycle: range(1500, (i) => finding(i)) });
    await sendSlaAlerts(db.client, "o1", "shop.example", NOW);
    expect(sendEmailMock.mock.calls[0][0].subject).toContain("1500 findings");
    expect(db.rows("finding_lifecycle").filter((r) => r.sla_breach_notified_at === NOW.toISOString())).toHaveLength(1500);
  });

  it("sends nothing when a later page fails", async () => {
    seed({ finding_lifecycle: range(1500, (i) => finding(i)) });
    failSecondPage("finding_lifecycle");
    await sendSlaAlerts(db.client, "o1", "shop.example", NOW);
    expect(sendEmailMock).not.toHaveBeenCalled();
    expect(console.error).toHaveBeenCalled();
  });
});

describe("loadEstateDrift on a large account", () => {
  const large = () => ({
    finding_lifecycle: [...range(3000, (i) => finding(i, { severity: "high" })), ...range(1500, (i) => finding(i + 3000, { first_seen_at: daysAgo(60), resolved_at: daysAgo(3) }))],
    asset_inventory: range(1100, (i) => ({ id: `a-${pad(i)}`, owner: "o1", hostname: `h${i}.example`, first_seen_at: daysAgo(2) })),
    finding_triage: range(1200, (i) => triage(i, "false_positive")),
  });

  it("counts every opened and fixed finding and every new host", async () => {
    seed(large());
    const loaded = await loadEstateDrift(db.client, "o1", 30, NOW);
    if (!loaded.ok || !loaded.available) throw new Error("not loaded");
    expect(loaded.drift.opened.total).toBe(1800);
    expect(loaded.drift.openNow.total).toBe(1800);
    expect(loaded.drift.fixed.total).toBe(1500);
    expect(loaded.drift.newHosts).toHaveLength(1100);
  });

  it.each(["finding_lifecycle", "asset_inventory", "finding_triage"])("reports an error when a later page of %s fails", async (table) => {
    seed(large());
    // Two reads of finding_lifecycle run side by side, so its first two calls are first pages.
    db.fail({ table, op: "select", message: "statement timeout", code: "57014", after: table === "finding_lifecycle" ? 2 : 1 });
    expect(await loadEstateDrift(db.client, "o1", 30, NOW)).toMatchObject({ ok: false });
  });
});

describe("loadTriageForOwner", () => {
  it("reads every decision on a large account", async () => {
    seed({ finding_triage: range(2100, (i) => triage(i, "snoozed")) });
    expect((await loadTriageForOwner(db.client, "o1")).rows).toHaveLength(2100);
  });
});

describe("syncFindingLifecycle on a site with more findings than one answer", () => {
  const scan = (n = 1500) => syncFindingLifecycle(db.client, {
    ownerId: "o1", scanId: "scan-2", targetUrl: "https://shop.example/", scanAt: NOW.toISOString(), extendedCheckIds: new Set<string>(), extended: undefined,
    findings: range(n, (i) => ({ severity: "critical" as const, title: `Finding ${i}`, detail: "d", checkId: `c.${pad(i)}` })),
  });

  // A row that isn't read looks new, and is written back with today's date.
  it("keeps every finding's first-seen date, so no SLA clock restarts", async () => {
    seed({ finding_lifecycle: range(1500, (i) => finding(i)) });
    expect(await scan()).toBe("shop.example");
    const rows = db.rows("finding_lifecycle");
    expect(rows).toHaveLength(1500);
    expect(rows.filter((r) => r.first_seen_at !== daysAgo(20))).toEqual([]);
    expect(rows.every((r) => r.last_scan_id === "scan-2" && /^f-/.test(String(r.id)))).toBe(true);
  });

  it("writes nothing when a later page fails", async () => {
    seed({ finding_lifecycle: range(1500, (i) => finding(i)) });
    failSecondPage("finding_lifecycle");
    expect(await scan()).toBeNull();
    expect(db.writes.finding_lifecycle).toBeUndefined();
  });

  it("never sends the id back: rows in one upsert must share their columns", async () => {
    seed({ finding_lifecycle: [finding(0)] });
    const from = db.client.from.bind(db.client);
    const sent: Array<Record<string, unknown>> = [];
    vi.spyOn(db.client, "from").mockImplementation(((table: string) => {
      const b = from(table) as unknown as { upsert: (rows: Array<Record<string, unknown>>, o: unknown) => unknown };
      const upsert = b.upsert;
      b.upsert = (rows, o) => (sent.push(...rows), upsert(rows, o));
      return b;
    }) as never);
    await scan(3);
    expect(sent).toHaveLength(3);
    expect(sent.filter((r) => "id" in r)).toEqual([]);
  });
});
