import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";

const ANN = "aaaaaaaa-0000-4000-8000-000000000001";
const PAT = "aaaaaaaa-0000-4000-8000-000000000002";
const EXPOSURE = "eeeeeeee-0000-4000-8000-000000000001";
type Row = Record<string, unknown>;

const { mocks } = vi.hoisted(() => ({ mocks: { view: vi.fn(), people: vi.fn(), still: vi.fn(), gate: vi.fn(), on: vi.fn() } }));
vi.mock("./findingsView", async (original) => ({ ...(await original<object>()), loadFindingsView: mocks.view }));
vi.mock("./findingAssignments", async (original) => ({ ...(await original<object>()), loadAssignees: mocks.people }));
vi.mock("./lookoutLastReport", () => ({ stillReportedAs: mocks.still }));
vi.mock("./planAccess", async (original) => ({ ...(await original<object>()), planGate: mocks.gate }));
vi.mock("./threatWatch/config", async (original) => ({ ...(await original<object>()), threatWatchEnabled: mocks.on }));

import { countItemWork } from "./lookoutItemCounts";
import { loadItemWork } from "./lookoutItemWork";

let tables: Record<string, Row[] | "broken">;
let filters: string[];
/** Answers from `tables`, noting every filter so a test can see the account was asked for. */
const sb = {
  from(table: string) {
    let after = "";
    const answer = () => {
      const rows = tables[table] ?? [];
      return rows === "broken" ? { data: null, error: { message: "down" } } : { data: rows.filter((r) => String(r.id) > after), error: null };
    };
    const q: Record<string, unknown> = {};
    for (const m of ["select", "in", "is", "order", "limit", "range"]) q[m] = () => q;
    q.gt = (_column: string, value: string) => {
      after = value;
      return q;
    };
    q.eq = (column: string, value: unknown) => {
      filters.push(`${table}.${column}=${value}`);
      return q;
    };
    q.then = (done: (v: unknown) => unknown) => Promise.resolve(answer()).then(done);
    return q;
  },
} as unknown as SupabaseClient;

const item = (id: string, host: string, check_id: string) => ({ id, host, check_id });
const viewRow = (over: Row = {}) => ({ host: "shop.example.com", checkId: "tls.expired", status: "open", statusSince: null, stillDetected: false, assignee: null, slaDueAt: null, slaState: null, scanId: "scan-new", seenScanId: "scan-seen", ...over });
const load = (items: ReturnType<typeof item>[]) => loadItemWork(sb, ANN, items, new Date("2026-12-29T12:00:00Z"));

beforeEach(() => {
  tables = {};
  filters = [];
  mocks.view.mockReset().mockResolvedValue({ ok: true, data: { rows: [viewRow()] } });
  mocks.people.mockReset().mockResolvedValue({ ok: true, assignees: [{ id: ANN, email: "ann@example.com", role: "owner" }, { id: PAT, email: "pat@example.com", role: "developer" }] });
  mocks.still.mockReset().mockResolvedValue(new Set());
  mocks.gate.mockReset().mockResolvedValue("ok");
  mocks.on.mockReset().mockReturnValue(true);
});

describe("where a Lookout report's items stand now", () => {
  it("gives an open finding its person, deadline and ticket", async () => {
    mocks.view.mockResolvedValue({ ok: true, data: { rows: [viewRow({ assignee: { id: PAT, email: "pat@example.com" }, slaDueAt: "2026-12-20T00:00:00Z", slaState: "breached" })] } });
    tables.ticket_links = [{ id: "t1", target_host: "shop.example.com", check_id: "tls.expired", exposure_id: null, issue_key: "OPS-4", issue_url: "https://tracker.example/OPS-4" }];
    const { items, people, couldNotCheck } = await load([item("i1", "shop.example.com", "tls.expired")]);
    expect(items[0]).toMatchObject({ itemId: "i1", kind: "finding", state: "assigned", status: "open", assignee: { id: PAT }, dueAt: "2026-12-20T00:00:00Z", overdue: true, ticket: { key: "OPS-4" } });
    expect(people).toHaveLength(2);
    expect(couldNotCheck).toEqual([]);
    expect(filters).toContain(`ticket_links.owner=${ANN}`);
  });

  it("opens tickets from the scan that saw the finding, not a later one that didn't look", async () => {
    expect((await load([item("i1", "shop.example.com", "tls.expired")])).items[0].ticketScanId).toBe("scan-seen");
  });

  it("matches a host written in capitals", async () => {
    expect((await load([item("i1", "Shop.Example.com", "tls.expired")])).items[0].kind).toBe("finding");
  });

  it("says confirmed fixed only when a scan no longer finds it", async () => {
    mocks.view.mockResolvedValue({ ok: true, data: { rows: [] } });
    tables.finding_lifecycle = [{ id: "l1", target_host: "shop.example.com", check_id: "tls.expired", resolved_at: "2026-12-10T08:00:00Z" }];
    expect((await load([item("i1", "shop.example.com", "tls.expired")])).items[0]).toMatchObject({ kind: "closed", state: "confirmed_fixed", since: "2026-12-10T08:00:00Z" });
    expect(filters).toContain(`finding_lifecycle.owner=${ANN}`);
    // The newest scan has the same problem under another check's name.
    mocks.still.mockResolvedValue(new Set(["shop.example.com tls.expired"]));
    expect((await load([item("i1", "shop.example.com", "tls.expired")])).items[0]).toMatchObject({ kind: "renamed", state: null });
  });

  it("never reads a failure to compare as fixed", async () => {
    mocks.view.mockResolvedValue({ ok: true, data: { rows: [] } });
    tables.finding_lifecycle = [{ id: "l1", target_host: "shop.example.com", check_id: "tls.expired", resolved_at: "2026-12-10T08:00:00Z" }];
    mocks.still.mockResolvedValue(null);
    await expect(load([item("i1", "shop.example.com", "tls.expired")])).rejects.toThrow();
    tables.finding_lifecycle = "broken";
    await expect(load([item("i1", "shop.example.com", "tls.expired")])).rejects.toThrow();
  });

  it("says so when we hold no record of an item, or one the list left out", async () => {
    mocks.view.mockResolvedValue({ ok: true, data: { rows: [] } });
    expect((await load([item("i1", "shop.example.com", "written.by.hand")])).items[0]).toMatchObject({ kind: "unknown", state: null });
    tables.finding_lifecycle = [{ id: "l1", target_host: "shop.example.com", check_id: "tls.expired", resolved_at: null }];
    expect((await load([item("i1", "shop.example.com", "tls.expired")])).items[0]).toMatchObject({ kind: "unknown", state: null });
  });

  it("follows a threat in Threat Watch's own record", async () => {
    tables.threat_exposures = [{ id: EXPOSURE, status: "in_progress", assignee: PAT, threats: { slug: "acme-vpn" } }];
    tables.ticket_links = [{ id: "t2", target_host: "x", check_id: "y", exposure_id: EXPOSURE, issue_key: "OPS-9", issue_url: "https://tracker.example/OPS-9" }];
    expect((await load([item("i2", "vpn.example.com", `threat:${EXPOSURE}`)])).items[0]).toMatchObject({
      kind: "threat", state: "in_progress", assignee: { id: PAT, email: "pat@example.com" }, ticket: { key: "OPS-9" }, exposure: { id: EXPOSURE, status: "in_progress", href: "/dashboard/threats/acme-vpn" },
    });
    expect(filters).toContain(`threat_exposures.owner=${ANN}`);
  });

  it("leaves a threat alone when the plan or the server has no Threat Watch, and fails when that can't be read", async () => {
    tables.threat_exposures = [{ id: EXPOSURE, status: "open", assignee: null, threats: { slug: "acme-vpn" } }];
    const threat = [item("i2", "vpn.example.com", `threat:${EXPOSURE}`)];
    mocks.gate.mockResolvedValue("denied");
    expect((await load(threat)).items[0].kind).toBe("unknown");
    mocks.on.mockReturnValue(false);
    expect((await load(threat)).items[0].kind).toBe("unknown");
    mocks.on.mockReturnValue(true);
    mocks.gate.mockResolvedValue("error");
    await expect(load(threat)).rejects.toThrow();
    mocks.gate.mockResolvedValue("ok");
    tables.threat_exposures = "broken";
    await expect(load(threat)).rejects.toThrow();
  });

  it("names the people or tickets it couldn't read, and fails when the findings can't be", async () => {
    mocks.people.mockResolvedValue({ ok: false });
    tables.ticket_links = "broken";
    const loaded = await load([item("i1", "shop.example.com", "tls.expired")]);
    expect(loaded).toMatchObject({ people: [], couldNotCheck: ["people", "tickets"] });
    mocks.view.mockResolvedValue({ ok: false, error: "down" });
    await expect(load([item("i1", "shop.example.com", "tls.expired")])).rejects.toThrow("down");
  });

  it("counts them without calling an accepted risk or an unread item done", () => {
    const work = (["open", "assigned", "in_progress", "fixed_unchecked", "confirmed_fixed", "risk_accepted", "not_affected", "no_longer_seen", null] as const).map((state) => ({ state }));
    expect(countItemWork(work)).toEqual({ toDo: 3, waiting: 1, fixed: 1, accepted: 1, other: 2, unknown: 1 });
  });
});
