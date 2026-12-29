import { beforeEach, describe, expect, it } from "vitest";
import { createView, findingViewCreateSchema, listViews, updateView } from "./findingViews";
import { EMPTY_FINDING_FILTERS, STARTER_FINDING_VIEWS } from "./findingViewSpec";
import * as threatViews from "./threatWatch/views";
import { parseFindingsQuery } from "./findingsView";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const OWNER = "00000001-0000-4000-8000-000000000000";
const DEV = "00000002-0000-4000-8000-000000000000";
const owner = { ownerId: OWNER, callerId: OWNER, role: "owner" };
const dev = { ownerId: OWNER, callerId: DEV, role: "developer" };
let db: MemoryDb;
beforeEach(() => {
  db = memoryDb({ users: [], audit_logs: [] });
});
const body = (over: Record<string, unknown> = {}) => findingViewCreateSchema.parse({ name: "Critical", filters: { severity: "critical", kev: true }, list: "priority", ...over });

describe("saved views of findings", () => {
  it("come back as they were saved, whichever way the list was shown", async () => {
    for (const list of ["grouped", "rows", "priority"] as const) {
      const r = await createView(db.client, owner, body({ name: list, list }));
      expect(r).toMatchObject({ ok: true, view: { name: list, list, broken: null, mine: true, filters: { ...EMPTY_FINDING_FILTERS, severity: "critical", kev: true } } });
    }
    expect(db.rows("audit_logs").map((a) => a.action)).toEqual(Array(3).fill("finding_view.created"));
    expect(db.rows("saved_views")[0]).toMatchObject({ scope: "findings", owner: OWNER, created_by: OWNER });
  });

  it("never mix with the exposures list's", async () => {
    await createView(db.client, owner, body());
    expect(await threatViews.listViews(db.client, { ...owner, role: "owner" })).toEqual({ ok: true, views: [] });
    const id = db.rows("saved_views")[0].id as string;
    expect(await threatViews.deleteView(db.client, owner, id)).toMatchObject({ ok: false, status: 404 });
  });

  it("are private until shared", async () => {
    const made = await createView(db.client, dev, body());
    expect(await listViews(db.client, owner)).toEqual({ ok: true, views: [] });
    if (!made.ok) throw new Error("not made");
    await updateView(db.client, dev, made.view.id, { shared: true });
    expect(await listViews(db.client, owner)).toMatchObject({ ok: true, views: [{ name: "Critical", mine: false }] });
  });

  it("changing only the name keeps the filters", async () => {
    const made = await createView(db.client, owner, body());
    if (!made.ok) throw new Error("not made");
    expect(await updateView(db.client, owner, made.view.id, { name: "Worst" })).toMatchObject({ ok: true, view: { name: "Worst", list: "priority", filters: { severity: "critical", kev: true } } });
  });

  it("one that no longer makes sense is marked broken, not loosened", async () => {
    await createView(db.client, owner, body());
    db.rows("saved_views")[0].filters = { severity: "critical", gone: "x" };
    const r = await listViews(db.client, owner);
    expect(r.ok && r.views[0].broken).toBeTruthy();
  });

  it("keep the words searched for, and one saved before search still opens", async () => {
    const made = await createView(db.client, owner, body({ filters: { search: "apache" } }));
    expect(made).toMatchObject({ ok: true, view: { filters: { search: "apache" } } });
    db.rows("saved_views")[0].filters = { severity: "critical" };
    expect(await listViews(db.client, owner)).toMatchObject({ ok: true, views: [{ broken: null, filters: { ...EMPTY_FINDING_FILTERS, severity: "critical" } }] });
    expect(findingViewCreateSchema.safeParse({ name: "x", filters: { search: "x".repeat(101) }, list: "rows" }).success).toBe(false);
  });

  it("refuses filters the list doesn't have", () => {
    for (const filters of [{ severity: "dire" }, { triage: "maybe" }, { epssMin: "2" }, { assignee: "bob" }, { other: "1" }, { minAgeDays: "-1" }]) {
      expect(findingViewCreateSchema.safeParse({ name: "x", filters, list: "rows" }).success, JSON.stringify(filters)).toBe(false);
    }
  });

  it("starter views use filters the list understands", () => {
    for (const s of STARTER_FINDING_VIEWS) {
      expect(findingViewCreateSchema.safeParse({ name: s.name, filters: s.filters, list: s.list }).success).toBe(true);
      const q = parseFindingsQuery({ severity: s.filters.severity, kev: s.filters.kev ? "1" : "", assignee: s.filters.assignee, triage: s.filters.triage, minAgeDays: s.filters.minAgeDays });
      expect(q.filters.kev).toBe(s.filters.kev);
    }
  });
});
