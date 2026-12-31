import { beforeEach, describe, expect, it } from "vitest";
import * as findingViews from "../findingViews";
import { memoryDb, type MemoryDb } from "../threatWatch/testDb";
import { parseRegisterQuery } from "./filters";
import { createView, listViews, registerViewCreateSchema, updateView } from "./views";
import { DEFAULT_REGISTER_FILTERS, REGISTER_COLUMNS, STARTER_REGISTER_VIEWS } from "./viewSpec";

const OWNER = "00000001-0000-4000-8000-000000000000";
const owner = { ownerId: OWNER, callerId: OWNER, role: "owner" };
let db: MemoryDb;
beforeEach(() => {
  db = memoryDb({ users: [], audit_logs: [] });
});
const body = (over: Record<string, unknown> = {}) => registerViewCreateSchema.parse({ name: "Live and exposed", filters: { environment: "production", internet_facing: "yes", sort: "criticality" }, columns: ["status", "kind"], ...over });

describe("saved views of the asset register", () => {
  it("come back as they were saved, with the columns in the page's order", async () => {
    expect(await createView(db.client, owner, body())).toMatchObject({
      ok: true,
      view: { broken: null, mine: true, columns: ["kind", "status"], filters: { ...DEFAULT_REGISTER_FILTERS, environment: "production", internet_facing: "yes", sort: "criticality" } },
    });
    expect(db.rows("saved_views")[0]).toMatchObject({ scope: "assets", owner: OWNER, created_by: OWNER, sort: "criticality" });
    expect(db.rows("audit_logs").map((a) => a.action)).toEqual(["asset_view.created"]);
  });

  it("list their filters in the page's order, so one just opened doesn't look changed", () => {
    expect(JSON.stringify(registerViewCreateSchema.parse({ name: "x", filters: {}, columns: [] }).filters)).toBe(JSON.stringify(DEFAULT_REGISTER_FILTERS));
  });

  it("never mix with the findings list's", async () => {
    await createView(db.client, owner, body());
    expect(await findingViews.listViews(db.client, owner)).toEqual({ ok: true, views: [] });
    expect(await findingViews.deleteView(db.client, owner, db.rows("saved_views")[0].id as string)).toMatchObject({ ok: false, status: 404 });
  });

  it("changing only the name keeps the filters and columns", async () => {
    const made = await createView(db.client, owner, body());
    if (!made.ok) throw new Error("not made");
    expect(await updateView(db.client, owner, made.view.id, { name: "Watch these" })).toMatchObject({ ok: true, view: { name: "Watch these", columns: ["kind", "status"], filters: { environment: "production" } } });
  });

  it("one that no longer makes sense is marked broken, not loosened", async () => {
    await createView(db.client, owner, body());
    db.rows("saved_views")[0].filters = { environment: "production", gone: "x" };
    expect(await listViews(db.client, owner)).toMatchObject({ ok: true, views: [{ broken: expect.any(String) }] });
  });

  it("refuses filters and columns the register doesn't have", () => {
    for (const filters of [{ kind: "ship" }, { criticality: "dire" }, { responsible: "bob@shop.example" }, { last_seen_before: "soon" }, { sort: "colour" }, { other: "1" }, { q: "x".repeat(101) }]) {
      expect(registerViewCreateSchema.safeParse({ name: "x", filters, columns: [] }).success, JSON.stringify(filters)).toBe(false);
    }
    expect(registerViewCreateSchema.safeParse({ name: "x", filters: {}, columns: ["price"] }).success).toBe(false);
  });

  it("starter views use filters the list route understands", () => {
    for (const s of STARTER_REGISTER_VIEWS) {
      expect(registerViewCreateSchema.safeParse({ name: s.name, filters: s.filters, columns: s.columns }).success, s.key).toBe(true);
      const query = Object.fromEntries(Object.entries(s.filters).filter(([, v]) => v !== ""));
      expect(parseRegisterQuery(query).ok, s.key).toBe(true);
      expect(s.columns).toEqual([...REGISTER_COLUMNS]);
    }
  });
});
