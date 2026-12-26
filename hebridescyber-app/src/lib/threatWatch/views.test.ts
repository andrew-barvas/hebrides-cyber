import { beforeEach, describe, expect, it } from "vitest";
import { createView, deleteView, listViews, MAX_VIEWS_PER_PERSON, updateView, viewCreateSchema, viewUpdateSchema, type ViewScope } from "./views";
import { memoryDb, type MemoryDb } from "./testDb";

const id = (n: number) => `0000000${n}-0000-4000-8000-000000000000`;
const OWNER = id(1), DEV = id(2), MEMBER = id(3), ADMIN = id(4);
const as = (callerId: string, role: string) => ({ ownerId: OWNER, callerId, role }) as ViewScope;
const owner = as(OWNER, "owner"), dev = as(DEV, "developer"), member = as(MEMBER, "member"), admin = as(ADMIN, "admin");
const body = (name: string, over: Record<string, unknown> = {}) => viewCreateSchema.parse({ name, filters: { verdict: ["exposed"] }, sort: "due", group: null, columns: ["threat", "status"], ...over });

let db: MemoryDb;
beforeEach(() => {
  db = memoryDb({ users: [OWNER, DEV, MEMBER, ADMIN].map((u) => ({ id: u, email: `${u}@example.test` })) });
});
const make = async (s: ViewScope, name: string, over: Record<string, unknown> = {}) => {
  const r = await createView(db.client, s, body(name, over));
  if (!r.ok) throw new Error(r.error);
  return r.view;
};
const names = async (s: ViewScope) => {
  const r = await listViews(db.client, s);
  return r.ok ? r.views.map((v) => v.name) : r.error;
};
const audits = () => db.rows("audit_logs").map((a) => a.action);

describe("who sees a view", () => {
  it("its maker, and everyone once it's shared", async () => {
    const mine = await make(dev, "Dev's own");
    await make(owner, "Team", { shared: true });
    expect(await names(dev)).toEqual(["Dev's own", "Team"]);
    expect(await names(owner)).toEqual(["Team"]);
    expect(await names(member)).toEqual(["Team"]);
    // Not even the account owner can reach a personal one by its id.
    expect(await updateView(db.client, owner, mine.id, { name: "Seen" })).toMatchObject({ ok: false, status: 404 });
    expect(await deleteView(db.client, owner, mine.id)).toMatchObject({ ok: false, status: 404 });
    expect(await updateView(db.client, dev, mine.id, { shared: true })).toMatchObject({ ok: true, view: { shared: true } });
    expect(await names(member)).toEqual(["Dev's own", "Team"]);
    expect(audits()).toEqual(["threat_view.created", "threat_view.created", "threat_view.updated"]);
  });
});

describe("who changes one", () => {
  it("a read-only member keeps their own but shares nothing", async () => {
    const v = await make(member, "Mine");
    expect(await createView(db.client, member, body("Ours", { shared: true }))).toMatchObject({ ok: false, status: 403 });
    expect(await updateView(db.client, member, v.id, { shared: true })).toMatchObject({ ok: false, status: 403 });
    expect(await updateView(db.client, member, v.id, { name: "Mine too", sort: "asset", group: "tag", columns: ["owner"], filters: {} })).toMatchObject({
      ok: true,
      view: { name: "Mine too", sort: "asset", group: "tag", columns: ["owner"], filters: {} },
    });
  });

  it("a shared one: its maker, the owner and team admins", async () => {
    const v = await make(dev, "Shared", { shared: true });
    expect(await updateView(db.client, member, v.id, { name: "No" })).toMatchObject({ ok: false, status: 403 });
    expect(await deleteView(db.client, member, v.id)).toMatchObject({ ok: false, status: 403 });
    expect(await updateView(db.client, admin, v.id, { name: "Tidied" })).toMatchObject({ ok: true, view: { name: "Tidied", mine: false, canEdit: true } });
    // An admin can't make it personal: it would vanish from their own list.
    expect((await updateView(db.client, admin, v.id, { shared: false })).ok).toBe(false);
    expect((await updateView(db.client, admin, v.id, { is_default: true })).ok).toBe(false);
    expect(await deleteView(db.client, admin, v.id)).toMatchObject({ ok: true });
    expect(audits()).toContain("threat_view.deleted");
  });
});

describe("rules", () => {
  it("one default each, and a refused name costs nobody theirs", async () => {
    const a = await make(dev, "A", { is_default: true });
    const other = await make(owner, "O", { is_default: true });
    const b = await make(dev, "B", { is_default: true });
    const defaults = () => db.rows("saved_views").filter((v) => v.is_default).map((v) => v.id as string).sort();
    expect(defaults()).toEqual([other.id, b.id].sort());
    expect(await createView(db.client, dev, body("A", { is_default: true }))).toMatchObject({ ok: false, status: 409 });
    expect(defaults()).toEqual([other.id, b.id].sort());
    await updateView(db.client, dev, a.id, { is_default: true });
    expect(defaults()).toEqual([other.id, a.id].sort());
    expect(await updateView(db.client, dev, a.id, { is_default: false })).toMatchObject({ ok: true, view: { isDefault: false } });
  });

  it("has a limit per person", async () => {
    db.tables.saved_views = Array.from({ length: MAX_VIEWS_PER_PERSON }, (_, i) => ({ id: `v${i}`, owner: OWNER, created_by: DEV, scope: "threat_exposures", name: `n${i}` }));
    expect(await createView(db.client, dev, body("One more"))).toMatchObject({ ok: false, status: 409 });
    expect((await createView(db.client, owner, body("Mine"))).ok).toBe(true);
  });

  it("calls a view it can't read broken, and drops no filter quietly", async () => {
    const v = await make(dev, "Old");
    Object.assign(db.rows("saved_views")[0], { filters: { verdict: ["exposed"], colour: "red" } });
    const r = await listViews(db.client, dev);
    expect(r.ok && r.views[0]).toMatchObject({ id: v.id, broken: expect.stringContaining("colour") });
    Object.assign(db.rows("saved_views")[0], { filters: {}, sort: "size" });
    const s = await listViews(db.client, dev);
    expect(s.ok && s.views[0].broken).toBeTruthy();
  });

  it("refuses filters that aren't filters, a blank name, and an empty change", () => {
    const base = { name: "x", filters: {}, sort: "due", group: null, columns: ["threat"] };
    expect(viewCreateSchema.safeParse(base).success).toBe(true);
    for (const bad of [{ filters: { colour: 1 } }, { name: " " }, { sort: "size" }, { group: "colour" }, { columns: ["nope"] }, { owner: OWNER }]) {
      expect([bad, viewCreateSchema.safeParse({ ...base, ...bad }).success]).toEqual([bad, false]);
    }
    expect(viewUpdateSchema.safeParse({}).success).toBe(false);
  });

  it("503 before the migration, 500 for anything else", async () => {
    db.fail({ table: "saved_views", op: "select", message: "missing", code: "42P01", once: true });
    expect(await listViews(db.client, dev)).toMatchObject({ ok: false, status: 503 });
    for (const op of ["select", "insert"]) {
      db.fail({ table: "saved_views", op, message: "boom", once: true });
      expect(await createView(db.client, dev, body("X"))).toMatchObject({ ok: false, status: 500 });
    }
    const v = await make(dev, "Y");
    db.fail({ table: "saved_views", op: "update", message: "boom", once: true });
    expect(await updateView(db.client, dev, v.id, { is_default: true })).toMatchObject({ ok: false, status: 500 });
    db.fail({ table: "saved_views", op: "delete", message: "boom", once: true });
    expect(await deleteView(db.client, dev, v.id)).toMatchObject({ ok: false, status: 500 });
    db.fail({ table: "saved_views", op: "select", message: "boom", once: true });
    expect(await deleteView(db.client, dev, v.id)).toMatchObject({ ok: false, status: 500 });
  });
});
