import { describe, expect, it } from "vitest";
import { chunk, readAllById, readAllRows } from "./pagedRead";
import { memoryDb } from "./threatWatch/testDb";

const sites = (n: number, owner = "o1") => Array.from({ length: n }, (_, i) => ({ id: `s-${String(i).padStart(5, "0")}`, owner, target_url: `https://site-${i}.test/` }));

/** Out of id order, as Postgres may return them. */
function capped(n: number) {
  const db = memoryDb({ monitored_targets: [...sites(n).reverse(), { id: "s-other", owner: "o2", target_url: "https://other.test/" }] });
  db.maxRows = 1000;
  return db;
}
const read = (db: ReturnType<typeof memoryDb>, columns = "id, target_url") =>
  readAllRows<{ id: string; target_url: string }>(() => db.client.from("monitored_targets").select(columns).eq("owner", "o1"));

describe("readAllRows", () => {
  it("returns every matching row once when the server caps each answer", async () => {
    const r = await read(capped(2500));
    if (!r.ok) throw new Error(r.error.message);
    expect(r.rows).toHaveLength(2500);
    expect(new Set(r.rows.map((x) => x.id)).size).toBe(2500);
  });

  it("isn't fooled by a server cap below the page size it asks for", async () => {
    const db = capped(700);
    db.maxRows = 300;
    const r = await read(db);
    expect(r.ok && r.rows).toHaveLength(700);
  });

  it("returns an empty list when nothing matches", async () => {
    expect(await read(capped(0))).toEqual({ ok: true, rows: [] });
  });

  it("reports a failed second page as an error, not as the first page's rows", async () => {
    const db = capped(2500);
    db.fail({ table: "monitored_targets", op: "select", message: "statement timeout", code: "57014", after: 1 });
    expect(await read(db)).toEqual({ ok: false, error: { message: "statement timeout", code: "57014" } });
  });

  it("fails rather than looping when the query leaves out the id", async () => {
    expect(await read(capped(5), "target_url")).toMatchObject({ ok: false });
  });
});

describe("readAllById", () => {
  it("fails rather than looping when a page ignores where it should start", async () => {
    expect(await readAllById(() => Promise.resolve({ data: [{ id: "a" }], error: null }))).toMatchObject({ ok: false });
  });
});

describe("chunk", () => {
  it("splits a list for .in() filters, keeping every item", () => {
    expect(chunk([1, 2, 3, 4, 5], 2)).toEqual([[1, 2], [3, 4], [5]]);
    expect(chunk([], 2)).toEqual([]);
  });
});
