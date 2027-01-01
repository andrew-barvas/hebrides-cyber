// @vitest-environment node
// What the database itself promises about a quote (migration 208), whatever the
// routes do.
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, attempt, createTestDb, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-0000-0000-000000000001";

describe.skipIf(!DB_TESTS_ENABLED)("quotes for a test (real Postgres)", () => {
  let db: TestDb;
  let request: string;
  const q = async (sql: string, args: unknown[] = []) => (await db.pool.query(sql, args)).rows;
  const add = async (over: Record<string, unknown> = {}) => {
    const row = { request_id: request, owner: OWNER, reference: "ENG-1", scan_profile: "exposure", systems: ["a.test"], includes: "A report", days: 1.5, price_pence: 400_000, vat: "extra", valid_until: "2027-02-01", ...over };
    const c = await db.pool.connect();
    try {
      await c.query("begin");
      const r = await attempt(c, `insert into engagement_quotes (${Object.keys(row).join(", ")}) values (${Object.keys(row).map((_, i) => `$${i + 1}`).join(", ")})`, Object.values(row));
      await c.query("commit");
      return r;
    } finally {
      c.release();
    }
  };

  beforeAll(async () => {
    db = await createTestDb();
    await q("insert into auth.users (id, email) values ($1, 'o@example.test')", [OWNER]);
  });
  afterAll(async () => {
    await db?.drop();
  });
  beforeEach(async () => {
    await q("delete from engagement_requests");
    request = (await q("insert into engagement_requests (owner, organisation, systems, goal) values ($1, 'Acme', '{a.test}', 'G') returning id", [OWNER]))[0].id;
  });

  it("keeps one waiting for an answer, and every earlier one", async () => {
    expect(await add()).toMatchObject({ ok: true });
    expect(await add()).toMatchObject({ ok: false, code: "23505" });
    await q("update engagement_quotes set status = 'withdrawn'");
    expect(await add({ price_pence: 500_000 })).toMatchObject({ ok: true });
    expect(await q("select status, price_pence, days::float from engagement_quotes order by price_pence")).toEqual([
      { status: "withdrawn", price_pence: 400_000, days: 1.5 },
      { status: "sent", price_pence: 500_000, days: 1.5 },
    ]);
  });

  it("refuses a quote that makes no sense", async () => {
    for (const over of [{ price_pence: 0 }, { days: 0 }, { days: 101 }, { vat: "some" }, { systems: [] }, { includes: "" }, { status: "accepted" }, { scan_profile: "all" }, { status: "accepted", accepted_name: "Sam" }])
      expect(await add(over), JSON.stringify(over)).toMatchObject({ ok: false, code: "23514" });
  });

  it("goes with its request, and with the account", async () => {
    await add();
    await q("delete from engagement_requests where id = $1", [request]);
    expect(await q("select 1 from engagement_quotes")).toEqual([]);
  });
});
