// The latest_scans view (migration 184) on a real database: it picks the right
// scan of each address, shows each person only what the scans table would, and
// doesn't read everyone else's scans to do it.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, createTestDb, type TestDb } from "./harness";

const A = "aaaaaaaa-0000-0000-0000-000000000001";
const B = "bbbbbbbb-0000-0000-0000-000000000002";
const MEMBER = "cccccccc-0000-0000-0000-000000000003";
const TEAM = "dddddddd-0000-0000-0000-000000000004";
const id = (n: number) => `11111111-0000-0000-0000-${String(n).padStart(12, "0")}`;

describe.skipIf(!DB_TESTS_ENABLED)("latest_scans", () => {
  let db: TestDb;
  const list = "select id from latest_scans order by id";
  const ids = (rows: Array<{ id: string }>) => rows.map((r) => r.id);

  beforeAll(async () => {
    db = await createTestDb();
    const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
    for (const [user, email] of [[A, "a@x.test"], [B, "b@x.test"], [MEMBER, "m@x.test"]]) await q("insert into auth.users (id, email) values ($1, $2)", [user, email]);
    await q("insert into teams (id, owner_id, name) values ($1, $2, 'A team')", [TEAM, A]);
    await q("insert into team_members (team_id, user_id) values ($1, $2)", [TEAM, MEMBER]);
    const scan = (n: number, owner: string, url: string, status: string, days: number) =>
      q("insert into scans (id, owner, target_url, status, created_at) values ($1, $2, $3, $4, now() - $5::int * interval '1 day')", [id(n), owner, url, status, days]);
    await scan(1, A, "https://one.test/", "completed", 9);
    await scan(2, A, "https://one.test/", "completed", 2);
    await scan(3, A, "https://one.test/", "failed", 1);
    await scan(4, A, "https://two.test/", "completed", 300);
    await scan(5, B, "https://one.test/", "completed", 0);
    // Someone else's thousands, for the plan below.
    await q("insert into scans (owner, target_url, status, created_at) select $1, 'https://b' || (i % 50) || '.test/', 'completed', now() - i * interval '1 hour' from generate_series(1, 20000) i", [B]);
    await q("analyze scans");
  }, 120_000);
  afterAll(async () => db?.drop());

  it("has the newest scan of each address for each status, however old", async () => {
    const { rows } = await db.pool.query("select id, status from latest_scans where owner = $1 order by id", [A]);
    expect(rows).toEqual([{ id: id(2), status: "completed" }, { id: id(3), status: "failed" }, { id: id(4), status: "completed" }]);
  });

  it("shows an account its own, a team member their team's, and nobody signed out anything", async () => {
    const own = await asActor(db, { role: "authenticated", uid: A }, async (c) => (await c.query(list)).rows);
    expect(ids(own)).toEqual([id(2), id(3), id(4)]);
    const member = await asActor(db, { role: "authenticated", uid: MEMBER }, async (c) => (await c.query(list)).rows);
    expect(ids(member)).toEqual([id(2), id(3), id(4)]);
    const other = await asActor(db, { role: "authenticated", uid: B }, async (c) => (await c.query("select distinct owner from latest_scans")).rows);
    expect(other).toEqual([{ owner: B }]);
    await expect(asActor(db, { role: "anon" }, (c) => c.query(list))).rejects.toThrow(/permission denied/);
  });

  it("can't be written through", async () => {
    await expect(asActor(db, { role: "authenticated", uid: A }, (c) => c.query("delete from latest_scans"))).rejects.toThrow();
    await expect(asActor(db, { role: "service_role" }, (c) => c.query("delete from latest_scans"))).rejects.toThrow();
  });

  it("reads one account's scans by index", async () => {
    const { rows } = await db.pool.query(`explain select id from latest_scans where owner = '${A}' and status = 'completed' order by id limit 1000`);
    const plan = rows.map((r) => r["QUERY PLAN"]).join("\n");
    expect(plan).toContain("scans_owner_url_idx");
    expect(plan).not.toContain("Seq Scan");
  });
});
