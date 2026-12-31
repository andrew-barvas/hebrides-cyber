// @vitest-environment node
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, readMigration, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-0000-0000-000000000001";
const STRANGER = "aaaaaaaa-0000-0000-0000-000000000002";
const ADMIN = "aaaaaaaa-0000-0000-0000-000000000003";
const ENGAGEMENT = "e1000000-0000-0000-0000-000000000001";

describe.skipIf(!DB_TESTS_ENABLED)("set_engagement_speed_limit() (real Postgres)", () => {
  let db: TestDb;
  const q = async (sql: string, args: unknown[] = []) => (await db.pool.query(sql, args)).rows;
  const set = async (perSecond: number | null, by = ADMIN, id = ENGAGEMENT) => (await q("select set_engagement_speed_limit($1, $2, $3) as r", [id, by, perSecond]))[0].r;
  const start = (state: string, perSecond: number | null) => q("update engagements set state = $1, max_requests_per_second = $2 where id = $3", [state, perSecond, ENGAGEMENT]);
  const now = async () => (await q("select max_requests_per_second as n, details_version as v, details_editors as who from engagements where id = $1", [ENGAGEMENT]))[0];

  beforeAll(async () => {
    db = await createTestDb();
    await q("insert into auth.users (id, email) values ($1, 'owner@example.test'), ($2, 'other@example.test')", [OWNER, STRANGER]);
  });
  afterAll(async () => {
    await db?.drop();
  });
  beforeEach(async () => {
    await q("delete from engagements");
    await q("insert into engagements (id, owner, reference, created_by) values ($1, $2, 'one', $3)", [ENGAGEMENT, OWNER, ADMIN]);
  });

  it("lets an admin set, raise and remove it before the test is authorised, each a change to the details", async () => {
    expect(await set(5)).toEqual({ outcome: "set", was: null });
    expect(await set(10)).toEqual({ outcome: "set", was: 5 });
    expect(await set(null)).toEqual({ outcome: "set", was: 10 });
    expect(await now()).toEqual({ n: null, v: 3, who: [ADMIN] });
    expect(await set(null)).toEqual({ outcome: "same", was: null });
    expect((await now()).v).toBe(3);
  });

  it.each(["booked", "scoped", "authorised", "in_window"])("lets the customer bring one in or lower it, and never raise or remove it (%s)", async (state) => {
    await start(state, null);
    expect(await set(9, OWNER)).toEqual({ outcome: "set", was: null });
    expect(await set(3, OWNER)).toEqual({ outcome: "set", was: 9 });
    expect(await set(4, OWNER)).toEqual({ outcome: "not_lower", was: 3 });
    expect(await set(null, OWNER)).toEqual({ outcome: "not_lower", was: 3 });
    expect((await now()).n).toBe(3);
  });

  it("doesn't let an admin raise or remove it once it is authorised, or touch what was approved", async () => {
    await start("authorised", 5);
    expect(await set(6)).toEqual({ outcome: "not_lower", was: 5 });
    expect(await set(null)).toEqual({ outcome: "not_lower", was: 5 });
    expect(await set(2)).toEqual({ outcome: "set", was: 5 });
    expect(await now()).toEqual({ n: 2, v: 0, who: [] });
  });

  it("does nothing once the test is over, or for one that isn't there", async () => {
    for (const state of ["reported", "closed", "aborted"]) {
      await start(state, 5);
      expect(await set(1)).toEqual({ outcome: "over" });
    }
    expect(await set(1, ADMIN, STRANGER)).toEqual({ outcome: "not_found" });
  });

  it("takes only 1 to 50", async () => {
    for (const n of [0, 51, -1]) await expect(set(n)).rejects.toThrow(/engagements_speed_check/);
  });

  it("can be read by its own account and nobody else, and changed only by the server", async () => {
    await start("booked", 5);
    const read = (id: string) => asActor(db, { role: "authenticated", uid: id }, async (c) => (await c.query("select max_requests_per_second as n from engagements")).rows);
    expect(await read(OWNER)).toEqual([{ n: 5 }]);
    expect(await read(STRANGER)).toEqual([]);
    const call = await asActor(db, { role: "authenticated", uid: OWNER }, (c) => attempt(c, "select set_engagement_speed_limit($1, $2, 50)", [ENGAGEMENT, OWNER]));
    expect(call.code).toBe("42501");
    const write = await asActor(db, { role: "authenticated", uid: OWNER }, (c) => attempt(c, "update engagements set max_requests_per_second = 50 where id = $1", [ENGAGEMENT]));
    expect(write.rowCount ?? 0).toBe(0);
    expect((await now()).n).toBe(5);
  });

  it("keeps a list of the checks left out, each once, that only the server adds to", async () => {
    const note = (checks: string[]) => q("select note_speed_checks_not_run($1, $2)", [ENGAGEMENT, checks]);
    await note(["zap", "nmap"]);
    await note(["nmap", "arjun"]);
    expect((await q("select speed_checks_not_run as c from engagements where id = $1", [ENGAGEMENT]))[0].c).toEqual(["arjun", "nmap", "zap"]);
    const call = await asActor(db, { role: "authenticated", uid: OWNER }, (c) => attempt(c, "select note_speed_checks_not_run($1, '{x}')", [ENGAGEMENT]));
    expect(call.code).toBe("42501");
  });

  it("can be run again", async () => {
    await q(readMigration("193_engagement_speed_limit.sql"));
    expect(await set(5)).toEqual({ outcome: "set", was: null });
  });
});
