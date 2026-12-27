// Migration 157 against real Postgres: a device's answer is kept for each day
// by the database itself, and counted per day for its own account only.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, listMigrations, readMigration, type TestDb } from "./harness";

const A = "aaaaaaaa-0000-0000-0000-0000000000d1";
const B = "bbbbbbbb-0000-0000-0000-0000000000d2";

describe.skipIf(!DB_TESTS_ENABLED)("device history (real Postgres)", () => {
  let db: TestDb;
  let n = 0;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
  const add = async (owner: string) => {
    const hash = (++n).toString(16).padStart(64, "0");
    const id = (await q("insert into agent_devices (owner, name, token_hash, token_prefix, created_at) values ($1, 'PC', $2, 'hcd_x', '2026-06-01') returning id", [owner, hash])).rows[0].id as string;
    return id;
  };
  const report = (id: string, at: string, status: string, overdue = 0) =>
    q("update agent_devices set last_seen_at = $2, patch_status = $3, evaluation = $4 where id = $1", [id, at, status, { overdue: Array(overdue).fill({}), dueSoon: [{}] }]);
  const history = async (owner: string, from: string, to: string) =>
    (await q("select day::text, passes::int, at_risk::int, fails::int, no_evidence::int, overdue::int from agent_device_history($1, $2, $3)", [owner, from, to])).rows;

  beforeAll(async () => {
    db = await createTestDb();
    await q("insert into auth.users (id, email) values ($1, 'a@dev.test'), ($2, 'b@dev.test')", [A, B]);
  }, 60_000);
  afterAll(async () => {
    await db?.drop();
  });

  it("keeps the day's last answer, carries it seven days, then has no evidence", async () => {
    const id = await add(A);
    expect((await q("select 1 from agent_device_days")).rowCount).toBe(0); // enrolled, nothing said yet
    expect(await history(A, "2026-06-01", "2026-06-30")).toEqual([]);
    await report(id, "2026-06-10T09:00:00Z", "fails", 2);
    await report(id, "2026-06-10T23:30:00Z", "at_risk");
    await q("update agent_devices set name = 'Renamed' where id = $1", [id]);
    expect((await q("select day::text, status, overdue, due_soon from agent_device_days")).rows).toEqual([{ day: "2026-06-10", status: "at_risk", overdue: 0, due_soon: 1 }]);
    await q("update agent_device_days set recorded_at = '2026-06-10'");
    const days = await history(A, "2026-06-01", "2026-06-18");
    expect(days[0]).toMatchObject({ day: "2026-06-10", at_risk: 1 }); // nothing before we kept a record
    expect(days.find((d) => d.day === "2026-06-17")).toMatchObject({ at_risk: 1, no_evidence: 0 });
    expect(days.find((d) => d.day === "2026-06-18")).toMatchObject({ at_risk: 0, no_evidence: 1 });
  });

  it("counts each account's own devices, and a revoked one only until that day", async () => {
    const [one, two] = [await add(B), await add(B)];
    await report(one, "2026-06-11T09:00:00Z", "passes");
    await report(two, "2026-06-11T09:00:00Z", "fails", 3);
    await q("update agent_device_days set recorded_at = '2026-06-11' where owner = $1", [B]);
    await q("update agent_devices set revoked_at = '2026-06-12T08:00:00Z' where id = $1", [two]);
    expect(await history(B, "2026-06-11", "2026-06-12")).toEqual([
      { day: "2026-06-11", passes: 1, at_risk: 0, fails: 1, no_evidence: 0, overdue: 3 },
      { day: "2026-06-12", passes: 1, at_risk: 0, fails: 0, no_evidence: 0, overdue: 0 },
    ]);
    await q("delete from agent_devices where id = $1", [two]);
    expect((await q("select 1 from agent_device_days where owner = $1", [B])).rowCount).toBe(1);
  });

  it("copes with an evaluation of the wrong shape, and running the migration again", async () => {
    const id = await add(A);
    await q("update agent_devices set last_seen_at = '2026-06-12', patch_status = 'unknown', evaluation = '{\"overdue\": 5}' where id = $1", [id]);
    const before = (await q("select * from agent_device_days order by device_id, day")).rows;
    await q(readMigration(listMigrations().find((f) => f.startsWith("157_"))!));
    expect((await q("select * from agent_device_days order by device_id, day")).rows).toEqual(before);
  });

  it("is for the server alone", async () => {
    for (const actor of [{ role: "anon" }, { role: "authenticated", uid: A }] as const) {
      expect((await asActor(db, actor, (c) => attempt(c, "select * from agent_device_days"))).rows ?? []).toEqual([]);
      expect(await asActor(db, actor, (c) => attempt(c, "select * from agent_device_history($1, '2026-06-01', '2026-06-02')", [A]))).toMatchObject({ ok: false, code: "42501" });
    }
  });
});
