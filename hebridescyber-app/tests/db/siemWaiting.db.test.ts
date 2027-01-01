// @vitest-environment node
// Migration 209: events waiting for a customer's monitoring system are the
// server's alone, and go with the connection or the account they belong to.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, createTestDb, readMigration, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-4000-8000-0000000002f2";

describe.skipIf(!DB_TESTS_ENABLED)("events waiting to be sent (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  const add = async (name: string) => {
    const id = (await q("insert into siem_integrations (owner, name, type, endpoint) values ($1, $2, 'webhook', 'https://siem.test/in') returning id", [OWNER, name])).rows[0].id as string;
    await q("insert into siem_waiting (owner, integration_id, event_type, payload) values ($1, $2, 'scan.completed', '{}')", [OWNER, id]);
    return id;
  };
  const count = async () => (await q("select 1 from siem_waiting")).rowCount;
  beforeAll(async () => {
    db = await createTestDb();
    await q(readMigration("209_siem_waiting.sql")); // again: it must be safe to re-run
    await q("insert into auth.users (id, email) values ($1, 'o@waiting.test')", [OWNER]);
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("can't be read or changed from a browser, even by its owner", async () => {
    await add("A");
    for (const sql of ["select * from siem_waiting", "delete from siem_waiting"]) {
      await expect(asActor(db, { role: "authenticated", uid: OWNER }, (c) => c.query(sql))).rejects.toThrow(/permission denied/);
    }
    expect((await asActor(db, { role: "service_role" }, (c) => c.query("select 1 from siem_waiting"))).rowCount).toBe(1);
  });

  it("goes when the connection is removed, and when the account is", async () => {
    await q("delete from siem_integrations where id = $1", [await add("B")]);
    expect(await count()).toBe(1);
    await q("delete from auth.users where id = $1", [OWNER]);
    expect(await count()).toBe(0);
  });
});
