// @vitest-environment node
// Migration 208: a connection to a customer's monitoring system is the server's
// alone, and sends no activity log until its owner turns that on.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, createTestDb, readMigration, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-4000-8000-0000000002f1";

describe.skipIf(!DB_TESTS_ENABLED)("sending the activity log (real Postgres)", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await createTestDb();
    await db.pool.query(readMigration("208_siem_activity.sql")); // again: it must be safe to re-run
    await db.pool.query("insert into auth.users (id, email) values ($1, 'o@siem.test')", [OWNER]);
    await db.pool.query("insert into siem_integrations (owner, type, endpoint, auth_header) values ($1, 'webhook', 'https://siem.test/in', 'x')", [OWNER]);
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("is off until someone turns it on", async () => {
    expect((await db.pool.query("select activity_from, activity_cursor, failing_since from siem_integrations")).rows).toEqual([{ activity_from: null, activity_cursor: null, failing_since: null }]);
  });

  it("can't be read or changed from a browser, even by its owner", async () => {
    for (const sql of ["select auth_header from siem_integrations", "update siem_integrations set activity_from = now()", "delete from siem_integrations"]) {
      await expect(asActor(db, { role: "authenticated", uid: OWNER }, (c) => c.query(sql))).rejects.toThrow(/permission denied/);
    }
  });

  it("stays open to the server", async () => {
    expect((await asActor(db, { role: "service_role" }, (c) => c.query("select auth_header from siem_integrations"))).rows).toEqual([{ auth_header: "x" }]);
  });
});
