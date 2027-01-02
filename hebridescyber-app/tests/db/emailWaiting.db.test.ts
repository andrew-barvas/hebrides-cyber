// @vitest-environment node
// Migration 217: emails waiting to be sent are the server's alone, one for each
// person and topic, and go with either account.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, createTestDb, readMigration, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-4000-8000-0000000002f5";
const MEMBER = "aaaaaaaa-0000-4000-8000-0000000002f6";

describe.skipIf(!DB_TESTS_ENABLED)("emails waiting to be sent (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  const keep = (person: string, topic: string, subject: string) =>
    q("insert into email_waiting (owner, person, topic, subject, html, expires_at) values ($1, $2, $3, $4, 'h', now() + interval '3 days') on conflict (owner, person, topic) do update set subject = excluded.subject", [OWNER, person, topic, subject]);
  const subjects = async () => (await q("select subject from email_waiting order by subject")).rows.map((r) => r.subject);
  beforeAll(async () => {
    db = await createTestDb();
    await q(readMigration("217_email_waiting.sql")); // again: it must be safe to re-run
    await q("insert into auth.users (id, email) values ($1, 'o@mail.test'), ($2, 'm@mail.test')", [OWNER, MEMBER]);
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("keeps the latest word on each topic for each person", async () => {
    await keep(OWNER, "scan:a.test", "old");
    await keep(OWNER, "scan:a.test", "new");
    await keep(MEMBER, "scan:a.test", "theirs");
    expect(await subjects()).toEqual(["new", "theirs"]);
  });

  it("can't be read or changed from a browser, even by the person it's for", async () => {
    for (const sql of ["select * from email_waiting", "delete from email_waiting"]) {
      await expect(asActor(db, { role: "authenticated", uid: OWNER }, (c) => c.query(sql))).rejects.toThrow(/permission denied/);
    }
    expect((await asActor(db, { role: "service_role" }, (c) => c.query("select 1 from email_waiting"))).rowCount).toBe(2);
  });

  it("goes when the person's account does, and when the owner's does", async () => {
    await q("delete from auth.users where id = $1", [MEMBER]);
    expect(await subjects()).toEqual(["new"]);
    await q("delete from auth.users where id = $1", [OWNER]);
    expect(await subjects()).toEqual([]);
  });
});
