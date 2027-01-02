// @vitest-environment node
// Migration 220: alerts waiting for a Slack or Teams channel are the server's
// alone, one for each topic, and go with the account.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, createTestDb, readMigration, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-4000-8000-0000000002f4";

describe.skipIf(!DB_TESTS_ENABLED)("chat alerts waiting to be sent (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  const keep = (channel: string, topic: string, text: string) =>
    q("insert into chat_waiting (owner, channel, topic, message, expires_at) values ($1, $2, $3, $4, now() + interval '3 days') on conflict (owner, channel, topic) do update set message = excluded.message", [OWNER, channel, topic, { text }]);
  const texts = async () => (await q("select message->>'text' as t from chat_waiting order by channel, topic")).rows.map((r) => r.t);
  beforeAll(async () => {
    db = await createTestDb();
    await q(readMigration("220_chat_waiting.sql")); // again: it must be safe to re-run
    await q("insert into auth.users (id, email) values ($1, 'o@chat.test')", [OWNER]);
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("keeps the latest word on each topic for each channel, and only for channels we post to", async () => {
    await keep("slack", "uptime:a.test", "down");
    await keep("slack", "uptime:a.test", "back up");
    await keep("teams", "uptime:a.test", "down");
    expect(await texts()).toEqual(["back up", "down"]);
    await expect(keep("discord", "x", "y")).rejects.toThrow(/check constraint/);
  });

  it("can't be read or changed from a browser, even by its owner", async () => {
    for (const sql of ["select * from chat_waiting", "delete from chat_waiting"]) {
      await expect(asActor(db, { role: "authenticated", uid: OWNER }, (c) => c.query(sql))).rejects.toThrow(/permission denied/);
    }
    expect((await asActor(db, { role: "service_role" }, (c) => c.query("select 1 from chat_waiting"))).rowCount).toBe(2);
  });

  it("goes when the account does", async () => {
    await q("delete from auth.users where id = $1", [OWNER]);
    expect(await texts()).toEqual([]);
  });
});
