// Migration 175 on a real Postgres: only the server can see or change who gets alerts.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { asActor, attempt, createTestDb, DB_TESTS_ENABLED, type TestDb } from "./harness";

const ANN = "00000000-0000-4000-8000-0000000000a1";
const BOB = "00000000-0000-4000-8000-0000000000b1";
const ADDRESS = "https://fcm.googleapis.com/ann";

describe.skipIf(!DB_TESTS_ENABLED)("push devices (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
  const INSERT = "insert into public.push_devices (owner, session_id, endpoint, p256dh, auth) values ($1, $1, $2, 'k', 'a')";

  beforeAll(async () => {
    db = await createTestDb();
    await q("insert into auth.users (id, email) values ($1, 'ann@example.test'), ($2, 'bob@example.test')", [ANN, BOB]);
    await q(INSERT, [ANN, ADDRESS]);
  }, 120_000);
  afterAll(async () => {
    await db?.drop();
  });

  it.each([
    ["their owner", { role: "authenticated", uid: ANN }],
    ["someone else", { role: "authenticated", uid: BOB }],
    ["a visitor", { role: "anon" }],
  ] as const)("can't be read, added or removed directly by %s", async (_who, actor) => {
    await asActor(db, actor, async (c) => {
      expect((await attempt(c, "select * from public.push_devices")).code).toBe("42501");
      expect((await attempt(c, INSERT, [ANN, "https://fcm.googleapis.com/new"])).code).toBe("42501");
      expect((await attempt(c, "delete from public.push_devices")).code).toBe("42501");
    });
  });

  it("holds one row a browser, at a secure address", async () => {
    await expect(q(INSERT, [BOB, ADDRESS])).rejects.toMatchObject({ code: "23505" });
    await expect(q(INSERT, [BOB, "http://fcm.googleapis.com/bob"])).rejects.toMatchObject({ code: "23514" });
  });

  it("goes with the account", async () => {
    await q("delete from auth.users where id = $1", [ANN]);
    expect((await q("select 1 from public.push_devices")).rowCount).toBe(0);
  });
});
