// @vitest-environment node
// Migration 195: a webhook can hold the secret it will switch to, always with
// the time it was made, and webhooks already there are unchanged.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, createTestDb, listMigrations, readMigration, type TestDb } from "./harness";

const A = "aaaaaaaa-0000-4000-8000-0000000001e1";
const THIS = "195_webhook_next_secret.sql";

describe.skipIf(!DB_TESTS_ENABLED)("a webhook's next secret (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);

  beforeAll(async () => {
    db = await createTestDb({ migrate: false });
    const files = listMigrations();
    expect(files).toContain(THIS);
    for (const file of files.slice(0, files.indexOf(THIS))) await q(readMigration(file));
    await q("insert into auth.users (id, email) values ($1, 'a@nextsecret.test')", [A]);
    await q("insert into webhooks (owner, url, secret) values ($1, 'https://hooks.example.test', 'whsec_old')", [A]);
    for (const file of [THIS, ...files.slice(files.indexOf(THIS))]) await q(readMigration(file));
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("leaves the webhook signing as it did", async () => {
    expect((await q("select secret, next_secret, next_secret_at from webhooks")).rows).toEqual([{ secret: "whsec_old", next_secret: null, next_secret_at: null }]);
  });

  it("holds a next secret only with the time it was made", async () => {
    await q("update webhooks set next_secret = 'whsec_new', next_secret_at = now()");
    await expect(q("update webhooks set next_secret_at = null")).rejects.toThrow(/webhooks_next_secret_check/);
    await expect(q("update webhooks set next_secret = null")).rejects.toThrow(/webhooks_next_secret_check/);
  });
});
