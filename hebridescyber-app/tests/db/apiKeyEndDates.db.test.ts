// @vitest-environment node
// Migration 194: keys that already exist keep working with no end date, and the
// record of what we've written about holds only what the job writes.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, createTestDb, listMigrations, readMigration, type TestDb } from "./harness";

const A = "aaaaaaaa-0000-4000-8000-0000000001d1";
const THIS = "194_api_key_end_dates.sql";

describe.skipIf(!DB_TESTS_ENABLED)("end dates on API keys (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);

  // The customer's key is there first, as it will be in production.
  beforeAll(async () => {
    db = await createTestDb({ migrate: false });
    const files = listMigrations();
    expect(files).toContain(THIS);
    for (const file of files.slice(0, files.indexOf(THIS))) await q(readMigration(file));
    await q("insert into auth.users (id, email) values ($1, 'a@enddates.test')", [A]);
    await q("insert into api_keys (owner, name, key_hash, key_prefix) values ($1, 'old', 'h1', 'hc_a')", [A]);
    await q(readMigration(THIS));
    await q("insert into api_keys (owner, name, key_hash, key_prefix, expires_at, expiry_notice) values ($1, 'dated', 'h2', 'hc_b', '2027-03-01', 'soon')", [A]);
    for (const file of files.slice(files.indexOf(THIS))) await q(readMigration(file));
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("gives no key an end date by itself, and keeps one that's set when run again", async () => {
    const { rows } = await q("select name, expires_at, expiry_notice from api_keys order by key_hash");
    expect(rows).toEqual([
      { name: "old", expires_at: null, expiry_notice: null },
      { name: "dated", expires_at: new Date("2027-03-01T00:00:00Z"), expiry_notice: "soon" },
    ]);
  });

  it("holds only the two emails there are", async () => {
    await q("update api_keys set expiry_notice = 'ended' where key_hash = 'h2'");
    await expect(q("update api_keys set expiry_notice = 'maybe' where key_hash = 'h2'")).rejects.toThrow(/api_keys_expiry_notice_check/);
  });
});
