// @vitest-environment node
// Migration 193: a key can be given activity:read, and no key that already
// exists, or is made without choosing, gains it.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { API_SCOPES, DEFAULT_KEY_SCOPES } from "@/lib/apiScopes";
import { DB_TESTS_ENABLED, createTestDb, listMigrations, readMigration, type TestDb } from "./harness";

const A = "aaaaaaaa-0000-4000-8000-0000000001c1";
const THIS = "193_activity_scope.sql";
const BEFORE = API_SCOPES.filter((s) => s !== "activity:read");

describe.skipIf(!DB_TESTS_ENABLED)("the activity API's permission (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);

  // The customer's keys are there first, as they will be in production.
  beforeAll(async () => {
    db = await createTestDb({ migrate: false });
    const files = listMigrations();
    expect(files).toContain(THIS);
    for (const file of files.slice(0, files.indexOf(THIS))) await q(readMigration(file));
    await q("insert into auth.users (id, email) values ($1, 'a@activity.test')", [A]);
    await q("insert into api_keys (owner, name, key_hash, key_prefix) values ($1, 'default', 'h1', 'hc_a')", [A]);
    await q("insert into api_keys (owner, name, key_hash, key_prefix, scopes) values ($1, 'everything', 'h2', 'hc_b', $2)", [A, BEFORE]);
    await q(readMigration(THIS));
    for (const file of files.slice(files.indexOf(THIS))) await q(readMigration(file));
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("leaves existing keys, and new ones nobody chose it for, without it", async () => {
    await q("insert into api_keys (owner, name, key_hash, key_prefix) values ($1, 'new', 'h3', 'hc_c')", [A]);
    const keys = (await q("select scopes from api_keys order by key_hash")).rows.map((r) => r.scopes);
    expect(keys).toEqual([[...DEFAULT_KEY_SCOPES], BEFORE, [...DEFAULT_KEY_SCOPES]]);
  });

  it("lets it be chosen beside every other one, and nothing made up", async () => {
    await q("update api_keys set scopes = $1 where key_hash = 'h1'", [[...API_SCOPES]]);
    expect((await q("select scopes from api_keys where key_hash = 'h1'")).rows[0].scopes).toContain("activity:read");
    await expect(q("update api_keys set scopes = '{activity:write}' where key_hash = 'h1'")).rejects.toThrow(/api_keys_scopes_check/);
  });
});
