// @vitest-environment node
// Migration 205: teams already there take anyone, and a list holds at most ten.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, createTestDb, listMigrations, readMigration, type TestDb } from "./harness";

const A = "aaaaaaaa-0000-4000-8000-0000000003e1";
const THIS = "205_team_invite_domains.sql";

describe.skipIf(!DB_TESTS_ENABLED)("the email domains a team takes people from (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);

  beforeAll(async () => {
    db = await createTestDb({ migrate: false });
    const files = listMigrations();
    expect(files).toContain(THIS);
    for (const file of files.slice(0, files.indexOf(THIS))) await q(readMigration(file));
    await q("insert into auth.users (id, email) values ($1, 'a@domains.test')", [A]);
    await q("insert into teams (owner_id, name) values ($1, 'Harbour')", [A]);
    for (const file of [THIS, ...files.slice(files.indexOf(THIS))]) await q(readMigration(file));
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("leaves a team open to anyone", async () => {
    expect((await q("select invite_domains from teams")).rows).toEqual([{ invite_domains: [] }]);
  });

  it("holds ten, and no more", async () => {
    const list = (n: number) => Array.from({ length: n }, (_, i) => `d${i}.example`);
    await q("update teams set invite_domains = $1", [list(10)]);
    await expect(q("update teams set invite_domains = $1", [list(11)])).rejects.toThrow(/teams_invite_domains_check/);
  });
});
