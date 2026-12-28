// @vitest-environment node
// A backup is only worth having if it comes back. Takes one of the real
// schema, restores it both ways and compares every table (docs/BACKUP-RESTORE.md).
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ADMIN_URL, DB_TESTS_ENABLED, asActor, createTestDb, type TestDb } from "./harness";
import { createBackup, restoreCopy, restoreInto } from "@/scripts/databaseBackup";

const PASS = "a passphrase for tests only";
const ANN = "aaaaaaaa-0000-0000-0000-0000000000b1";
const BOB = "bbbbbbbb-0000-0000-0000-0000000000b1";

// Each restore builds the whole schema again: 12 seconds alone, over 60 beside a build.
describe.skipIf(!DB_TESTS_ENABLED)("database backup (real Postgres)", { timeout: 180_000 }, () => {
  let source: TestDb;
  let dir: string;
  let file: string;
  const extra: string[] = [];

  const emptyDatabase = async (name: string) => {
    const admin = new Client({ connectionString: ADMIN_URL });
    await admin.connect();
    await admin.query(`create database ${name}`);
    await admin.end();
    extra.push(name);
    const url = new URL(ADMIN_URL);
    url.pathname = `/${name}`;
    return url.toString();
  };

  beforeAll(async () => {
    source = await createTestDb();
    for (const [id, email] of [[ANN, "ann@example.com"], [BOB, "bob@example.com"]]) {
      await source.pool.query("insert into auth.users (id, email) values ($1, $2)", [id, email]);
      await source.pool.query("insert into subscriptions (owner, plan, status) values ($1, 'pro', 'active')", [id]);
    }
    dir = mkdtempSync(path.join(os.tmpdir(), "hc-backup-db-"));
    file = (await createBackup(source.url, dir, PASS)).file;
  });
  afterAll(async () => {
    await source?.drop();
    const admin = new Client({ connectionString: ADMIN_URL });
    await admin.connect();
    for (const name of extra) await admin.query(`drop database if exists ${name} with (force)`);
    await admin.end();
    rmSync(dir, { recursive: true, force: true });
  });

  it("restores a whole copy, access rules included", async () => {
    const url = await emptyDatabase(`${source.name}_copy`);
    const result = await restoreCopy(file, PASS, url);
    expect(result.differences).toEqual([]);
    expect(result.rows["auth.users"]).toBe(2);
    expect(result.rows["public.subscriptions"]).toBe(2);

    const copy = new Client({ connectionString: url });
    await copy.connect();
    try {
      const rules = `select count(*)::int n from pg_policies where schemaname = 'public'`;
      expect((await copy.query(rules)).rows).toEqual((await source.pool.query(rules)).rows);
      await copy.query("begin; set local role authenticated");
      await copy.query("select set_config('request.jwt.claim.sub', $1, true)", [ANN]);
      expect((await copy.query("select owner from subscriptions")).rows).toEqual([{ owner: ANN }]);
      await copy.query("rollback");
    } finally {
      await copy.end();
    }
  });

  it("puts the data back into a new project that has the migrations", async () => {
    const target = await createTestDb();
    try {
      const result = await restoreInto(file, PASS, target.url);
      expect(result.differences).toEqual([]);
      const rows = await asActor(target, { role: "authenticated", uid: BOB }, (c) => c.query("select owner from subscriptions"));
      expect(rows.rows).toEqual([{ owner: BOB }]);
    } finally {
      await target.drop();
    }
  });

  it("never restores over a database with customers in it", async () => {
    await expect(restoreInto(file, PASS, source.url)).rejects.toThrow(/already has 2 accounts/i);
    await expect(restoreCopy(file, PASS, source.url)).rejects.toThrow(/isn't empty/i);
    expect((await source.pool.query("select count(*)::int n from auth.users")).rows[0].n).toBe(2);
  });

  it("says which tables came back different", async () => {
    const url = await emptyDatabase(`${source.name}_diff`);
    const result = await restoreCopy(file, PASS, url, async (db) => {
      await db.query("delete from subscriptions where owner = $1", [ANN]);
    });
    expect(result.differences).toEqual(["public.subscriptions: 2 in the backup, 1 restored"]);
  });
});
