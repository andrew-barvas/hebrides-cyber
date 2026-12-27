// Migration 154 against real Postgres: which past decisions carry over, that
// the database refuses to schedule scans of a site marked as not to be tested,
// and that a stored mark can never claim a site is proved.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, createTestDb, listMigrations, readMigration, type TestDb } from "./harness";

const A = "aaaaaaaa-0000-0000-0000-0000000000a1";
const B = "bbbbbbbb-0000-0000-0000-0000000000b2";

describe.skipIf(!DB_TESTS_ENABLED)("whose an asset is (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
  const migrate = () => q(readMigration(listMigrations().find((f) => f.startsWith("154_"))!));
  const register = (owner: string, key: string, mark: string | null = null, kind = "web_host") =>
    q("insert into assets (owner, kind, asset_key, label, ownership_mark) values ($1, $2, $3, $3, $4)", [owner, kind, key, mark]);
  const found = (owner: string, host: string, state: string) =>
    q("insert into asset_inventory (owner, target_url, hostname, kind, review_state) values ($1, 'https://own.test', $2, 'subdomain', $3)", [owner, host, state]);
  const monitor = (owner: string, url: string) => q("insert into monitored_targets (owner, target_url) values ($1, $2)", [owner, url]);
  const marks = async (owner: string) => Object.fromEntries((await q("select asset_key, ownership_mark from assets where owner = $1", [owner])).rows.map((r) => [r.asset_key, r.ownership_mark]));

  beforeAll(async () => {
    db = await createTestDb();
    for (const [id, email] of [[A, "a@whose.test"], [B, "b@whose.test"]]) await q("insert into auth.users (id, email) values ($1, $2)", [id, email]);
  }, 60_000);
  afterAll(async () => {
    await db?.drop();
  });

  it("carries over past decisions, for the right account, without stopping a scan that runs today", async () => {
    for (const h of ["yes.test", "no.test", "waiting.test", "watched.test"]) await register(A, h);
    await register(B, "no.test");
    await found(A, "yes.test", "accepted");
    await found(A, "no.test", "rejected");
    await found(A, "waiting.test", "candidate");
    await found(A, "watched.test", "rejected");
    await monitor(A, "https://Watched.test:8443/shop");
    await migrate();
    await migrate();
    expect(await marks(A)).toEqual({ "yes.test": "ours", "no.test": "excluded", "waiting.test": null, "watched.test": null });
    expect(await marks(B)).toEqual({ "no.test": null });
  });

  it("refuses to monitor a marked site, for that account only", async () => {
    await register(A, "supplier.test", "third_party");
    for (const url of ["https://no.test", "http://NO.test:8080/x", "https://user@no.test/", "https://supplier.test/"]) await expect(monitor(A, url)).rejects.toThrow(/not yours to test/);
    await expect(q("update monitored_targets set target_url = 'https://no.test' where owner = $1", [A])).rejects.toThrow(/not yours to test/);
    await monitor(B, "https://no.test");
    await monitor(A, "https://yes.test");
  });

  it("has no stored value for proved, and marks only websites", async () => {
    await expect(register(A, "x.test", "confirmed")).rejects.toThrow(/check constraint/);
    await expect(register(A, "kit:9", "ours", "kit_item")).rejects.toThrow(/check constraint/);
  });
});
