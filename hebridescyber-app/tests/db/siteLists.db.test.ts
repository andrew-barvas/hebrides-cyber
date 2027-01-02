// @vitest-environment node
// Pages never to visit (migration 215) and Cloudflare accounts (216) against real
// Postgres. Customers can write their own monitored_targets rows, so the limits
// on the list have to hold in the database too.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";

const ANN = "aaaaaaaa-0000-0000-0000-0000000000f1";

describe.skipIf(!DB_TESTS_ENABLED)("site lists and Cloudflare accounts (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  const save = (paths: (string | null)[]) => q("update monitored_targets set never_visit = $1 where owner = $2", [paths, ANN]);

  beforeAll(async () => {
    db = await createTestDb();
    await q("insert into auth.users (id, email) values ($1, 'ann@example.test')", [ANN]);
    await q("insert into monitored_targets (owner, target_url) values ($1, 'https://shop.test')", [ANN]);
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("starts with nothing left out, and keeps a list", async () => {
    expect((await q("select never_visit from monitored_targets")).rows).toEqual([{ never_visit: [] }]);
    await save(["/admin", "/basket/*/remove"]);
    expect((await q("select never_visit from monitored_targets")).rows).toEqual([{ never_visit: ["/admin", "/basket/*/remove"] }]);
  });

  it("takes the longest list the form allows, and refuses one a scan couldn't use", async () => {
    await save(Array.from({ length: 50 }, () => `/${"a".repeat(199)}`));
    await expect(save(Array.from({ length: 51 }, (_, i) => `/${i}`))).rejects.toThrow("never_visit_check");
    await expect(save([`/${"a".repeat(10_000)}`])).rejects.toThrow("never_visit_check");
    await expect(save(["/a", null])).rejects.toThrow("never_visit_check");
  });

  it("dates the list from when it last grew, whatever the customer writes", async () => {
    const since = async () => (await q("select never_visit_since as at from monitored_targets")).rows[0].at as Date | null;
    await q("delete from monitored_targets");
    await q("insert into monitored_targets (owner, target_url, never_visit_since) values ($1, 'https://shop.test', '2020-01-01')", [ANN]);
    expect(await since()).toBeNull();
    await save(["/a", "/b"]);
    const first = (await since())!;
    expect(first.getTime()).toBeGreaterThan(Date.now() - 3_600_000);
    await save(["/b"]);
    await q("update monitored_targets set never_visit_since = '2020-01-01'");
    expect(await since()).toEqual(first);
    await save(["/b", "/c"]);
    expect((await since())!.getTime()).toBeGreaterThan(first.getTime());
  });

  it("accepts a Cloudflare account, and still no provider we don't know", async () => {
    const add = (provider: string) => q("insert into cloud_credentials (owner, provider, label, credentials_encrypted) values ($1, $2, 'x', '{}')", [ANN, provider]);
    for (const p of ["aws", "azure", "gcp", "cloudflare"]) await add(p);
    await expect(add("other")).rejects.toThrow("provider_check");
  });
});
