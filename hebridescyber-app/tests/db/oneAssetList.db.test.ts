// Migration 124 against real Postgres: the back-fill ties each Threat Watch
// row to its register asset, a service to its website's, never across
// accounts; and nothing done to the register reaches a scope that was signed.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, createTestDb, listMigrations, readMigration, type TestDb } from "./harness";

const A = "aaaaaaaa-0000-0000-0000-0000000000a1";
const B = "bbbbbbbb-0000-0000-0000-0000000000b2";

describe.skipIf(!DB_TESTS_ENABLED)("one asset list (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
  const migrate = () => q(readMigration(listMigrations().find((f) => f.startsWith("124_"))!));
  const register = async (owner: string, kind: string, key: string) => (await q("insert into assets (owner, kind, asset_key, label) values ($1, $2, $3, $3) returning id", [owner, kind, key])).rows[0].id as string;
  const links = async (owner: string) => Object.fromEntries((await q("select asset_key, register_asset_id from threat_assets where owner = $1", [owner])).rows.map((r) => [r.asset_key, r.register_asset_id]));

  beforeAll(async () => {
    db = await createTestDb();
    for (const [id, email] of [[A, "a@one.test"], [B, "b@one.test"]]) await q("insert into auth.users (id, email) values ($1, $2)", [id, email]);
  }, 60_000);
  afterAll(async () => {
    await db?.drop();
  });

  it("back-fills the links, once and for the right account", async () => {
    const web = await register(A, "web_host", "shared.test");
    const kit = await register(A, "kit_item", "kit:1");
    const other = await register(B, "web_host", "shared.test");
    for (const [owner, kind, key] of [[A, "web_host", "shared.test"], [A, "service", "shared.test:8443/tcp"], [A, "kit_item", "kit:1"], [A, "device", "device:lost"], [B, "web_host", "shared.test"]]) {
      await q("insert into threat_assets (owner, kind, asset_key, label) values ($1, $2, $3, $3)", [owner, kind, key]);
    }
    await migrate();
    await migrate();
    expect(await links(A)).toEqual({ "shared.test": web, "shared.test:8443/tcp": web, "kit:1": kit, "device:lost": null });
    expect(await links(B)).toEqual({ "shared.test": other });

    await q("delete from assets where id = $1", [kit]);
    expect((await links(A))["kit:1"]).toBeNull();
  });

  it("renaming, retiring or deleting a register asset never changes a signed scope", async () => {
    const site = await register(A, "web_host", "scope.test");
    const { rows } = await q("insert into engagements (owner, reference, created_by) values ($1, 'ONE-1', $1) returning id", [A]);
    await q("insert into engagement_scope_hosts (engagement_id, owner, host, included, added_by, asset_id) values ($1, $2, 'scope.test', true, $2, $3)", [rows[0].id, A, site]);
    const scope = async () => (await q("select host, included, removed_at from engagement_scope_hosts where engagement_id = $1", [rows[0].id])).rows;
    const signed = await scope();
    await q("update assets set asset_key = 'elsewhere.test', label = 'elsewhere.test', status = 'retired' where id = $1", [site]);
    expect(await scope()).toEqual(signed);
    await q("delete from assets where id = $1", [site]);
    expect(await scope()).toEqual(signed);
    expect(signed).toEqual([{ host: "scope.test", included: true, removed_at: null }]);
  });

  it("keeps one check per account, day and list", async () => {
    const add = () => q("insert into asset_list_checks (owner, day, list, ok) values ($1, '2027-01-10', 'estate_map', true)", [A]);
    await add();
    await expect(add()).rejects.toThrow(/duplicate key/);
    await expect(q("insert into asset_list_checks (owner, day, list, ok) values ($1, '2027-01-10', 'other', true)", [A])).rejects.toThrow(/check constraint/);
  });
});
