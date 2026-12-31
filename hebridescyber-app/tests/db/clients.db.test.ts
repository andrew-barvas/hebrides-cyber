// Migration 166 on a real Postgres: what the database itself refuses.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";

const ANN = "00000000-0000-4000-8000-0000000000a1";
const BOB = "00000000-0000-4000-8000-0000000000b1";

describe.skipIf(!DB_TESTS_ENABLED)("clients (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
  const add = async (owner: string, name: string) => (await q("insert into clients (owner, name) values ($1, $2) returning id", [owner, name])).rows[0].id as string;

  beforeAll(async () => {
    db = await createTestDb();
    await q("insert into auth.users (id, email) values ($1, 'ann@example.test'), ($2, 'bob@example.test')", [ANN, BOB]);
  }, 120_000);
  afterAll(async () => {
    await db?.drop();
  });

  it("keeps one name an account whatever its case, and one client a site", async () => {
    const bakery = await add(ANN, "Bakery");
    const garage = await add(ANN, "Garage");
    await add(BOB, "Bakery");
    await expect(add(ANN, "BAKERY")).rejects.toMatchObject({ code: "23505" });
    await q("insert into client_sites (owner, host, client_id) values ($1, 'a.test', $2)", [ANN, bakery]);
    await expect(q("insert into client_sites (owner, host, client_id) values ($1, 'a.test', $2)", [ANN, garage])).rejects.toMatchObject({ code: "23505" });
  });

  it("never lets a site point at another account's client", async () => {
    const theirs = await add(BOB, "Theirs");
    await expect(q("insert into client_sites (owner, host, client_id) values ($1, 'b.test', $2)", [ANN, theirs])).rejects.toMatchObject({ code: "23503" });
  });

  it("keeps a software parts list when its client goes, and never lets one point at another account's (190)", async () => {
    const [mine, theirs] = [await add(ANN, "Cafe"), await add(BOB, "Cafe")];
    const put = (client: string) => q("insert into software_lists (owner, name, format, client_id) values ($1, 'till', 'spdx', $2)", [ANN, client]);
    await expect(put(theirs)).rejects.toMatchObject({ code: "23503" });
    await put(mine);
    await q("delete from clients where id = $1", [mine]);
    expect((await q("select owner, client_id from software_lists where name = 'till'")).rows).toEqual([{ owner: ANN, client_id: null }]);
    await q("update software_lists set client_id = $1 where name = 'till'", [await add(ANN, "Cafe")]);
  });

  it("goes with the account, and takes its links with it", async () => {
    await q("delete from auth.users where id = $1", [ANN]);
    expect((await q("select 1 from clients where owner = $1", [ANN])).rowCount).toBe(0);
    expect((await q("select 1 from client_sites where owner = $1", [ANN])).rowCount).toBe(0);
    expect((await q("select 1 from software_lists where owner = $1", [ANN])).rowCount).toBe(0);
    expect((await q("select 1 from clients where owner = $1", [BOB])).rowCount).toBe(3);
  });
});
