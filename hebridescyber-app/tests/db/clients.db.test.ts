// Migration 164 against real Postgres: a site can only be for a client of its
// own account, whoever writes it, and deleting a client keeps its sites.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type TestDb } from "./harness";

describe.skipIf(!DB_TESTS_ENABLED)("client records (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
  const id = async (sql: string, params: unknown[]) => (await q(sql, params)).rows[0].id as string;
  const account = async () => {
    const owner = randomUUID();
    await q("insert into auth.users (id, email) values ($1, $2)", [owner, `${owner}@clients.test`]);
    return owner;
  };
  const client = (owner: string, name: string) => id("insert into clients (owner, name) values ($1, $2) returning id", [owner, name]);
  const site = (owner: string) => id("insert into monitored_targets (owner, target_url) values ($1, $2) returning id", [owner, `https://${randomUUID()}.test`]);
  const clientOf = async (siteId: string) => (await q("select client_id from monitored_targets where id = $1", [siteId])).rows[0].client_id;

  beforeAll(async () => {
    db = await createTestDb();
  }, 120_000);
  afterAll(async () => {
    await db?.drop();
  });

  it("refuses another account's client, from the server and from a signed-in browser", async () => {
    const [ann, bob] = [await account(), await account()];
    const [own, theirs, target] = [await client(ann, "Acme"), await client(bob, "Bob's client"), await site(ann)];
    await expect(q("update monitored_targets set client_id = $1 where id = $2", [theirs, target])).rejects.toMatchObject({ code: "23503" });
    await asActor(db, { role: "authenticated", uid: ann }, async (c) => {
      const result = await attempt(c, "update monitored_targets set client_id = $1 where id = $2", [theirs, target]);
      expect(result).toEqual({ ok: false, code: "23503" });
    });
    expect(await clientOf(target)).toBeNull();
    await q("update monitored_targets set client_id = $1 where id = $2", [own, target]);
    expect(await clientOf(target)).toBe(own);
  });

  it("deleting a client leaves its sites, still owned, with no client", async () => {
    const ann = await account();
    const [acme, target] = [await client(ann, "Acme"), await site(ann)];
    await q("update monitored_targets set client_id = $1 where id = $2", [acme, target]);
    await q("delete from clients where id = $1", [acme]);
    expect((await q("select owner, client_id from monitored_targets where id = $1", [target])).rows).toEqual([{ owner: ann, client_id: null }]);
  });

  it("an account can be erased with clients that have sites", async () => {
    const ann = await account();
    const target = await site(ann);
    await q("update monitored_targets set client_id = $1 where id = $2", [await client(ann, "Acme"), target]);
    await q("delete from auth.users where id = $1", [ann]);
    expect((await q("select 1 from clients where owner = $1", [ann])).rows).toEqual([]);
  });

  it("keeps names unique within an account only, and stops at 200", async () => {
    const [ann, bob] = [await account(), await account()];
    await client(ann, "Acme");
    await expect(client(ann, "ACME")).rejects.toMatchObject({ code: "23505" });
    await client(bob, "Acme");
    await q("insert into clients (owner, name) select $1, 'n' || g from generate_series(1, 199) g", [ann]);
    await expect(client(ann, "One more")).rejects.toThrow("clients_limit");
  });
});
