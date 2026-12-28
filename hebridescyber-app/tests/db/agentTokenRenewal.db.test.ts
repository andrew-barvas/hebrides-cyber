// Migration 127 against real Postgres: the swap from an old device token to
// the new one is all or nothing, happens once, and only the server can do it.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, listMigrations, readMigration, type TestDb } from "./harness";

const A = "aaaaaaaa-0000-0000-0000-0000000000a1";
const [OLD, NEXT] = ["a".repeat(64), "b".repeat(64)];

describe.skipIf(!DB_TESTS_ENABLED)("device token renewal (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
  const promote = async (id: string, hash: string) => (await q("select promote_agent_token($1, $2) as ok", [id, hash])).rows[0].ok as boolean;
  const device = async (id: string) => (await q("select * from agent_devices where id = $1", [id])).rows[0];
  const retired = async (id: string) => (await q("select token_hash from agent_retired_tokens where device_id = $1 order by token_hash", [id])).rows.map((r) => r.token_hash);

  beforeAll(async () => {
    db = await createTestDb();
    await q("insert into auth.users (id, email) values ($1, 'a@one.test')", [A]);
  }, 60_000);
  afterAll(async () => {
    await db?.drop();
  });
  const add = async (hash: string) => (await q("insert into agent_devices (owner, name, token_hash, token_prefix) values ($1, 'PC', $2, 'hcd_x') returning id", [A, hash])).rows[0].id as string;
  const handOut = (id: string, hash: string) => q("update agent_devices set next_token_hash = $2, next_token_prefix = 'hcd_n', next_token_issued_at = now() where id = $1", [id, hash]);

  it("gives every device 30 days from the migration, and re-running it changes nothing", async () => {
    const id = await add("1".repeat(64));
    const before = await device(id);
    const days = (before.token_expires_at - before.token_issued_at) / 86_400_000;
    expect(days).toBeCloseTo(30, 3);
    await q(readMigration(listMigrations().find((f) => f.startsWith("127_"))!));
    expect(await device(id)).toEqual(before);
  });

  it("swaps the tokens once, however many requests arrive together", async () => {
    const id = await add(OLD);
    await handOut(id, NEXT);
    const won = await Promise.all(Array.from({ length: 8 }, () => promote(id, NEXT)));
    expect(won.filter(Boolean)).toHaveLength(1);
    expect(await device(id)).toMatchObject({ token_hash: NEXT, token_prefix: "hcd_n", next_token_hash: null, next_token_issued_at: null });
    expect(await retired(id)).toEqual([OLD]);
  });

  it("does nothing for a token that isn't waiting, or a revoked device", async () => {
    const id = await add("c".repeat(64));
    await handOut(id, "d".repeat(64));
    expect(await promote(id, "e".repeat(64))).toBe(false);
    await q("update agent_devices set revoked_at = now() where id = $1", [id]);
    expect(await promote(id, "d".repeat(64))).toBe(false);
    expect(await retired(id)).toEqual([]);
  });

  it("forgets tokens retired over 90 days ago, and all of them with the device", async () => {
    const id = await add("2".repeat(64));
    await q("insert into agent_retired_tokens values (repeat('3', 64), $1, now() - interval '91 days'), (repeat('4', 64), $1, now() - interval '89 days')", [id]);
    await handOut(id, "5".repeat(64));
    await promote(id, "5".repeat(64));
    expect(await retired(id)).toEqual(["2".repeat(64), "4".repeat(64)]);
    await q("delete from agent_devices where id = $1", [id]);
    expect(await retired(id)).toEqual([]);
  });

  it("can be called by the server only", async () => {
    const call = "select promote_agent_token(gen_random_uuid(), repeat('a', 64))";
    for (const actor of [{ role: "anon" }, { role: "authenticated", uid: A }] as const) {
      expect(await asActor(db, actor, (c) => attempt(c, call))).toMatchObject({ ok: false, code: "42501" });
    }
    expect(await asActor(db, { role: "service_role" }, (c) => attempt(c, call))).toMatchObject({ ok: true });
  });
});
